#include "term.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>

#include "secure.h"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <conio.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#else
#include <errno.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace term {

namespace {

std::string lowered(std::string text)
{
    for (char& c : text) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return text;
}

#if defined(_WIN32)

struct SavedMode {
    HANDLE handle = nullptr;
    DWORD mode = 0;
    bool valid = false;
};

SavedMode g_saved[2];

HANDLE std_handle(DWORD id)
{
    HANDLE handle = GetStdHandle(id);
    return handle == INVALID_HANDLE_VALUE ? nullptr : handle;
}

bool is_console(DWORD id)
{
    HANDLE handle = std_handle(id);
    DWORD mode = 0;
    return handle != nullptr && GetConsoleMode(handle, &mode) != 0;
}

bool enable_for(DWORD id, SavedMode& saved)
{
    HANDLE handle = std_handle(id);
    DWORD mode = 0;
    if (handle == nullptr || GetConsoleMode(handle, &mode) == 0) {
        return false;
    }
    if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0) {
        return true;
    }
    if (SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0) {
        return false;
    }
    saved.handle = handle;
    saved.mode = mode;
    saved.valid = true;
    return true;
}

bool write_all(HANDLE handle, const char* data, size_t size)
{
    size_t done = 0;
    while (done < size) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - done, 1u << 20));
        if (WriteFile(handle, data + done, chunk, &written, nullptr) == 0 || written == 0) {
            return false;
        }
        done += written;
    }
    return true;
}

void write_translated(HANDLE handle, std::string_view text)
{
    char buffer[4096];
    size_t used = 0;
    bool ok = true;
    for (char c : text) {
        if (used + 2 > sizeof(buffer)) {
            ok = ok && write_all(handle, buffer, used);
            used = 0;
        }
        if (c == '\n') {
            buffer[used++] = '\r';
        }
        buffer[used++] = c;
    }
    if (ok && used > 0) {
        write_all(handle, buffer, used);
    }
    secure_wipe(buffer, sizeof(buffer));
}

void write_handle(DWORD id, std::string_view text)
{
    HANDLE handle = std_handle(id);
    if (handle == nullptr || text.empty()) {
        return;
    }
    DWORD mode = 0;
    if (GetConsoleMode(handle, &mode) != 0) {
        const int wide_size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
        if (wide_size > 0) {
            std::wstring wide(static_cast<size_t>(wide_size), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), &wide[0], wide_size);
            size_t done = 0;
            while (done < wide.size()) {
                const DWORD chunk = static_cast<DWORD>(std::min<size_t>(wide.size() - done, 30000));
                DWORD written = 0;
                if (WriteConsoleW(handle, wide.data() + done, chunk, &written, nullptr) == 0 || written == 0) {
                    break;
                }
                done += written;
            }
            secure_wipe(&wide[0], wide.size() * sizeof(wchar_t));
            return;
        }
    }
    write_translated(handle, text);
}

#else

termios g_saved_termios;
bool g_raw_active = false;

void write_fd(int fd, std::string_view text)
{
    size_t done = 0;
    while (done < text.size()) {
        const ssize_t n = write(fd, text.data() + done, text.size() - done);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return;
        }
        done += static_cast<size_t>(n);
    }
}

#endif

}

#if defined(_WIN32)

std::string env(const char* name)
{
    char small[256];
    const DWORD n = GetEnvironmentVariableA(name, small, static_cast<DWORD>(sizeof(small)));
    if (n == 0) {
        return std::string();
    }
    if (n < sizeof(small)) {
        return std::string(small, n);
    }
    std::string big(n, '\0');
    const DWORD m = GetEnvironmentVariableA(name, &big[0], n);
    big.resize(m);
    return big;
}

bool stdin_is_tty()
{
    return is_console(STD_INPUT_HANDLE);
}

bool stdout_is_tty()
{
    return is_console(STD_OUTPUT_HANDLE);
}

bool stderr_is_tty()
{
    return is_console(STD_ERROR_HANDLE);
}

bool enable_vt()
{
    const bool err = enable_for(STD_ERROR_HANDLE, g_saved[0]);
    enable_for(STD_OUTPUT_HANDLE, g_saved[1]);
    return err;
}

void restore_vt()
{
    for (SavedMode& saved : g_saved) {
        if (saved.valid) {
            SetConsoleMode(saved.handle, saved.mode);
            saved.valid = false;
        }
    }
}

void size(int& columns, int& rows)
{
    columns = 100;
    rows = 30;
    CONSOLE_SCREEN_BUFFER_INFO info;
    HANDLE handle = std_handle(STD_ERROR_HANDLE);
    if (handle != nullptr && GetConsoleScreenBufferInfo(handle, &info) != 0) {
        const int width = info.srWindow.Right - info.srWindow.Left + 1;
        const int height = info.srWindow.Bottom - info.srWindow.Top + 1;
        if (width > 0 && height > 0) {
            columns = width;
            rows = height;
        }
    }
}

bool prefers_unicode()
{
    if (!env("WT_SESSION").empty() || !env("TERM_PROGRAM").empty()) {
        return true;
    }
    return env("ConEmuANSI") == "ON";
}

bool input_begin()
{
    return stdin_is_tty();
}

void input_end()
{
}

int input_poll()
{
    while (_kbhit() != 0) {
        const int c = _getch();
        if (c == 0 || c == 0xE0) {
            if (_kbhit() == 0) {
                return kKeyNone;
            }
            const int extended = _getch();
            if (extended == 75) {
                return kKeyLeft;
            }
            if (extended == 77) {
                return kKeyRight;
            }
            continue;
        }
        return c;
    }
    return kKeyNone;
}

void write_out(std::string_view text)
{
    write_handle(STD_OUTPUT_HANDLE, text);
}

void write_err(std::string_view text)
{
    write_handle(STD_ERROR_HANDLE, text);
}

#else

std::string env(const char* name)
{
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string();
}

bool stdin_is_tty()
{
    return isatty(STDIN_FILENO) != 0;
}

bool stdout_is_tty()
{
    return isatty(STDOUT_FILENO) != 0;
}

bool stderr_is_tty()
{
    return isatty(STDERR_FILENO) != 0;
}

bool enable_vt()
{
    return isatty(STDERR_FILENO) != 0 && env("TERM") != "dumb";
}

void restore_vt()
{
}

void size(int& columns, int& rows)
{
    columns = 100;
    rows = 30;
    winsize ws{};
    if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        columns = ws.ws_col;
        rows = ws.ws_row;
    }
}

bool prefers_unicode()
{
    const std::string term_name = env("TERM");
    if (term_name == "linux" || term_name == "dumb") {
        return false;
    }
    std::string locale = env("LC_ALL");
    if (locale.empty()) {
        locale = env("LC_CTYPE");
    }
    if (locale.empty()) {
        locale = env("LANG");
    }
    locale = lowered(locale);
    return locale.find("utf-8") != std::string::npos || locale.find("utf8") != std::string::npos;
}

bool input_begin()
{
    if (g_raw_active) {
        return true;
    }
    if (isatty(STDIN_FILENO) == 0 || tcgetattr(STDIN_FILENO, &g_saved_termios) != 0) {
        return false;
    }
    termios raw = g_saved_termios;
    raw.c_lflag &= ~static_cast<tcflag_t>(ICANON | ECHO);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
        return false;
    }
    g_raw_active = true;
    return true;
}

void input_end()
{
    if (g_raw_active) {
        tcsetattr(STDIN_FILENO, TCSANOW, &g_saved_termios);
        g_raw_active = false;
    }
}

int input_poll()
{
    unsigned char c = 0;
    if (read(STDIN_FILENO, &c, 1) != 1) {
        return kKeyNone;
    }
    if (c != 0x1B) {
        return c;
    }
    unsigned char lead = 0;
    if (read(STDIN_FILENO, &lead, 1) != 1 || lead != '[') {
        return kKeyNone;
    }
    unsigned char last = 0;
    int guard = 0;
    while (guard++ < 8 && read(STDIN_FILENO, &last, 1) == 1) {
        if (last >= 0x40 && last <= 0x7E) {
            if (last == 'D') {
                return kKeyLeft;
            }
            if (last == 'C') {
                return kKeyRight;
            }
            break;
        }
    }
    return kKeyNone;
}

void write_out(std::string_view text)
{
    write_fd(STDOUT_FILENO, text);
}

void write_err(std::string_view text)
{
    write_fd(STDERR_FILENO, text);
}

#endif

bool color_allowed()
{
    if (!env("NO_COLOR").empty()) {
        return false;
    }
    return lowered(env("TERM")) != "dumb";
}

}
