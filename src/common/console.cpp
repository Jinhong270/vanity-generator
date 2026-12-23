#include "console.h"

#include <cstdio>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <errno.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace {

constexpr size_t kMaxSecretLine = 1024;

#if defined(_WIN32)

bool read_console_line(HANDLE input, SecureString& out, std::string& error)
{
    wchar_t unit = 0;
    bool done = false;
    bool ok = false;
    while (!done) {
        DWORD got = 0;
        if (ReadConsoleW(input, &unit, 1, &got, nullptr) == 0 || got == 0) {
            error = "could not read the passphrase";
            done = true;
        } else if (unit == L'\r' || unit == L'\n') {
            ok = true;
            done = true;
        } else if (unit == L'\b' || unit == 0x7F) {
            if (!out.empty()) {
                out.pop_back();
            }
        } else if (unit >= 0x20) {
            if (out.size() >= kMaxSecretLine) {
                error = "the passphrase is too long";
                done = true;
            } else {
                out.push_back(unit < 0x80 ? static_cast<char>(unit) : static_cast<char>(0x80));
            }
        }
    }
    secure_wipe(&unit, sizeof(unit));
    return ok;
}

bool read_handle_line(HANDLE input, SecureString& out, std::string& error)
{
    char c = 0;
    bool ok = false;
    bool done = false;
    while (!done) {
        DWORD got = 0;
        if (ReadFile(input, &c, 1, &got, nullptr) == 0 || got == 0) {
            if (out.empty()) {
                error = "could not read the passphrase";
            } else {
                ok = true;
            }
            done = true;
        } else if (c == '\n') {
            ok = true;
            done = true;
        } else if (c != '\r') {
            if (out.size() >= kMaxSecretLine) {
                error = "the passphrase is too long";
                done = true;
            } else {
                out.push_back(c);
            }
        }
    }
    secure_wipe(&c, sizeof(c));
    return ok;
}

#else

bool read_fd_line(SecureString& out, std::string& error)
{
    char c = 0;
    bool ok = false;
    bool done = false;
    while (!done) {
        const ssize_t n = read(STDIN_FILENO, &c, 1);
        if (n < 0) {
            if (errno != EINTR) {
                error = "could not read the passphrase";
                done = true;
            }
        } else if (n == 0) {
            if (out.empty()) {
                error = "could not read the passphrase";
            } else {
                ok = true;
            }
            done = true;
        } else if (c == '\n') {
            ok = true;
            done = true;
        } else if (c != '\r') {
            if (out.size() >= kMaxSecretLine) {
                error = "the passphrase is too long";
                done = true;
            } else {
                out.push_back(c);
            }
        }
    }
    secure_wipe(&c, sizeof(c));
    return ok;
}

#endif

}

bool read_secret_line(const std::string& prompt, SecureString& out, std::string& error)
{
    secure_clear(out);
    out.reserve(kMaxSecretLine + 1);
    std::fputs(prompt.c_str(), stderr);
    std::fflush(stderr);
    bool ok = false;
#if defined(_WIN32)
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    const bool console = input != nullptr && input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode) != 0;
    if (console) {
        SetConsoleMode(input, (mode | ENABLE_PROCESSED_INPUT) & ~static_cast<DWORD>(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT));
        ok = read_console_line(input, out, error);
        SetConsoleMode(input, mode);
        std::fputs("\n", stderr);
    } else if (input != nullptr && input != INVALID_HANDLE_VALUE) {
        ok = read_handle_line(input, out, error);
    } else {
        error = "could not read the passphrase";
    }
#else
    termios saved;
    const bool console = isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &saved) == 0;
    if (console) {
        termios hidden = saved;
        hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &hidden);
    }
    ok = read_fd_line(out, error);
    if (console) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
        std::fputs("\n", stderr);
    }
#endif
    if (!ok) {
        secure_clear(out);
    }
    secure_scrub_stack();
    return ok;
}

bool ask_passphrase(SecureString& passphrase, std::string& error)
{
    SecureString again;
    WipeGuard<SecureString> guard(again);
    if (!read_secret_line("Passphrase (empty for none): ", passphrase, error)) {
        return false;
    }
    if (!read_secret_line("Repeat passphrase: ", again, error)) {
        return false;
    }
    if (passphrase != again) {
        error = "the passphrases do not match";
        return false;
    }
    return true;
}
