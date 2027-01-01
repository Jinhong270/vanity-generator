#include "console.h"

#include <cstdio>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <atomic>
#include <csignal>
#include <errno.h>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace {

constexpr size_t kMaxSecretLine = 1024;

#if defined(_WIN32)

bool read_console_line(HANDLE input, SecureString& out, std::string& error, bool visible)
{
    HANDLE display = GetStdHandle(STD_ERROR_HANDLE);
    DWORD written = 0;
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
                if (visible) {
                    WriteConsoleW(display, L"\b \b", 3, &written, nullptr);
                }
            }
        } else if (unit >= 0x20) {
            if (out.size() >= kMaxSecretLine) {
                error = "the passphrase is too long";
                done = true;
            } else {
                out.push_back(unit < 0x80 ? static_cast<char>(unit) : static_cast<char>(0x80));
                if (visible) {
                    WriteConsoleW(display, &unit, 1, &written, nullptr);
                }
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
        if (!ReadFile(input, &c, 1, &got, nullptr) && GetLastError() != ERROR_BROKEN_PIPE) {
            error = "could not read the passphrase";
            done = true;
        } else if (got == 0) {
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

std::atomic<int> prompt_signal{0};
static_assert(std::atomic<int>::is_always_lock_free);

class PromptSignals {
public:
    bool install()
    {
        struct sigaction action{};
        action.sa_handler = [](int signal) { prompt_signal.store(signal); };
        sigemptyset(&action.sa_mask);
        for (int signal : signals_) {
            if (sigaction(signal, &action, &previous_[count_]) != 0) {
                return false;
            }
            ++count_;
        }
        return true;
    }

    ~PromptSignals()
    {
        while (count_) {
            --count_;
            sigaction(signals_[count_], &previous_[count_], nullptr);
        }
        if (const int signal = prompt_signal.exchange(0)) {
            std::raise(signal);
        }
    }

private:
    static constexpr int signals_[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGPIPE};
    struct sigaction previous_[sizeof(signals_) / sizeof(signals_[0])]{};
    size_t count_ = 0;
};

bool read_fd_line(SecureString& out, std::string& error, bool terminal)
{
    char c = 0;
    bool ok = false;
    bool done = false;
    while (!done) {
        if (terminal) {
            if (prompt_signal.load()) {
                error = "input interrupted";
                break;
            }
            pollfd input{STDIN_FILENO, POLLIN, 0};
            const int ready = poll(&input, 1, 100);
            if (ready == 0 || (ready < 0 && errno == EINTR)) {
                continue;
            }
            if (ready < 0) {
                error = "could not read the passphrase";
                break;
            }
        }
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

bool read_secret_line(const std::string& prompt, SecureString& out, std::string& error, bool visible)
{
    secure_clear(out);
    out.reserve(kMaxSecretLine + 1);
    const auto show_prompt = [&] {
        std::fputs(prompt.c_str(), stderr);
        std::fflush(stderr);
    };
    bool ok = false;
#if defined(_WIN32)
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (input == nullptr || input == INVALID_HANDLE_VALUE) {
        error = "could not read the passphrase";
    } else if (GetConsoleMode(input, &mode)) {
        const DWORD raw = (mode | ENABLE_PROCESSED_INPUT) & ~static_cast<DWORD>(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT);
        if (!SetConsoleMode(input, raw)) {
            error = "could not disable passphrase echo";
        } else {
            show_prompt();
            ok = read_console_line(input, out, error, visible);
            if (!SetConsoleMode(input, mode)) {
                error = "could not restore console input mode";
                ok = false;
            }
            std::fputs("\n", stderr);
        }
    } else if (GetFileType(input) == FILE_TYPE_DISK || GetFileType(input) == FILE_TYPE_PIPE) {
        show_prompt();
        ok = read_handle_line(input, out, error);
    } else {
        error = "could not determine console input mode";
    }
#else
    termios saved;
    if (tcgetattr(STDIN_FILENO, &saved) == 0) {
        PromptSignals signals;
        termios hidden = saved;
        if (visible) {
            hidden.c_lflag |= ECHO;
        } else {
            hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        }
        if (!signals.install() || tcsetattr(STDIN_FILENO, TCSANOW, &hidden) != 0) {
            error = "could not disable passphrase echo";
        } else {
            if (tcgetattr(STDIN_FILENO, &hidden) != 0 || (!visible && (hidden.c_lflag & ECHO) != 0)) {
                error = "could not disable passphrase echo";
            } else {
                show_prompt();
                ok = read_fd_line(out, error, true);
                if (!visible) {
                    std::fputs("\n", stderr);
                }
            }
            int restored;
            do {
                restored = tcsetattr(STDIN_FILENO, ok ? TCSANOW : TCSAFLUSH, &saved);
            } while (restored != 0 && errno == EINTR);
            if (restored != 0) {
                error = "could not restore terminal input mode";
                ok = false;
            }
        }
    } else if (errno == ENOTTY) {
        show_prompt();
        ok = read_fd_line(out, error, false);
    } else {
        error = "could not determine terminal input mode";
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
