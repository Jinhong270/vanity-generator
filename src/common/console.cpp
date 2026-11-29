#include "console.h"

#include <cstdio>
#include <iostream>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

bool read_secret_line(const std::string& prompt, std::string& out, std::string& error)
{
    out.clear();
    std::fputs(prompt.c_str(), stderr);
    std::fflush(stderr);
#if defined(_WIN32)
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    const bool console = input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode) != 0;
    if (console) {
        SetConsoleMode(input, mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT));
    }
#else
    termios saved;
    const bool console = isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &saved) == 0;
    if (console) {
        termios hidden = saved;
        hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &hidden);
    }
#endif
    const bool ok = static_cast<bool>(std::getline(std::cin, out));
    if (console) {
#if defined(_WIN32)
        SetConsoleMode(input, mode);
#else
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
#endif
        std::fputs("\n", stderr);
    }
    if (!ok) {
        error = "could not read the passphrase";
        return false;
    }
    while (!out.empty() && (out.back() == '\r' || out.back() == '\n')) {
        out.pop_back();
    }
    return true;
}
