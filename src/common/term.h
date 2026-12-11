#pragma once

#include <string>
#include <string_view>

namespace term {

constexpr int kKeyNone = 0;
constexpr int kKeyTab = 9;
constexpr int kKeyLeft = 1001;
constexpr int kKeyRight = 1002;

std::string env(const char* name);
bool stdin_is_tty();
bool stdout_is_tty();
bool stderr_is_tty();
bool enable_vt();
void restore_vt();
void size(int& columns, int& rows);
bool prefers_unicode();
bool color_allowed();
bool input_begin();
void input_end();
int input_poll();
void write_out(std::string_view text);
void write_err(std::string_view text);

}
