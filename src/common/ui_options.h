#pragma once

#include <iosfwd>
#include <string>
#include <vector>

enum class UiMode { Auto, Dashboard, Plain };

struct UiOptions {
    UiMode mode = UiMode::Auto;
    int refresh_ms = 250;
    bool color = true;
    int unicode = -1;
    bool voltage_probe = true;
    double duration_seconds = 0.0;
    std::string log_path;
};

bool extract_ui_options(std::vector<std::string>& args, UiOptions& options, std::string& error);
bool parse_duration(const std::string& text, double& seconds);
void print_ui_usage(std::ostream& out);
UiOptions& global_ui_options();
