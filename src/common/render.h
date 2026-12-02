#pragma once

#include <cstddef>
#include <string>
#include <vector>

enum class Tone { Plain, Dim, Label, Good, Warn, Bad, Accent, Strong };

struct Seg {
    std::string text;
    Tone tone;
};

class Row {
public:
    Row& add(const std::string& text, Tone tone = Tone::Plain);
    Row& append(const Row& other);
    Row& pad_to(size_t width);
    size_t width() const;
    void truncate(size_t max_width);
    std::string render(bool color) const;
    bool empty() const { return segs_.empty(); }

private:
    std::vector<Seg> segs_;
};

struct Glyphs {
    bool unicode = false;
    std::string rule;
    std::string bar_on;
    std::string bar_off;
    std::string dot;
    std::string sep;
    std::string degree;
    std::string ellipsis;
    std::string spark[8];
};

Glyphs make_glyphs(bool unicode);

size_t text_width(const std::string& utf8);
std::string repeat(const std::string& text, size_t count);

std::string format_rate(double hashes_per_second);
std::string format_efficiency(double hashes_per_joule);
std::string format_si(double value);
std::string format_clock(double seconds);
std::string format_energy(double joules);
std::string format_watts(double watts);

std::string bar(double fraction, size_t width, const Glyphs& glyphs);
std::string sparkline(const std::vector<double>& values, size_t width, const Glyphs& glyphs, double lo, double hi);
