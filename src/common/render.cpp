#include "render.h"

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace {

const char* sgr(Tone tone)
{
    switch (tone) {
    case Tone::Dim:
        return "\x1b[90m";
    case Tone::Label:
        return "\x1b[36m";
    case Tone::Good:
        return "\x1b[32m";
    case Tone::Warn:
        return "\x1b[33m";
    case Tone::Bad:
        return "\x1b[31m";
    case Tone::Accent:
        return "\x1b[35m";
    case Tone::Strong:
        return "\x1b[1m";
    case Tone::Plain:
        break;
    }
    return "";
}

std::string cut_utf8(const std::string& text, size_t count)
{
    size_t seen = 0;
    size_t i = 0;
    while (i < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if ((c & 0xC0) != 0x80) {
            if (seen == count) {
                break;
            }
            ++seen;
        }
        ++i;
    }
    return text.substr(0, i);
}

std::string three_digits(double v)
{
    char buffer[32];
    if (v >= 100.0) {
        std::snprintf(buffer, sizeof(buffer), "%.0f", v);
    } else if (v >= 10.0) {
        std::snprintf(buffer, sizeof(buffer), "%.1f", v);
    } else {
        std::snprintf(buffer, sizeof(buffer), "%.2f", v);
    }
    return buffer;
}

std::string scaled(double v, const char* const* units, int count)
{
    int index = 0;
    while (v >= 999.5 && index + 1 < count) {
        v /= 1000.0;
        ++index;
    }
    return three_digits(v) + " " + units[index];
}

}

Row& Row::add(const std::string& text, Tone tone)
{
    if (!text.empty()) {
        segs_.push_back(Seg{text, tone});
    }
    return *this;
}

Row& Row::append(const Row& other)
{
    for (const Seg& seg : other.segs_) {
        segs_.push_back(seg);
    }
    return *this;
}

Row& Row::pad_to(size_t target)
{
    const size_t w = width();
    if (w < target) {
        segs_.push_back(Seg{std::string(target - w, ' '), Tone::Plain});
    }
    return *this;
}

size_t Row::width() const
{
    size_t total = 0;
    for (const Seg& seg : segs_) {
        total += text_width(seg.text);
    }
    return total;
}

void Row::truncate(size_t max_width)
{
    size_t used = 0;
    for (size_t i = 0; i < segs_.size(); ++i) {
        const size_t w = text_width(segs_[i].text);
        if (used + w > max_width) {
            segs_[i].text = cut_utf8(segs_[i].text, max_width - used);
            segs_.resize(i + 1);
            return;
        }
        used += w;
    }
}

std::string Row::render(bool color) const
{
    std::string out;
    for (const Seg& seg : segs_) {
        if (color && seg.tone != Tone::Plain) {
            out += sgr(seg.tone);
            out += seg.text;
            out += "\x1b[0m";
        } else {
            out += seg.text;
        }
    }
    return out;
}

Glyphs make_glyphs(bool unicode)
{
    Glyphs g;
    g.unicode = unicode;
    if (unicode) {
        g.rule = "\xE2\x94\x80";
        g.bar_on = "\xE2\x96\x88";
        g.bar_off = "\xE2\x96\x91";
        g.dot = "\xE2\x97\x8F";
        g.sep = "\xC2\xB7";
        g.degree = "\xC2\xB0" "C";
        g.ellipsis = "\xE2\x80\xA6";
        g.spark[0] = "\xE2\x96\x81";
        g.spark[1] = "\xE2\x96\x82";
        g.spark[2] = "\xE2\x96\x83";
        g.spark[3] = "\xE2\x96\x84";
        g.spark[4] = "\xE2\x96\x85";
        g.spark[5] = "\xE2\x96\x86";
        g.spark[6] = "\xE2\x96\x87";
        g.spark[7] = "\xE2\x96\x88";
    } else {
        g.rule = "-";
        g.bar_on = "#";
        g.bar_off = ".";
        g.dot = "*";
        g.sep = "|";
        g.degree = " C";
        g.ellipsis = "...";
        g.spark[0] = "_";
        g.spark[1] = ".";
        g.spark[2] = "-";
        g.spark[3] = "=";
        g.spark[4] = "+";
        g.spark[5] = "*";
        g.spark[6] = "#";
        g.spark[7] = "@";
    }
    return g;
}

size_t text_width(const std::string& utf8)
{
    size_t count = 0;
    for (char ch : utf8) {
        if ((static_cast<unsigned char>(ch) & 0xC0) != 0x80) {
            ++count;
        }
    }
    return count;
}

std::string repeat(const std::string& text, size_t count)
{
    std::string out;
    out.reserve(text.size() * count);
    for (size_t i = 0; i < count; ++i) {
        out += text;
    }
    return out;
}

std::string format_rate(double hashes_per_second)
{
    static const char* const kUnits[] = {"H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s"};
    if (!std::isfinite(hashes_per_second) || hashes_per_second <= 0.0) {
        return "0 H/s";
    }
    return scaled(hashes_per_second, kUnits, 6);
}

std::string format_efficiency(double hashes_per_joule)
{
    static const char* const kUnits[] = {"H/J", "kH/J", "MH/J", "GH/J", "TH/J", "PH/J"};
    if (!std::isfinite(hashes_per_joule) || hashes_per_joule <= 0.0) {
        return "0 H/J";
    }
    return scaled(hashes_per_joule, kUnits, 6);
}

std::string format_si(double value)
{
    static const char* const kUnits[] = {"", "k", "M", "G", "T", "P", "E"};
    if (!std::isfinite(value) || value <= 0.0) {
        return "0";
    }
    if (value < 1000.0) {
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "%.0f", value);
        return buffer;
    }
    int index = 0;
    while (value >= 999.5 && index + 1 < 7) {
        value /= 1000.0;
        ++index;
    }
    return three_digits(value) + kUnits[index];
}

std::string format_clock(double seconds)
{
    long long total = seconds > 0.0 ? static_cast<long long>(seconds) : 0;
    const long long days = total / 86400;
    const long long hours = (total % 86400) / 3600;
    const long long minutes = (total % 3600) / 60;
    const long long secs = total % 60;
    char buffer[64];
    if (days > 0) {
        std::snprintf(buffer, sizeof(buffer), "%lldd %02lld:%02lld:%02lld", days, hours, minutes, secs);
    } else {
        std::snprintf(buffer, sizeof(buffer), "%02lld:%02lld:%02lld", hours, minutes, secs);
    }
    return buffer;
}

std::string format_energy(double joules)
{
    if (!std::isfinite(joules) || joules < 0.0) {
        joules = 0.0;
    }
    const double wh = joules / 3600.0;
    char buffer[48];
    if (wh >= 1000.0) {
        std::snprintf(buffer, sizeof(buffer), "%.3f kWh", wh / 1000.0);
    } else if (wh >= 100.0) {
        std::snprintf(buffer, sizeof(buffer), "%.0f Wh", wh);
    } else if (wh >= 10.0) {
        std::snprintf(buffer, sizeof(buffer), "%.1f Wh", wh);
    } else {
        std::snprintf(buffer, sizeof(buffer), "%.2f Wh", wh);
    }
    return buffer;
}

std::string format_watts(double watts)
{
    char buffer[32];
    if (watts >= 100.0) {
        std::snprintf(buffer, sizeof(buffer), "%.0f W", watts);
    } else {
        std::snprintf(buffer, sizeof(buffer), "%.1f W", watts);
    }
    return buffer;
}

std::string bar(double fraction, size_t width, const Glyphs& glyphs)
{
    if (!(fraction > 0.0)) {
        fraction = 0.0;
    }
    if (fraction > 1.0) {
        fraction = 1.0;
    }
    const size_t on = static_cast<size_t>(std::lround(fraction * static_cast<double>(width)));
    std::string out;
    for (size_t i = 0; i < width; ++i) {
        out += i < on ? glyphs.bar_on : glyphs.bar_off;
    }
    return out;
}

std::string sparkline(const std::vector<double>& values, size_t width, const Glyphs& glyphs, double lo, double hi)
{
    std::vector<double> cells(width, std::nan(""));
    if (!values.empty() && width > 0) {
        if (values.size() <= width) {
            const size_t offset = width - values.size();
            for (size_t i = 0; i < values.size(); ++i) {
                cells[offset + i] = values[i];
            }
        } else {
            for (size_t i = 0; i < width; ++i) {
                const size_t a = i * values.size() / width;
                size_t b = (i + 1) * values.size() / width;
                if (b <= a) {
                    b = a + 1;
                }
                double sum = 0.0;
                for (size_t k = a; k < b; ++k) {
                    sum += values[k];
                }
                cells[i] = sum / static_cast<double>(b - a);
            }
        }
    }
    std::string out;
    for (double v : cells) {
        if (std::isnan(v)) {
            out += " ";
            continue;
        }
        int level = 3;
        if (hi > lo) {
            const double f = std::clamp((v - lo) / (hi - lo), 0.0, 1.0);
            level = static_cast<int>(std::lround(f * 7.0));
        }
        out += glyphs.spark[level];
    }
    return out;
}
