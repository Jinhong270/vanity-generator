#include "session.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdio>

#include "format.h"
#include "secure.h"
#include "term.h"
#include "version.h"

namespace {

std::atomic<bool> g_stop{false};

static_assert(std::atomic<bool>::is_always_lock_free, "the stop flag must be usable from a signal handler");

const char kLogHeader[] =
    "time_s,speed_hs,avg_speed_hs,power_w,voltage_v,temp_c,fan_pct,sm_mhz,mem_mhz,gpu_util_pct,mem_util_pct,"
    "efficiency_hj,energy_j,paused\n";

double seconds_between(std::chrono::steady_clock::time_point a, std::chrono::steady_clock::time_point b)
{
    return std::chrono::duration<double>(b - a).count();
}

std::string fmt(const char* format, double value)
{
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), format, value);
    return buffer;
}

std::string percent(double fraction)
{
    return fmt("%.0f%%", fraction * 100.0);
}

Tone load_tone(double fraction)
{
    if (fraction >= 0.95) {
        return Tone::Bad;
    }
    if (fraction >= 0.80) {
        return Tone::Warn;
    }
    return Tone::Good;
}

Tone temperature_tone(double temp, double limit)
{
    if (temp >= limit - 4.0) {
        return Tone::Bad;
    }
    if (temp >= limit - 12.0) {
        return Tone::Warn;
    }
    return Tone::Good;
}

void push_history(std::vector<double>& series, double value)
{
    series.push_back(value);
    if (series.size() > 900) {
        series.erase(series.begin(), series.begin() + static_cast<std::ptrdiff_t>(series.size() - 900));
    }
}

std::vector<double> tail(const std::vector<double>& series, size_t count)
{
    if (series.size() <= count) {
        return series;
    }
    return std::vector<double>(series.end() - static_cast<std::ptrdiff_t>(count), series.end());
}

std::string csv_value(bool ok, double value, int precision)
{
    if (!ok) {
        return std::string();
    }
    char buffer[48];
    std::snprintf(buffer, sizeof(buffer), "%.*f", precision, value);
    return buffer;
}

}

void request_stop()
{
    g_stop.store(true);
}

bool stop_requested()
{
    return g_stop.load();
}

bool dashboard_available(const UiOptions& options)
{
    if (options.mode == UiMode::Plain || !term::stderr_is_tty() || !term::enable_vt()) {
        return false;
    }
    int columns = 0;
    int rows = 0;
    term::size(columns, rows);
    return columns >= 50 && rows >= 8;
}

void Session::Stat::add(double value)
{
    last = value;
    if (count == 0 || value < min) {
        min = value;
    }
    if (count == 0 || value > max) {
        max = value;
    }
    sum += value;
    ++count;
}

double Session::Stat::avg() const
{
    return count == 0 ? 0.0 : sum / static_cast<double>(count);
}

Session::Session(const SessionConfig& config) : cfg_(config)
{
    notes_ = config.notes;
}

Session::~Session()
{
    if (started_ && !finished_) {
        finish(false);
    }
}

bool Session::start()
{
    if (started_) {
        return true;
    }
    started_ = true;
    stdout_tty_ = term::stdout_is_tty();
    stderr_tty_ = term::stderr_is_tty();
    color_ = cfg_.ui.color && term::color_allowed() && stderr_tty_;
    glyphs_ = make_glyphs(cfg_.ui.unicode < 0 ? term::prefers_unicode() : cfg_.ui.unicode == 1);

    const int nvml_index = cfg_.gpu.opencl ? -1 : cfg_.device_index;
    const bool opened = cfg_.gpu.nvidia && telemetry_.open(cfg_.gpu.pci_bus_id, nvml_index, cfg_.ui.voltage_probe);
    if (!opened && cfg_.hardware_only) {
        error_ = telemetry_.info().note;
        finished_ = true;
        return false;
    }

    dashboard_ = dashboard_available(cfg_.ui);
    if (cfg_.ui.mode == UiMode::Dashboard && !dashboard_) {
        term::write_err("note: the dashboard needs an interactive terminal of at least 50 x 8; using the plain progress line\n");
    }
    keys_ = dashboard_ && term::stdin_is_tty() && term::input_begin();

    if (!cfg_.ui.log_path.empty()) {
        std::string error;
        if (!append_private_file(cfg_.ui.log_path, std::string(kLogHeader), error)) {
            log_failed_ = true;
            term::write_err("warning: telemetry log disabled: " + error + "\n");
        }
    }

    start_ = Clock::now();
    last_plain_ = start_;
    if (dashboard_) {
        term::write_err("\x1b[?25l");
    }
    ui_thread_ = std::thread(&Session::ui_loop, this);
    return true;
}

void Session::finish(bool failed)
{
    if (finished_) {
        return;
    }
    finished_ = true;
    if (!started_) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ui_quit_ = true;
    }
    cv_.notify_all();
    if (ui_thread_.joinable()) {
        ui_thread_.join();
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        finalize_locked(Clock::now());
        flush_log_locked(true);
    }
    {
        std::lock_guard<std::mutex> io(io_mutex_);
        if (dashboard_) {
            erase_panel_locked();
            term::write_err("\x1b[?25h");
        } else {
            clear_plain_line_locked();
        }
    }
    term::input_end();
    term::restore_vt();
    print_summary(failed);
    telemetry_.close();
}

void Session::add_work(double count)
{
    std::lock_guard<std::mutex> lock(work_mutex_);
    work_ += count;
}

double Session::read_work() const
{
    std::lock_guard<std::mutex> lock(work_mutex_);
    return work_;
}

void Session::add_match(const std::string& label)
{
    std::lock_guard<std::mutex> lock(mutex_);
    MatchRecord record;
    record.index = static_cast<uint32_t>(matches_.size() + 1);
    record.at_seconds = active_seconds_locked(Clock::now());
    record.label = label;
    matches_.push_back(record);
}

void Session::add_note(const std::string& text)
{
    std::lock_guard<std::mutex> lock(mutex_);
    notes_.push_back(text);
}

void Session::set_detail(const std::string& name, const std::string& value)
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& entry : details_) {
        if (entry.first == name) {
            entry.second = value;
            return;
        }
    }
    details_.emplace_back(name, value);
}

void Session::wait_if_paused()
{
    while (paused_.load() && !stop_requested()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
}

double Session::active_seconds_locked(Clock::time_point now) const
{
    const double wall = seconds_between(start_, now);
    const double paused_now = paused_.load() ? seconds_between(pause_started_, now) : 0.0;
    return std::max(0.0, wall - paused_total_ - paused_now);
}

void Session::print(std::string_view text)
{
    std::lock_guard<std::mutex> io(io_mutex_);
    const bool shared = dashboard_ && stdout_tty_;
    if (shared) {
        erase_panel_locked();
    } else {
        clear_plain_line_locked();
    }
    term::write_out(text);
    if (text.empty() || text.back() != '\n') {
        term::write_out("\n");
    }
    if (shared) {
        draw_locked();
    }
}

void Session::warn(const std::string& text)
{
    std::lock_guard<std::mutex> io(io_mutex_);
    if (dashboard_) {
        erase_panel_locked();
    } else {
        clear_plain_line_locked();
    }
    term::write_err(text + "\n");
    if (dashboard_) {
        draw_locked();
    }
}

void Session::draw(const std::vector<Row>& rows)
{
    std::lock_guard<std::mutex> io(io_mutex_);
    last_rows_ = rows;
    draw_locked();
}

void Session::draw_locked()
{
    if (last_rows_.empty()) {
        return;
    }
    std::string frame;
    if (panel_lines_ > 0) {
        frame += "\x1b[" + std::to_string(panel_lines_) + "A\r";
    }
    for (const Row& row : last_rows_) {
        frame += row.render(color_);
        frame += "\x1b[K\n";
    }
    frame += "\x1b[J";
    panel_lines_ = last_rows_.size();
    term::write_err(frame);
}

void Session::erase_panel_locked()
{
    if (panel_lines_ > 0) {
        term::write_err("\x1b[" + std::to_string(panel_lines_) + "A\r\x1b[J");
        panel_lines_ = 0;
    }
}

void Session::clear_plain_line_locked()
{
    if (plain_line_len_ > 0) {
        term::write_err("\r" + std::string(plain_line_len_, ' ') + "\r");
        plain_line_len_ = 0;
    }
}

void Session::write_plain_line(const std::string& line)
{
    std::lock_guard<std::mutex> io(io_mutex_);
    if (stderr_tty_) {
        std::string text = "\r" + line;
        if (line.size() < plain_line_len_) {
            text += std::string(plain_line_len_ - line.size(), ' ');
        }
        plain_line_len_ = std::max(plain_line_len_, line.size());
        term::write_err(text);
    } else {
        term::write_err(line + "\n");
    }
}

void Session::ui_loop()
{
    const auto period = std::chrono::milliseconds(std::clamp(cfg_.ui.refresh_ms, 100, 5000));
    auto next = Clock::now();
    for (;;) {
        tick();
        next += period;
        const auto now = Clock::now();
        if (next < now) {
            next = now;
        }
        std::unique_lock<std::mutex> lock(mutex_);
        if (cv_.wait_until(lock, next, [this] { return ui_quit_; })) {
            return;
        }
    }
}

void Session::tick()
{
    std::vector<int> keys;
    if (keys_) {
        for (int key = term::input_poll(); key != term::kKeyNone; key = term::input_poll()) {
            keys.push_back(key);
        }
    }
    const TelemetrySample hw = telemetry_.sample();
    const auto now = Clock::now();
    int columns = 100;
    int rows = 30;
    if (dashboard_) {
        term::size(columns, rows);
    }
    std::vector<Row> frame;
    std::string line;
    bool show_line = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        apply_keys_locked(keys, now);
        update_locked(now, hw);
        if (dashboard_) {
            frame = build_frame_locked(columns, rows);
        } else if (seconds_between(last_plain_, now) >= (stderr_tty_ ? 1.0 : 10.0)) {
            last_plain_ = now;
            line = plain_line_locked();
            show_line = true;
        }
    }
    if (dashboard_) {
        draw(frame);
    } else if (show_line) {
        write_plain_line(line);
    }
}

void Session::apply_keys_locked(const std::vector<int>& keys, Clock::time_point now)
{
    for (int key : keys) {
        const int view = view_.load();
        if (key == 'q' || key == 'Q') {
            request_stop();
        } else if ((key == 'p' || key == 'P') && !cfg_.hardware_only) {
            toggle_pause_locked(now);
        } else if (key == '1') {
            set_view(0);
        } else if (key == '2') {
            set_view(1);
        } else if (key == '3' && !cfg_.hardware_only) {
            set_view(2);
        } else if (key == 'h' || key == 'H') {
            set_view(view == 3 ? previous_view_ : 3);
        } else if (key == term::kKeyTab || key == term::kKeyRight) {
            set_view(next_view(view, 1));
        } else if (key == term::kKeyLeft) {
            set_view(next_view(view, -1));
        }
    }
}

void Session::toggle_pause_locked(Clock::time_point now)
{
    if (paused_.load()) {
        paused_total_ += seconds_between(pause_started_, now);
        paused_.store(false);
        window_.clear();
    } else {
        pause_started_ = now;
        paused_.store(true);
    }
}

void Session::set_view(int target)
{
    const int current = view_.load();
    if (target == 3 && current != 3) {
        previous_view_ = current;
    }
    view_.store(target);
}

int Session::next_view(int current, int direction) const
{
    if (current == 3) {
        return previous_view_;
    }
    const int count = cfg_.hardware_only ? 2 : 3;
    return (current + direction + count) % count;
}

void Session::update_locked(Clock::time_point now, const TelemetrySample& hw)
{
    const double wall = seconds_between(start_, now);
    const double dt = std::max(0.0, wall - last_wall_);
    last_wall_ = wall;
    const bool paused = paused_.load();
    const double paused_now = paused ? seconds_between(pause_started_, now) : 0.0;
    active_ = std::max(0.0, wall - paused_total_ - paused_now);
    hw_ = hw;
    work_now_ = read_work();

    if (!paused) {
        window_.push_back(Point{active_, work_now_});
        while (window_.size() > 2 && window_.front().t < active_ - 6.0) {
            window_.pop_front();
        }
    }
    rate_now_ = 0.0;
    if (!paused && window_.size() >= 2) {
        const Point* base = &window_.front();
        for (const Point& point : window_) {
            if (point.t >= active_ - 3.0) {
                base = &point;
                break;
            }
        }
        const double span = active_ - base->t;
        if (span > 0.4) {
            rate_now_ = std::max(0.0, (work_now_ - base->w) / span);
        }
    }
    rate_avg_ = active_ > 0.5 ? work_now_ / active_ : 0.0;
    if (active_ > 1.0) {
        rate_peak_ = std::max(rate_peak_, rate_now_);
    }

    if (hw.power_w.ok) {
        power_window_.emplace_back(wall, hw.power_w.value);
    }
    while (!power_window_.empty() && power_window_.front().first < wall - 3.0) {
        power_window_.pop_front();
    }
    double power_mean = 0.0;
    for (const auto& sample : power_window_) {
        power_mean += sample.second;
    }
    if (!power_window_.empty()) {
        power_mean /= static_cast<double>(power_window_.size());
    }
    eff_now_ok_ = !paused && hw.power_w.ok && rate_now_ > 0.0 && power_mean > 1.0;
    eff_now_ = eff_now_ok_ ? rate_now_ / power_mean : 0.0;
    if (eff_now_ok_ && active_ > 1.0) {
        eff_best_ = std::max(eff_best_, eff_now_);
    }

    if (hw.energy_j.ok) {
        if (!energy_prev_set_) {
            energy_prev_ = hw.energy_j.value;
            energy_prev_set_ = true;
        }
        const double delta = hw.energy_j.value - energy_prev_;
        energy_prev_ = hw.energy_j.value;
        if (delta > 0.0 && !paused && !was_paused_) {
            energy_active_ += delta;
        }
        energy_ok_ = true;
        energy_counter_ = true;
    } else if (hw.power_w.ok) {
        if (!paused && !was_paused_) {
            energy_active_ += hw.power_w.value * dt;
        }
        energy_ok_ = true;
    }
    was_paused_ = paused;
    eff_avg_ok_ = energy_ok_ && energy_active_ > 1.0 && work_now_ > 0.0;
    eff_avg_ = eff_avg_ok_ ? work_now_ / energy_active_ : 0.0;

    if (hw.power_w.ok) {
        power_.add(hw.power_w.value);
    }
    if (hw.voltage_v.ok) {
        volt_.add(hw.voltage_v.value);
    }
    if (hw.temp_c.ok) {
        temp_.add(hw.temp_c.value);
    }
    if (hw.fan_pct.ok) {
        fan_.add(hw.fan_pct.value);
    }
    if (hw.sm_mhz.ok) {
        sm_.add(hw.sm_mhz.value);
    }
    if (hw.mem_mhz.ok) {
        mem_.add(hw.mem_mhz.value);
    }
    if (hw.util_gpu.ok) {
        util_.add(hw.util_gpu.value);
    }
    if (hw.util_mem.ok) {
        memutil_.add(hw.util_mem.value);
    }
    if (hw.vram_used_mb.ok) {
        vram_.add(hw.vram_used_mb.value);
    }
    throttle_seen_ |= hw.throttle_mask & 0xECull;

    if (wall - last_second_ >= 1.0) {
        last_second_ = wall;
        push_history(speed_hist_, rate_now_);
        if (hw.power_w.ok) {
            push_history(power_hist_, hw.power_w.value);
            push_history(eff_hist_, eff_now_ok_ ? eff_now_ : 0.0);
        }
        if (hw.voltage_v.ok) {
            push_history(volt_hist_, hw.voltage_v.value);
        }
        if (hw.temp_c.ok) {
            push_history(temp_hist_, hw.temp_c.value);
        }
        log_row_locked(wall);
    }

    if (cfg_.ui.duration_seconds > 0.0 && active_ >= cfg_.ui.duration_seconds && !ended_by_duration_.load()) {
        ended_by_duration_.store(true);
        request_stop();
    }
}

void Session::finalize_locked(Clock::time_point now)
{
    const double wall = seconds_between(start_, now);
    last_wall_ = wall;
    active_ = active_seconds_locked(now);
    work_now_ = read_work();
    rate_avg_ = active_ > 0.0 ? work_now_ / active_ : 0.0;
    rate_peak_ = std::max(rate_peak_, rate_avg_);
    eff_avg_ok_ = energy_ok_ && energy_active_ > 1.0 && work_now_ > 0.0;
    eff_avg_ = eff_avg_ok_ ? work_now_ / energy_active_ : 0.0;
    eff_best_ = std::max(eff_best_, eff_avg_);
}

void Session::log_row_locked(double wall)
{
    if (cfg_.ui.log_path.empty() || log_failed_) {
        return;
    }
    const bool search = !cfg_.hardware_only;
    std::string row = fmt("%.1f", wall);
    row += "," + csv_value(search, rate_now_, 0);
    row += "," + csv_value(search, rate_avg_, 0);
    row += "," + csv_value(hw_.power_w.ok, hw_.power_w.value, 2);
    row += "," + csv_value(hw_.voltage_v.ok, hw_.voltage_v.value, 3);
    row += "," + csv_value(hw_.temp_c.ok, hw_.temp_c.value, 0);
    row += "," + csv_value(hw_.fan_pct.ok, hw_.fan_pct.value, 0);
    row += "," + csv_value(hw_.sm_mhz.ok, hw_.sm_mhz.value, 0);
    row += "," + csv_value(hw_.mem_mhz.ok, hw_.mem_mhz.value, 0);
    row += "," + csv_value(hw_.util_gpu.ok, hw_.util_gpu.value, 0);
    row += "," + csv_value(hw_.util_mem.ok, hw_.util_mem.value, 0);
    row += "," + csv_value(search && eff_now_ok_, eff_now_, 0);
    row += "," + csv_value(energy_ok_, energy_active_, 1);
    row += paused_.load() ? ",1\n" : ",0\n";
    log_buffer_ += row;
    flush_log_locked(false);
}

void Session::flush_log_locked(bool force)
{
    if (log_buffer_.empty() || log_failed_) {
        return;
    }
    if (!force && last_wall_ - last_flush_ < 5.0) {
        return;
    }
    last_flush_ = last_wall_;
    std::string error;
    if (!append_private_file(cfg_.ui.log_path, log_buffer_, error)) {
        log_failed_ = true;
        warn("warning: telemetry log disabled: " + error);
    }
    log_buffer_.clear();
}

std::string Session::plain_line_locked() const
{
    std::string line = "[" + format_clock(active_) + "]";
    if (!cfg_.hardware_only) {
        line += " " + format_rate(active_ > 3.0 ? rate_now_ : rate_avg_);
    }
    if (hw_.power_w.ok) {
        line += " | " + format_watts(hw_.power_w.value);
    }
    if (hw_.voltage_v.ok) {
        line += " | " + fmt("%.3f V", hw_.voltage_v.value);
    }
    if (!cfg_.hardware_only && eff_now_ok_) {
        line += " | " + format_efficiency(eff_now_);
    }
    if (hw_.temp_c.ok) {
        line += " | " + fmt("%.0f C", hw_.temp_c.value);
    }
    if (!cfg_.hardware_only) {
        line += " | " + format_si(work_now_) + " checked";
        if (cfg_.expected_work > 0.0 && rate_avg_ > 0.0) {
            line += " | ~" + format_duration(cfg_.expected_work / rate_avg_) + " per match expected";
        }
    }
    return line;
}

Session::Layout Session::make_layout(int cols, int rows) const
{
    Layout l;
    l.cols = std::clamp(cols, 50, 140);
    l.rows = std::min(std::max(rows - 1, 6), 40);
    l.compact = l.rows < 16;
    const int graph = l.cols - 59;
    l.graph = graph >= 8 ? static_cast<size_t>(std::min(graph, 36)) : 0;
    return l;
}

std::vector<Row> Session::build_frame_locked(int cols, int rows) const
{
    const Layout l = make_layout(cols, rows);
    std::vector<Row> out;
    switch (view_.load()) {
    case 1:
        out = view_hardware(l);
        break;
    case 2:
        out = cfg_.hardware_only ? view_overview(l) : view_search(l);
        break;
    case 3:
        out = view_help(l);
        break;
    default:
        out = view_overview(l);
        break;
    }
    while (static_cast<int>(out.size()) > l.rows && out.size() > 2) {
        out.erase(out.end() - 2);
    }
    for (Row& row : out) {
        row.truncate(static_cast<size_t>(l.cols - 1));
    }
    return out;
}

Row Session::header_row(const Layout& l) const
{
    Row left;
    left.add(" ");
    left.add(VG_PROGRAM_NAME, Tone::Strong);
    left.add(" v" VG_VERSION_STRING, Tone::Accent);
    left.add(" " + glyphs_.sep + " ", Tone::Dim);
    left.add(cfg_.command);
    if (!cfg_.mode.empty()) {
        left.add(" " + glyphs_.sep + " ", Tone::Dim);
        left.add(cfg_.mode);
    }
    std::string state = "RUNNING";
    Tone tone = Tone::Good;
    if (cfg_.hardware_only) {
        state = "LIVE";
        tone = Tone::Accent;
    }
    if (paused_.load()) {
        state = "PAUSED";
        tone = Tone::Warn;
    }
    if (stop_requested()) {
        state = "STOPPING";
        tone = Tone::Warn;
    }
    Row right;
    right.add(format_clock(active_), Tone::Strong);
    if (cfg_.ui.duration_seconds > 0.0) {
        right.add(" / " + format_clock(cfg_.ui.duration_seconds), Tone::Dim);
    }
    right.add("  ");
    right.add(glyphs_.dot + " " + state, tone);
    const size_t total = static_cast<size_t>(l.cols - 1);
    if (left.width() + right.width() + 2 <= total) {
        left.pad_to(total - right.width());
        left.append(right);
    }
    return left;
}

Row Session::device_row() const
{
    const TelemetryInfo& info = telemetry_.info();
    const std::string name = !info.name.empty() ? info.name : cfg_.gpu.name;
    Row row;
    row.add(" ");
    row.add(name.empty() ? std::string("GPU") : name, Tone::Strong);
    auto part = [&](const std::string& text, Tone tone = Tone::Plain) {
        row.add(" " + glyphs_.sep + " ", Tone::Dim);
        row.add(text, tone);
    };
    if (cfg_.gpu.opencl) {
        part("OpenCL");
    } else if (cfg_.gpu.major > 0) {
        part("CUDA sm_" + std::to_string(cfg_.gpu.major) + std::to_string(cfg_.gpu.minor));
    }
    if (cfg_.gpu.multiprocessors > 0) {
        part(std::to_string(cfg_.gpu.multiprocessors) + (cfg_.gpu.opencl ? " CU" : " SM"));
    }
    if (info.vram_total_mb > 0.0) {
        part(fmt("%.0f GB", info.vram_total_mb / 1024.0));
    } else if (cfg_.gpu.memory_bytes != 0) {
        part(fmt("%.1f GB", cfg_.gpu.memory_bytes / 1073741824.0));
    }
    const int gen = hw_.pcie_gen.ok ? static_cast<int>(hw_.pcie_gen.value) : info.pcie_gen_max;
    const int width = hw_.pcie_width.ok ? static_cast<int>(hw_.pcie_width.value) : info.pcie_width_max;
    if (gen > 0 && width > 0) {
        part("PCIe Gen" + std::to_string(gen) + " x" + std::to_string(width));
    }
    if (!info.driver.empty()) {
        part("driver " + info.driver);
    }
    if (!info.available) {
        part(cfg_.gpu.nvidia ? "no telemetry: " + info.note : "NVML sensors unavailable", Tone::Warn);
    }
    return row;
}

Row Session::rule_row(const Layout& l) const
{
    Row row;
    row.add(" ");
    row.add(repeat(glyphs_.rule, static_cast<size_t>(std::max(l.cols - 3, 1))), Tone::Dim);
    return row;
}

Row Session::footer_row() const
{
    const int view = view_.load();
    Row row;
    row.add(" ");
    struct Tab {
        int id;
        const char* key;
        const char* name;
    };
    static const Tab kTabs[] = {{0, "1", "Overview"}, {1, "2", "Hardware"}, {2, "3", "Search"}};
    for (const Tab& tab : kTabs) {
        if (tab.id == 2 && cfg_.hardware_only) {
            continue;
        }
        row.add(tab.key, view == tab.id ? Tone::Strong : Tone::Label);
        row.add(std::string(" ") + tab.name + "  ", view == tab.id ? Tone::Strong : Tone::Dim);
    }
    row.add("h", view == 3 ? Tone::Strong : Tone::Label);
    row.add(" Help   ", view == 3 ? Tone::Strong : Tone::Dim);
    if (!cfg_.hardware_only) {
        row.add("p", Tone::Label);
        row.add(paused_.load() ? " resume   " : " pause   ", Tone::Dim);
    }
    row.add("q", Tone::Label);
    row.add(" quit", Tone::Dim);
    return row;
}

Row Session::metric_row(const Layout& l, const std::string& label, const std::string& value, Tone value_tone,
                        const std::string& graphic, Tone graphic_tone, const std::string& detail, Tone detail_tone) const
{
    Row row;
    row.add(" ");
    row.add(label, Tone::Label).pad_to(13);
    row.add(value, value_tone).pad_to(26);
    if (l.graph > 0) {
        row.add(graphic, graphic_tone).pad_to(26 + l.graph + 2);
    }
    row.add(detail, detail_tone);
    return row;
}

Row Session::text_row(const std::string& label, const std::string& text, Tone tone) const
{
    Row row;
    row.add(" ");
    row.add(label, Tone::Label).pad_to(13);
    row.add(text, tone);
    return row;
}

std::string Session::eta_text() const
{
    const double rate = (active_ > 5.0 && rate_avg_ > 0.0) ? rate_avg_ : rate_now_;
    if (cfg_.expected_work <= 0.0 || rate <= 0.0) {
        return "n/a";
    }
    const double mean = cfg_.expected_work / rate;
    return "mean " + format_duration(mean) + " " + glyphs_.sep + " median " + format_duration(mean * 0.6931) + " " +
           glyphs_.sep + " 90% within " + format_duration(mean * 2.3026);
}

std::string Session::voltage_note() const
{
    switch (hw_.voltage_state) {
    case VoltageState::Ok:
        return "read through nvidia-smi";
    case VoltageState::Pending:
        return "asking nvidia-smi";
    case VoltageState::Unavailable:
        return "not reported by this driver";
    case VoltageState::Off:
        break;
    }
    if (!cfg_.ui.voltage_probe) {
        return "disabled with --voltage off";
    }
    if (!telemetry_.is_open()) {
        return "no telemetry";
    }
    return "nvidia-smi was not found";
}

std::vector<Row> Session::view_overview(const Layout& l) const
{
    std::vector<Row> rows;
    const bool paused = paused_.load();
    const std::string& sep = glyphs_.sep;
    const TelemetryInfo& info = telemetry_.info();
    const bool telemetry = telemetry_.is_open();
    rows.push_back(header_row(l));
    if (!l.compact) {
        rows.push_back(device_row());
        rows.push_back(rule_row(l));
    }

    if (!cfg_.hardware_only) {
        const std::vector<double> history = tail(speed_hist_, 120);
        double top = 0.0;
        for (double v : history) {
            top = std::max(top, v);
        }
        const std::string value = paused ? std::string("paused") : (active_ < 1.0 ? glyphs_.ellipsis : format_rate(rate_now_));
        rows.push_back(metric_row(l, "SPEED", value, paused ? Tone::Warn : Tone::Strong,
                                  sparkline(history, l.graph, glyphs_, 0.0, top), Tone::Accent,
                                  "avg " + format_rate(rate_avg_) + " " + sep + " peak " + format_rate(rate_peak_), Tone::Plain));
    }

    {
        std::string value = "n/a";
        Tone value_tone = Tone::Dim;
        std::string graphic;
        Tone graphic_tone = Tone::Good;
        std::string detail = telemetry ? "no power sensor" : "no telemetry";
        if (hw_.power_w.ok) {
            const double limit = hw_.power_limit_w.ok ? hw_.power_limit_w.value : 0.0;
            const double fraction = limit > 0.0 ? hw_.power_w.value / limit : 0.0;
            value = format_watts(hw_.power_w.value);
            value_tone = Tone::Strong;
            graphic = bar(fraction, l.graph, glyphs_);
            graphic_tone = load_tone(fraction);
            detail = limit > 0.0 ? percent(fraction) + " of " + format_watts(limit) + " limit" : std::string("power limit not reported");
        }
        rows.push_back(metric_row(l, "POWER", value, value_tone, graphic, graphic_tone, detail, Tone::Plain));
    }

    {
        std::string value = "n/a";
        Tone value_tone = Tone::Dim;
        std::string graphic;
        std::string detail = voltage_note();
        Tone detail_tone = Tone::Dim;
        if (hw_.voltage_v.ok) {
            double lo = volt_.min;
            double hi = volt_.max;
            if (hi - lo < 0.05) {
                const double mid = (hi + lo) / 2.0;
                lo = mid - 0.025;
                hi = mid + 0.025;
            }
            value = fmt("%.3f V", hw_.voltage_v.value);
            value_tone = Tone::Strong;
            graphic = sparkline(tail(volt_hist_, 120), l.graph, glyphs_, lo, hi);
            detail = "min " + fmt("%.3f", volt_.min) + " " + sep + " max " + fmt("%.3f V", volt_.max);
            detail_tone = Tone::Plain;
        } else if (hw_.voltage_state == VoltageState::Pending) {
            value = glyphs_.ellipsis;
        }
        rows.push_back(metric_row(l, "VOLTAGE", value, value_tone, graphic, Tone::Accent, detail, detail_tone));
    }

    if (!cfg_.hardware_only) {
        std::string value = "n/a";
        Tone value_tone = Tone::Dim;
        std::string graphic;
        std::string detail = telemetry ? "needs a power sensor" : "needs telemetry";
        Tone detail_tone = Tone::Dim;
        if (hw_.power_w.ok) {
            double top = 0.0;
            const std::vector<double> history = tail(eff_hist_, 120);
            for (double v : history) {
                top = std::max(top, v);
            }
            value = eff_now_ok_ ? format_efficiency(eff_now_) : (paused ? std::string("paused") : glyphs_.ellipsis);
            value_tone = eff_now_ok_ ? Tone::Strong : (paused ? Tone::Warn : Tone::Dim);
            graphic = sparkline(history, l.graph, glyphs_, 0.0, top);
            detail = eff_avg_ok_ ? "avg " + format_efficiency(eff_avg_) + " " + sep + " best " + format_efficiency(eff_best_)
                                 : std::string("collecting energy data");
            detail_tone = Tone::Plain;
        }
        rows.push_back(metric_row(l, "EFFICIENCY", value, value_tone, graphic, Tone::Accent, detail, detail_tone));
    }

    {
        std::string value = "n/a";
        Tone value_tone = Tone::Dim;
        std::string graphic;
        Tone graphic_tone = Tone::Good;
        std::string detail = telemetry ? "no temperature sensor" : "no telemetry";
        if (hw_.temp_c.ok) {
            const double limit = info.temp_slowdown_c > 0.0 ? info.temp_slowdown_c : 90.0;
            value = fmt("%.0f", hw_.temp_c.value) + glyphs_.degree;
            value_tone = Tone::Strong;
            graphic = bar(hw_.temp_c.value / limit, l.graph, glyphs_);
            graphic_tone = temperature_tone(hw_.temp_c.value, limit);
            detail = (info.temp_slowdown_c > 0.0 ? "slowdown at " + fmt("%.0f", info.temp_slowdown_c) + glyphs_.degree
                                                 : std::string("slowdown limit unknown")) +
                     (hw_.fan_pct.ok ? " " + sep + " fan " + fmt("%.0f%%", hw_.fan_pct.value) : std::string());
        }
        rows.push_back(metric_row(l, "TEMPERATURE", value, value_tone, graphic, graphic_tone, detail, Tone::Plain));
    }

    if (cfg_.hardware_only) {
        if (hw_.util_gpu.ok) {
            const double fraction = hw_.util_gpu.value / 100.0;
            rows.push_back(metric_row(l, "GPU LOAD", fmt("%.0f%%", hw_.util_gpu.value), Tone::Strong,
                                      bar(fraction, l.graph, glyphs_), load_tone(fraction),
                                      hw_.util_mem.ok ? "memory controller " + fmt("%.0f%%", hw_.util_mem.value) : std::string(),
                                      Tone::Plain));
        }
        if (hw_.vram_used_mb.ok && info.vram_total_mb > 0.0) {
            const double fraction = hw_.vram_used_mb.value / info.vram_total_mb;
            rows.push_back(metric_row(l, "VRAM", fmt("%.1f GB", hw_.vram_used_mb.value / 1024.0), Tone::Strong,
                                      bar(fraction, l.graph, glyphs_), load_tone(fraction),
                                      "of " + fmt("%.0f GB", info.vram_total_mb / 1024.0), Tone::Plain));
        }
    }

    if (!l.compact) {
        Row clocks;
        clocks.add(" ");
        clocks.add("CLOCKS", Tone::Label).pad_to(13);
        bool any = false;
        auto item = [&](const std::string& name, const std::string& value) {
            if (any) {
                clocks.add("  ");
            }
            clocks.add(name + " ", Tone::Dim);
            clocks.add(value);
            any = true;
        };
        if (hw_.sm_mhz.ok) {
            item("SM", fmt("%.0f MHz", hw_.sm_mhz.value));
        }
        if (hw_.mem_mhz.ok) {
            item("MEM", fmt("%.0f MHz", hw_.mem_mhz.value));
        }
        if (!cfg_.hardware_only && hw_.util_gpu.ok) {
            item("LOAD", fmt("%.0f%%", hw_.util_gpu.value));
        }
        if (hw_.pstate.ok) {
            item("PSTATE", "P" + fmt("%.0f", hw_.pstate.value));
        }
        if (!any) {
            clocks.add("n/a", Tone::Dim);
        }
        rows.push_back(clocks);

        if (hw_.throttle_ok) {
            Row throttle;
            throttle.add(" ");
            throttle.add("THROTTLE", Tone::Label).pad_to(13);
            const std::vector<ThrottleReason> reasons = decode_throttle(hw_.throttle_mask);
            if (reasons.empty()) {
                throttle.add("none", Tone::Good);
            }
            for (size_t i = 0; i < reasons.size(); ++i) {
                if (i > 0) {
                    throttle.add(", ", Tone::Dim);
                }
                throttle.add(reasons[i].name, reasons[i].severity == 2 ? Tone::Bad : (reasons[i].severity == 1 ? Tone::Warn : Tone::Dim));
            }
            rows.push_back(throttle);
        }
    }

    if (!cfg_.hardware_only && !l.compact) {
        rows.push_back(rule_row(l));
        std::string found = std::to_string(matches_.size());
        if (cfg_.wanted > 0) {
            found += "/" + std::to_string(cfg_.wanted);
        }
        rows.push_back(text_row("SEARCH", "checked " + format_si(work_now_) + " " + sep + " found " + found + " " + sep + " expect " +
                                              format_si(cfg_.expected_work) + " per match"));
        rows.push_back(text_row("ETA", eta_text()));
        if (!matches_.empty()) {
            const MatchRecord& last = matches_.back();
            rows.push_back(text_row("LAST MATCH", "#" + std::to_string(last.index) + "  " + format_clock(last.at_seconds) + "  " + last.label,
                                    Tone::Good));
        }
        rows.push_back(rule_row(l));
    }
    rows.push_back(footer_row());
    return rows;
}

std::vector<Row> Session::view_hardware(const Layout& l) const
{
    std::vector<Row> rows;
    const std::string& sep = glyphs_.sep;
    const TelemetryInfo& info = telemetry_.info();
    rows.push_back(header_row(l));
    rows.push_back(device_row());
    rows.push_back(rule_row(l));

    Row head;
    head.add(" ");
    head.add("METRIC", Tone::Dim).pad_to(18);
    head.add("NOW", Tone::Dim).pad_to(31);
    head.add("MIN", Tone::Dim).pad_to(44);
    head.add("AVG", Tone::Dim).pad_to(57);
    head.add("MAX", Tone::Dim);
    rows.push_back(head);

    auto stat_row = [&](const std::string& label, const Stat& stat, const std::string& format, const Metric& now) {
        Row row;
        row.add(" ");
        row.add(label, Tone::Label).pad_to(18);
        if (now.ok) {
            row.add(fmt(format.c_str(), now.value), Tone::Strong);
        } else {
            row.add("n/a", Tone::Dim);
        }
        row.pad_to(31);
        if (stat.count == 0) {
            row.add("n/a", Tone::Dim).pad_to(44);
            row.add("n/a", Tone::Dim).pad_to(57);
            row.add("n/a", Tone::Dim);
        } else {
            row.add(fmt(format.c_str(), stat.min)).pad_to(44);
            row.add(fmt(format.c_str(), stat.avg())).pad_to(57);
            row.add(fmt(format.c_str(), stat.max));
        }
        rows.push_back(row);
    };
    stat_row("Board power", power_, "%.1f W", hw_.power_w);
    stat_row("Voltage", volt_, "%.3f V", hw_.voltage_v);
    stat_row("Temperature", temp_, "%.0f" + glyphs_.degree, hw_.temp_c);
    stat_row("Fan", fan_, "%.0f%%", hw_.fan_pct);
    stat_row("SM clock", sm_, "%.0f MHz", hw_.sm_mhz);
    stat_row("Memory clock", mem_, "%.0f MHz", hw_.mem_mhz);
    stat_row("GPU load", util_, "%.0f%%", hw_.util_gpu);
    stat_row("Memory load", memutil_, "%.0f%%", hw_.util_mem);
    stat_row("VRAM used", vram_, "%.0f MiB", hw_.vram_used_mb);
    rows.push_back(rule_row(l));

    std::string limit = hw_.power_limit_w.ok ? format_watts(hw_.power_limit_w.value) + " enforced" : std::string("n/a");
    if (info.power_default_w > 0.0) {
        limit += " " + sep + " " + format_watts(info.power_default_w) + " default";
    }
    rows.push_back(text_row("POWER LIMIT", limit));

    Row throttle = text_row("THROTTLE", "");
    if (!hw_.throttle_ok) {
        throttle.add("n/a", Tone::Dim);
    } else {
        const std::vector<ThrottleReason> reasons = decode_throttle(hw_.throttle_mask);
        if (reasons.empty()) {
            throttle.add("none right now", Tone::Good);
        }
        for (size_t i = 0; i < reasons.size(); ++i) {
            if (i > 0) {
                throttle.add(", ", Tone::Dim);
            }
            throttle.add(reasons[i].name, reasons[i].severity == 2 ? Tone::Bad : (reasons[i].severity == 1 ? Tone::Warn : Tone::Dim));
        }
        if ((throttle_seen_ & ~hw_.throttle_mask) != 0) {
            throttle.add("   seen earlier: ", Tone::Dim);
            const std::vector<ThrottleReason> seen = decode_throttle(throttle_seen_ & ~hw_.throttle_mask);
            for (size_t i = 0; i < seen.size(); ++i) {
                throttle.add(i > 0 ? std::string(", ") + seen[i].name : std::string(seen[i].name), Tone::Warn);
            }
        }
    }
    rows.push_back(throttle);

    std::string pcie = "n/a";
    if (hw_.pcie_gen.ok && hw_.pcie_width.ok) {
        pcie = "Gen" + fmt("%.0f", hw_.pcie_gen.value) + " x" + fmt("%.0f", hw_.pcie_width.value) + " now";
        if (info.pcie_gen_max > 0) {
            pcie += " " + sep + " Gen" + std::to_string(info.pcie_gen_max) + " x" + std::to_string(info.pcie_width_max) + " max";
        }
    }
    rows.push_back(text_row("PCIE", pcie));
    rows.push_back(text_row("PSTATE", hw_.pstate.ok ? "P" + fmt("%.0f", hw_.pstate.value) : std::string("n/a")));
    rows.push_back(text_row("ENERGY", energy_ok_ ? format_energy(energy_active_) + (energy_counter_ ? " from the NVML energy counter" : " integrated from power samples")
                                                : std::string("n/a")));
    rows.push_back(text_row("VOLTAGE", voltage_note(), hw_.voltage_v.ok ? Tone::Plain : Tone::Dim));
    std::string source = info.available ? "NVML " + info.nvml_version : std::string("NVML not available");
    if (!info.driver.empty()) {
        source += " " + sep + " driver " + info.driver;
    }
    rows.push_back(text_row("SOURCE", source, Tone::Dim));
    rows.push_back(footer_row());
    return rows;
}

std::vector<Row> Session::view_search(const Layout& l) const
{
    std::vector<Row> rows;
    const std::string& sep = glyphs_.sep;
    rows.push_back(header_row(l));
    rows.push_back(device_row());
    rows.push_back(rule_row(l));
    rows.push_back(text_row("JOB", cfg_.command + " " + sep + " " + cfg_.mode));
    rows.push_back(text_row("PATTERN", cfg_.target, Tone::Strong));
    rows.push_back(text_row("DIFFICULTY", std::to_string(cfg_.fixed_digits) + " fixed digits " + sep + " " + format_si(cfg_.expected_work) + " " +
                                              cfg_.unit + " per match on average"));
    const double ratio = cfg_.expected_work > 0.0 ? work_now_ / cfg_.expected_work : 0.0;
    rows.push_back(text_row("CHECKED", format_si(work_now_) + " " + cfg_.unit + " " + sep + " " + (ratio >= 100.0 ? format_si(ratio) : fmt("%.2f", ratio)) + "x the expected work per match"));
    std::string found = std::to_string(matches_.size()) + " found";
    if (cfg_.wanted > 0) {
        found += " of " + std::to_string(cfg_.wanted) + " requested";
    }
    rows.push_back(text_row("FOUND", found, matches_.empty() ? Tone::Plain : Tone::Good));
    rows.push_back(text_row("SPEED", "now " + format_rate(rate_now_) + " " + sep + " avg " + format_rate(rate_avg_) + " " + sep + " peak " +
                                         format_rate(rate_peak_)));
    rows.push_back(text_row("ETA", eta_text()));
    for (const auto& detail : details_) {
        rows.push_back(text_row(detail.first, detail.second));
    }
    rows.push_back(rule_row(l));
    if (matches_.empty()) {
        rows.push_back(text_row("MATCHES", "none yet", Tone::Dim));
    } else {
        const size_t first = matches_.size() > 5 ? matches_.size() - 5 : 0;
        for (size_t i = first; i < matches_.size(); ++i) {
            rows.push_back(text_row(i == first ? "MATCHES" : "", "#" + std::to_string(matches_[i].index) + "  " + format_clock(matches_[i].at_seconds) +
                                                                       "  " + matches_[i].label,
                                    Tone::Good));
        }
    }
    for (size_t i = 0; i < notes_.size(); ++i) {
        rows.push_back(text_row(i == 0 ? "NOTES" : "", notes_[i], Tone::Dim));
    }
    rows.push_back(footer_row());
    return rows;
}

std::vector<Row> Session::view_help(const Layout& l) const
{
    std::vector<Row> rows;
    const bool search = !cfg_.hardware_only;
    rows.push_back(header_row(l));
    rows.push_back(rule_row(l));
    rows.push_back(text_row("KEYS", search ? "1 2 3 switch view    Tab or arrows next view    h close help"
                                           : "1 2 switch view    Tab or arrows next view    h close help"));
    if (search) {
        rows.push_back(text_row("", "p pause or resume (the GPU idles while paused)"));
    }
    rows.push_back(text_row("", "q quit, Ctrl+C works as well"));
    rows.push_back(rule_row(l));
    if (search) {
        rows.push_back(text_row("SPEED", "candidates checked per second (one address, phrase or fingerprint)"));
        rows.push_back(text_row("EFFICIENCY", "speed per watt of board power: candidates per joule (H/J)"));
        rows.push_back(text_row("", "1 MH/J is the same as 1 MH/s for every watt"));
    }
    rows.push_back(text_row("POWER", "whole board power from the driver, memory and fans included"));
    rows.push_back(text_row("VOLTAGE", "core voltage; NVML has no voltage call, so it is read from"));
    rows.push_back(text_row("", "nvidia-smi and shows n/a when the driver does not report it"));
    if (search) {
        rows.push_back(text_row("SECRETS", "never drawn here; they print above the panel or go to --output", Tone::Dim));
    }
    rows.push_back(footer_row());
    return rows;
}

void Session::print_summary(bool failed)
{
    const std::string& sep = glyphs_.sep;
    std::string out;
    auto line = [&](const Row& row) {
        out += row.render(color_);
        out += "\n";
    };
    if (!cfg_.hardware_only) {
        char buffer[160];
        std::snprintf(buffer, sizeof(buffer), "%u match(es) in %s, %.3e %s checked", static_cast<unsigned>(matches_.size()),
                      format_duration(active_).c_str(), work_now_, cfg_.unit.c_str());
        out += buffer;
        out += "\n";
    }
    Row title;
    title.add(" ");
    title.add("run summary", Tone::Strong);
    if (failed) {
        title.add("  stopped by an error", Tone::Bad);
    }
    line(title);
    Row rule;
    rule.add(" ");
    rule.add(repeat(glyphs_.rule, 60), Tone::Dim);
    line(rule);

    std::string runtime = format_clock(active_);
    if (paused_total_ > 0.5) {
        runtime += "  (paused " + format_clock(paused_total_) + ")";
    }
    line(text_row("RUNTIME", runtime));
    if (!cfg_.hardware_only) {
        std::string found = std::to_string(matches_.size());
        if (cfg_.wanted > 0) {
            found += " of " + std::to_string(cfg_.wanted);
        }
        line(text_row("MATCHES", found));
        line(text_row("CHECKED", format_si(work_now_) + " " + cfg_.unit));
        line(text_row("SPEED", "avg " + format_rate(rate_avg_) + " " + sep + " peak " + format_rate(rate_peak_)));
    }
    if (power_.count > 0) {
        std::string text = "avg " + format_watts(power_.avg()) + " " + sep + " peak " + format_watts(power_.max);
        if (energy_ok_) {
            text += " " + sep + " energy " + format_energy(energy_active_);
        }
        line(text_row("POWER", text));
    }
    if (!cfg_.hardware_only && eff_avg_ok_) {
        line(text_row("EFFICIENCY", "avg " + format_efficiency(eff_avg_) + " " + sep + " best " + format_efficiency(eff_best_)));
    }
    if (volt_.count > 0) {
        line(text_row("VOLTAGE", "avg " + fmt("%.3f", volt_.avg()) + " " + sep + " min " + fmt("%.3f", volt_.min) + " " + sep + " max " +
                                     fmt("%.3f V", volt_.max)));
    }
    if (temp_.count > 0) {
        line(text_row("TEMPERATURE", "avg " + fmt("%.0f", temp_.avg()) + glyphs_.degree + " " + sep + " peak " + fmt("%.0f", temp_.max) +
                                         glyphs_.degree));
    }
    if (sm_.count > 0) {
        std::string text = "SM avg " + fmt("%.0f MHz", sm_.avg());
        if (mem_.count > 0) {
            text += " " + sep + " MEM avg " + fmt("%.0f MHz", mem_.avg());
        }
        line(text_row("CLOCKS", text));
    }
    if (throttle_seen_ != 0) {
        std::string text;
        for (const ThrottleReason& reason : decode_throttle(throttle_seen_)) {
            text += text.empty() ? std::string(reason.name) : std::string(", ") + reason.name;
        }
        line(text_row("THROTTLING", text, Tone::Warn));
    }
    if (!cfg_.ui.log_path.empty() && !log_failed_) {
        line(text_row("LOG", cfg_.ui.log_path, Tone::Dim));
    }
    term::write_err(out);
}
