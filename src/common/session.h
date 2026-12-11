#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "gpu_info.h"
#include "render.h"
#include "telemetry.h"
#include "ui_options.h"

struct SessionConfig {
    std::string command;
    std::string mode;
    std::string target;
    std::string unit = "candidates";
    std::vector<std::string> notes;
    double expected_work = 0.0;
    int fixed_digits = 0;
    uint32_t wanted = 0;
    GpuInfo gpu;
    int device_index = 0;
    bool hardware_only = false;
    UiOptions ui;
};

void request_stop();
bool stop_requested();
bool dashboard_available(const UiOptions& options);

class Session {
public:
    explicit Session(const SessionConfig& config);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    bool start();
    void finish(bool failed);
    const std::string& error() const { return error_; }

    void add_work(double count);
    void add_match(const std::string& label);
    void add_note(const std::string& text);
    void set_detail(const std::string& name, const std::string& value);
    void print(std::string_view text);
    void warn(const std::string& text);
    void wait_if_paused();
    bool ended_by_duration() const { return ended_by_duration_.load(); }
    bool dashboard_active() const { return dashboard_; }

private:
    using Clock = std::chrono::steady_clock;

    struct Stat {
        double last = 0.0;
        double min = 0.0;
        double max = 0.0;
        double sum = 0.0;
        uint64_t count = 0;
        void add(double value);
        double avg() const;
    };

    struct Point {
        double t;
        double w;
    };

    struct MatchRecord {
        uint32_t index;
        double at_seconds;
        std::string label;
    };

    struct Layout {
        int cols = 100;
        int rows = 30;
        bool compact = false;
        size_t graph = 0;
    };

    void ui_loop();
    void tick();
    void apply_keys_locked(const std::vector<int>& keys, Clock::time_point now);
    void toggle_pause_locked(Clock::time_point now);
    void set_view(int target);
    int next_view(int current, int direction) const;
    void update_locked(Clock::time_point now, const TelemetrySample& hw);
    void finalize_locked(Clock::time_point now);
    double active_seconds_locked(Clock::time_point now) const;
    double read_work() const;
    void log_row_locked(double wall);
    void flush_log_locked(bool force);

    void draw(const std::vector<Row>& rows);
    void draw_locked();
    void erase_panel_locked();
    void clear_plain_line_locked();
    void write_plain_line(const std::string& line);
    std::string plain_line_locked() const;
    void print_summary(bool failed);

    Layout make_layout(int cols, int rows) const;
    std::vector<Row> build_frame_locked(int cols, int rows) const;
    std::vector<Row> view_overview(const Layout& l) const;
    std::vector<Row> view_hardware(const Layout& l) const;
    std::vector<Row> view_search(const Layout& l) const;
    std::vector<Row> view_help(const Layout& l) const;
    Row header_row(const Layout& l) const;
    Row device_row() const;
    Row rule_row(const Layout& l) const;
    Row footer_row() const;
    Row metric_row(const Layout& l, const std::string& label, const std::string& value, Tone value_tone,
                   const std::string& graphic, Tone graphic_tone, const std::string& detail, Tone detail_tone) const;
    Row text_row(const std::string& label, const std::string& text, Tone tone = Tone::Plain) const;
    std::string eta_text() const;
    std::string voltage_note() const;

    SessionConfig cfg_;
    Telemetry telemetry_;
    Glyphs glyphs_;
    std::string error_;
    bool color_ = false;
    bool dashboard_ = false;
    bool keys_ = false;
    bool stdout_tty_ = false;
    bool stderr_tty_ = false;
    bool started_ = false;
    bool finished_ = false;
    bool ui_quit_ = false;
    bool log_failed_ = false;
    std::atomic<bool> ended_by_duration_{false};

    std::thread ui_thread_;
    std::mutex mutex_;
    std::mutex io_mutex_;
    mutable std::mutex work_mutex_;
    std::condition_variable cv_;

    Clock::time_point start_;
    Clock::time_point pause_started_;
    Clock::time_point last_plain_;
    std::atomic<bool> paused_{false};
    std::atomic<int> view_{0};
    int previous_view_ = 0;

    double work_ = 0.0;

    double last_wall_ = 0.0;
    double last_second_ = 0.0;
    double last_flush_ = 0.0;
    double paused_total_ = 0.0;
    double active_ = 0.0;
    double work_now_ = 0.0;
    double rate_now_ = 0.0;
    double rate_avg_ = 0.0;
    double rate_peak_ = 0.0;
    double eff_now_ = 0.0;
    double eff_avg_ = 0.0;
    double eff_best_ = 0.0;
    bool eff_now_ok_ = false;
    bool eff_avg_ok_ = false;
    double energy_active_ = 0.0;
    double energy_prev_ = 0.0;
    bool energy_ok_ = false;
    bool energy_counter_ = false;
    bool energy_prev_set_ = false;
    bool was_paused_ = false;
    uint64_t throttle_seen_ = 0;
    size_t plain_line_len_ = 0;
    size_t panel_lines_ = 0;

    TelemetrySample hw_;
    Stat power_;
    Stat volt_;
    Stat temp_;
    Stat fan_;
    Stat sm_;
    Stat mem_;
    Stat util_;
    Stat memutil_;
    Stat vram_;
    std::vector<double> speed_hist_;
    std::vector<double> power_hist_;
    std::vector<double> volt_hist_;
    std::vector<double> eff_hist_;
    std::vector<double> temp_hist_;
    std::deque<Point> window_;
    std::deque<std::pair<double, double>> power_window_;
    std::vector<MatchRecord> matches_;
    std::vector<std::pair<std::string, std::string>> details_;
    std::vector<std::string> notes_;
    std::vector<Row> last_rows_;
    std::string log_buffer_;
};
