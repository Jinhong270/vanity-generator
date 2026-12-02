#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

struct Metric {
    bool ok = false;
    double value = 0.0;
};

enum class VoltageState { Off, Ok, Pending, Unavailable };

struct TelemetrySample {
    Metric power_w;
    Metric power_limit_w;
    Metric voltage_v;
    Metric temp_c;
    Metric fan_pct;
    Metric sm_mhz;
    Metric mem_mhz;
    Metric util_gpu;
    Metric util_mem;
    Metric vram_used_mb;
    Metric pstate;
    Metric energy_j;
    Metric pcie_gen;
    Metric pcie_width;
    bool throttle_ok = false;
    uint64_t throttle_mask = 0;
    VoltageState voltage_state = VoltageState::Off;
};

struct TelemetryInfo {
    bool available = false;
    std::string name;
    std::string driver;
    std::string nvml_version;
    std::string pci_bus_id;
    std::string note;
    std::string voltage_source;
    double vram_total_mb = 0.0;
    double sm_max_mhz = 0.0;
    double mem_max_mhz = 0.0;
    double temp_slowdown_c = 0.0;
    double temp_shutdown_c = 0.0;
    double power_default_w = 0.0;
    int pcie_gen_max = 0;
    int pcie_width_max = 0;
};

struct ThrottleReason {
    const char* name;
    int severity;
};

std::vector<ThrottleReason> decode_throttle(uint64_t mask);

class Telemetry {
public:
    Telemetry();
    ~Telemetry();
    Telemetry(const Telemetry&) = delete;
    Telemetry& operator=(const Telemetry&) = delete;

    bool open(const std::string& pci_bus_id, int index, bool voltage_probe);
    void close();
    bool is_open() const;
    const TelemetryInfo& info() const;
    TelemetrySample sample();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    TelemetryInfo info_;
};
