#include "telemetry.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <thread>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>
#else
#include <cerrno>
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace {

struct NvmlUtilization {
    unsigned int gpu;
    unsigned int memory;
};

struct NvmlMemory {
    unsigned long long total;
    unsigned long long free;
    unsigned long long used;
};

using FnVoid = int (*)();
using FnHandleByIndex = int (*)(unsigned int, void**);
using FnHandleByPci = int (*)(const char*, void**);
using FnDeviceText = int (*)(void*, char*, unsigned int);
using FnSystemText = int (*)(char*, unsigned int);
using FnDeviceUInt = int (*)(void*, unsigned int*);
using FnDeviceULL = int (*)(void*, unsigned long long*);
using FnDeviceKindUInt = int (*)(void*, int, unsigned int*);
using FnDeviceInt = int (*)(void*, int*);
using FnUtilization = int (*)(void*, NvmlUtilization*);
using FnMemory = int (*)(void*, NvmlMemory*);

constexpr int kClockSm = 1;
constexpr int kClockMem = 2;
constexpr int kTempGpu = 0;
constexpr int kThresholdShutdown = 0;
constexpr int kThresholdSlowdown = 1;
constexpr size_t kCaptureLimit = 64 * 1024;

#if defined(_WIN32)
using PathString = std::wstring;

PathString nvsmi_file(const wchar_t* filename)
{
    PWSTR directory = nullptr;
    const HRESULT status = SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &directory);
    PathString path;
    if (SUCCEEDED(status) && directory && *directory) {
        path = directory;
        path += L"\\NVIDIA Corporation\\NVSMI\\";
        path += filename;
    }
    CoTaskMemFree(directory);
    return path;
}
#else
using PathString = std::string;
#endif

void* open_library()
{
#if defined(_WIN32)
    HMODULE module = LoadLibraryExW(L"nvml.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == nullptr) {
        const auto path = nvsmi_file(L"nvml.dll");
        if (!path.empty()) {
            module = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
    }
    return reinterpret_cast<void*>(module);
#else
    void* module = dlopen("libnvidia-ml.so.1", RTLD_NOW | RTLD_LOCAL);
    if (module == nullptr) {
        module = dlopen("libnvidia-ml.so", RTLD_NOW | RTLD_LOCAL);
    }
    return module;
#endif
}

void close_library(void* module)
{
    if (module == nullptr) {
        return;
    }
#if defined(_WIN32)
    FreeLibrary(reinterpret_cast<HMODULE>(module));
#else
    dlclose(module);
#endif
}

void* find_symbol(void* module, const char* name)
{
#if defined(_WIN32)
    return reinterpret_cast<void*>(GetProcAddress(reinterpret_cast<HMODULE>(module), name));
#else
    return dlsym(module, name);
#endif
}

struct NvmlApi {
    void* module = nullptr;
    FnVoid init = nullptr;
    FnVoid shutdown = nullptr;
    FnHandleByIndex handle_by_index = nullptr;
    FnHandleByPci handle_by_pci = nullptr;
    FnDeviceText device_name = nullptr;
    FnSystemText driver_version = nullptr;
    FnSystemText nvml_version = nullptr;
    FnDeviceUInt power_usage = nullptr;
    FnDeviceUInt power_limit = nullptr;
    FnDeviceUInt power_default = nullptr;
    FnDeviceULL energy = nullptr;
    FnDeviceKindUInt temperature = nullptr;
    FnDeviceKindUInt temperature_threshold = nullptr;
    FnDeviceKindUInt clock = nullptr;
    FnDeviceKindUInt clock_max = nullptr;
    FnDeviceUInt fan = nullptr;
    FnUtilization utilization = nullptr;
    FnMemory memory = nullptr;
    FnDeviceInt pstate = nullptr;
    FnDeviceULL throttle = nullptr;
    FnDeviceUInt pcie_gen = nullptr;
    FnDeviceUInt pcie_width = nullptr;
    FnDeviceUInt pcie_gen_max = nullptr;
    FnDeviceUInt pcie_width_max = nullptr;

    template <typename F>
    bool bind(F& fn, const char* name)
    {
        fn = reinterpret_cast<F>(find_symbol(module, name));
        return fn != nullptr;
    }

    bool load()
    {
        module = open_library();
        if (module == nullptr) {
            return false;
        }
        const bool required = bind(init, "nvmlInit_v2") && bind(shutdown, "nvmlShutdown") &&
                              bind(handle_by_index, "nvmlDeviceGetHandleByIndex_v2");
        if (!required) {
            unload();
            return false;
        }
        bind(handle_by_pci, "nvmlDeviceGetHandleByPciBusId_v2");
        bind(device_name, "nvmlDeviceGetName");
        bind(driver_version, "nvmlSystemGetDriverVersion");
        bind(nvml_version, "nvmlSystemGetNVMLVersion");
        bind(power_usage, "nvmlDeviceGetPowerUsage");
        bind(power_limit, "nvmlDeviceGetEnforcedPowerLimit");
        bind(power_default, "nvmlDeviceGetPowerManagementDefaultLimit");
        bind(energy, "nvmlDeviceGetTotalEnergyConsumption");
        bind(temperature, "nvmlDeviceGetTemperature");
        bind(temperature_threshold, "nvmlDeviceGetTemperatureThreshold");
        bind(clock, "nvmlDeviceGetClockInfo");
        bind(clock_max, "nvmlDeviceGetMaxClockInfo");
        bind(fan, "nvmlDeviceGetFanSpeed");
        bind(utilization, "nvmlDeviceGetUtilizationRates");
        bind(memory, "nvmlDeviceGetMemoryInfo");
        bind(pstate, "nvmlDeviceGetPerformanceState");
        if (!bind(throttle, "nvmlDeviceGetCurrentClocksEventReasons")) {
            bind(throttle, "nvmlDeviceGetCurrentClocksThrottleReasons");
        }
        bind(pcie_gen, "nvmlDeviceGetCurrPcieLinkGeneration");
        bind(pcie_width, "nvmlDeviceGetCurrPcieLinkWidth");
        bind(pcie_gen_max, "nvmlDeviceGetMaxPcieLinkGeneration");
        bind(pcie_width_max, "nvmlDeviceGetMaxPcieLinkWidth");
        return true;
    }

    void unload()
    {
        close_library(module);
        module = nullptr;
    }
};

Metric make_metric(double value)
{
    Metric metric;
    metric.ok = true;
    metric.value = value;
    return metric;
}

bool parse_hex(const std::string& text, unsigned long& out)
{
    if (text.empty() || text.size() > 8) {
        return false;
    }
    unsigned long value = 0;
    for (char c : text) {
        int digit = 0;
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            return false;
        }
        value = value * 16 + static_cast<unsigned long>(digit);
    }
    out = value;
    return true;
}

bool normalize_bus_id(const std::string& in, std::string& out)
{
    const size_t first = in.find(':');
    if (first == std::string::npos) {
        return false;
    }
    const size_t second = in.find(':', first + 1);
    if (second == std::string::npos) {
        return false;
    }
    const size_t dot = in.find('.', second + 1);
    if (dot == std::string::npos) {
        return false;
    }
    unsigned long domain = 0;
    unsigned long bus = 0;
    unsigned long device = 0;
    unsigned long function = 0;
    if (!parse_hex(in.substr(0, first), domain) || !parse_hex(in.substr(first + 1, second - first - 1), bus) ||
        !parse_hex(in.substr(second + 1, dot - second - 1), device) || !parse_hex(in.substr(dot + 1), function)) {
        return false;
    }
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%08lX:%02lX:%02lX.%lX", domain, bus, device, function);
    out = buffer;
    return true;
}

std::string trim(const std::string& text)
{
    size_t begin = 0;
    size_t end = text.size();
    while (begin < end && (text[begin] == ' ' || text[begin] == '\t' || text[begin] == '\r')) {
        ++begin;
    }
    while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' || text[end - 1] == '\r')) {
        --end;
    }
    return text.substr(begin, end - begin);
}

enum class Probe { Ok, Unavailable, Failed };

Probe parse_voltage(const std::string& text, double& volts)
{
    bool in_section = false;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) {
            end = text.size();
        }
        const std::string line = trim(text.substr(pos, end - pos));
        pos = end + 1;
        if (line == "Voltage") {
            in_section = true;
            continue;
        }
        if (in_section && line.compare(0, 8, "Graphics") == 0) {
            const size_t colon = line.find(':');
            if (colon == std::string::npos) {
                return Probe::Failed;
            }
            const std::string value = trim(line.substr(colon + 1));
            if (value.find("mV") == std::string::npos) {
                return Probe::Unavailable;
            }
            char* stop = nullptr;
            const double millivolts = std::strtod(value.c_str(), &stop);
            if (stop == value.c_str() || !(millivolts > 100.0) || millivolts > 2500.0) {
                return Probe::Failed;
            }
            volts = millivolts / 1000.0;
            return Probe::Ok;
        }
    }
    return Probe::Failed;
}

PathString find_smi()
{
#if defined(_WIN32)
    const auto is_file = [](const PathString& path) {
        const DWORD attributes = GetFileAttributesW(path.c_str());
        return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
    };
    wchar_t base[MAX_PATH];
    const UINT n = GetSystemDirectoryW(base, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        const auto path = PathString(base, n) + L"\\nvidia-smi.exe";
        if (is_file(path)) {
            return path;
        }
    }
    const auto path = nvsmi_file(L"nvidia-smi.exe");
    return !path.empty() && is_file(path) ? path : PathString();
#else
#if defined(VG_TEST_SMI_PATH)
    return std::string(VG_TEST_SMI_PATH);
#else
    const char* candidates[] = {"/usr/bin/nvidia-smi", "/usr/local/bin/nvidia-smi", "/bin/nvidia-smi"};
    for (const char* path : candidates) {
        if (access(path, X_OK) == 0) {
            return std::string(path);
        }
    }
    return std::string();
#endif
#endif
}

#if defined(_WIN32)

bool run_capture(const PathString& exe, const std::vector<std::string>& args, std::string& output, unsigned timeout_ms)
{
    SECURITY_ATTRIBUTES attributes = {};
    attributes.nLength = sizeof(attributes);
    attributes.bInheritHandle = TRUE;
    HANDLE read_end = nullptr;
    HANDLE write_end = nullptr;
    if (CreatePipe(&read_end, &write_end, &attributes, 0) == 0) {
        return false;
    }
    const bool private_reader = SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0) != 0;
    HANDLE null_in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE null_err = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
    STARTUPINFOEXW startup = {};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = null_in;
    startup.StartupInfo.hStdOutput = write_end;
    startup.StartupInfo.hStdError = null_err;
    std::wstring command = L"\"" + exe + L"\"";
    for (const std::string& arg : args) {
        command += L" ";
        command += std::wstring(arg.begin(), arg.end());
    }
    PROCESS_INFORMATION process = {};
    BOOL created = FALSE;
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<unsigned char> storage(size);
    startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (private_reader && null_in != INVALID_HANDLE_VALUE && null_err != INVALID_HANDLE_VALUE && size &&
        InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &size)) {
        HANDLE handles[] = {null_in, write_end, null_err};
        if (UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, sizeof(handles),
                                      nullptr, nullptr)) {
            const auto directory = exe.substr(0, exe.find_last_of(L'\\'));
            created = CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE,
                                     CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, directory.c_str(),
                                     &startup.StartupInfo, &process);
        }
        DeleteProcThreadAttributeList(startup.lpAttributeList);
    }
    CloseHandle(write_end);
    if (null_in != INVALID_HANDLE_VALUE) {
        CloseHandle(null_in);
    }
    if (null_err != INVALID_HANDLE_VALUE) {
        CloseHandle(null_err);
    }
    if (created == 0) {
        CloseHandle(read_end);
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    auto drain = [&]() {
        while (std::chrono::steady_clock::now() < deadline) {
            DWORD available = 0;
            if (!PeekNamedPipe(read_end, nullptr, 0, nullptr, &available, nullptr)) {
                return GetLastError() == ERROR_BROKEN_PIPE;
            }
            if (!available) {
                return true;
            }
            char buffer[1024];
            DWORD got = 0;
            const DWORD want = available < sizeof(buffer) ? available : static_cast<DWORD>(sizeof(buffer));
            if (!ReadFile(read_end, buffer, want, &got, nullptr) || !got || output.size() + got > kCaptureLimit) {
                return false;
            }
            output.append(buffer, got);
        }
        return false;
    };
    bool ok = false;
    for (;;) {
        if (!drain()) {
            TerminateProcess(process.hProcess, 1);
            break;
        }
        const DWORD state = WaitForSingleObject(process.hProcess, 20);
        if (state == WAIT_OBJECT_0) {
            DWORD code = 1;
            ok = drain() && GetExitCodeProcess(process.hProcess, &code) && code == 0;
            break;
        }
        if (state != WAIT_TIMEOUT) {
            TerminateProcess(process.hProcess, 1);
            break;
        }
    }
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    CloseHandle(read_end);
    return ok;
}

#else

bool run_capture(const PathString& exe, const std::vector<std::string>& args, std::string& output, unsigned timeout_ms)
{
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) != 0) {
        return false;
    }
    posix_spawn_file_actions_t actions;
    if (fds[0] <= STDERR_FILENO || fds[1] <= STDERR_FILENO || posix_spawn_file_actions_init(&actions) != 0) {
        close(fds[0]);
        close(fds[1]);
        return false;
    }
    bool ready = posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO) == 0 &&
                 posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
                 posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0;
#if defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 34)
    ready = ready && posix_spawn_file_actions_addclosefrom_np(&actions, STDERR_FILENO + 1) == 0;
#endif
#endif
    std::vector<std::string> owned;
    owned.push_back(exe);
    owned.insert(owned.end(), args.begin(), args.end());
    std::vector<char*> argv;
    for (std::string& item : owned) {
        argv.push_back(&item[0]);
    }
    argv.push_back(nullptr);
    pid_t pid = 0;
    const int rc = ready ? posix_spawn(&pid, exe.c_str(), &actions, nullptr, argv.data(), environ) : -1;
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    if (rc != 0) {
        close(fds[0]);
        return false;
    }
    const int flags = fcntl(fds[0], F_GETFL, 0);
    const bool nonblocking = flags >= 0 && fcntl(fds[0], F_SETFL, flags | O_NONBLOCK) == 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    auto drain = [&]() {
        char buffer[1024];
        while (std::chrono::steady_clock::now() < deadline) {
            const ssize_t n = read(fds[0], buffer, sizeof(buffer));
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                return n == 0 || errno == EAGAIN || errno == EWOULDBLOCK;
            }
            if (output.size() + static_cast<size_t>(n) > kCaptureLimit) {
                return false;
            }
            output.append(buffer, static_cast<size_t>(n));
        }
        return false;
    };
    int status = 0;
    while (nonblocking && drain()) {
        const pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid) {
            const bool ok = drain() && WIFEXITED(status) && WEXITSTATUS(status) == 0;
            close(fds[0]);
            return ok;
        }
        if (waited < 0 && errno != EINTR) {
            close(fds[0]);
            return false;
        }
        usleep(10000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    close(fds[0]);
    return false;
}

#endif

Probe query_voltage(const PathString& exe, const std::string& target, double& volts)
{
    std::string output;
    if (!run_capture(exe, {"-q", "-d", "VOLTAGE", "-i", target}, output, 8000)) {
        return Probe::Failed;
    }
    return parse_voltage(output, volts);
}

class VoltageProbe {
public:
    ~VoltageProbe()
    {
        stop();
    }

    bool start(const std::string& target)
    {
        exe_ = find_smi();
        if (exe_.empty()) {
            state_.store(2);
            return false;
        }
        target_ = target;
        thread_ = std::thread(&VoltageProbe::run, this);
        return true;
    }

    void stop()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            quit_ = true;
        }
        cv_.notify_all();
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    int state() const
    {
        return state_.load();
    }

    double volts() const
    {
        return volts_.load();
    }

private:
    void run()
    {
        int failures = 0;
        for (;;) {
            double value = 0.0;
            const Probe result = query_voltage(exe_, target_, value);
            if (result == Probe::Ok) {
                volts_.store(value);
                state_.store(1);
                failures = 0;
            } else if (result == Probe::Unavailable || ++failures >= 3) {
                state_.store(2);
                return;
            }
            std::unique_lock<std::mutex> lock(mutex_);
            if (cv_.wait_for(lock, std::chrono::seconds(3), [this] { return quit_; })) {
                return;
            }
        }
    }

    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable cv_;
    bool quit_ = false;
    PathString exe_;
    std::string target_;
    std::atomic<int> state_{0};
    std::atomic<double> volts_{0.0};
};

}

struct Telemetry::Impl {
    NvmlApi api;
    void* device = nullptr;
    bool initialized = false;
    VoltageProbe probe;
    bool probe_started = false;
};

std::vector<ThrottleReason> decode_throttle(uint64_t mask)
{
    struct Entry {
        uint64_t bit;
        const char* name;
        int severity;
    };
    static const Entry kEntries[] = {
        {0x1, "idle", 0},          {0x2, "app-clocks", 0},  {0x4, "power-cap", 1},    {0x8, "hw-slowdown", 2},
        {0x10, "sync-boost", 0},   {0x20, "thermal", 1},    {0x40, "hw-thermal", 2},  {0x80, "power-brake", 2},
        {0x100, "display-clock", 0},
    };
    std::vector<ThrottleReason> reasons;
    for (const Entry& entry : kEntries) {
        if ((mask & entry.bit) != 0) {
            reasons.push_back(ThrottleReason{entry.name, entry.severity});
        }
    }
    return reasons;
}

Telemetry::Telemetry() = default;

Telemetry::~Telemetry()
{
    close();
}

bool Telemetry::open(const std::string& pci_bus_id, int index, bool voltage_probe)
{
    close();
    info_ = TelemetryInfo();
    if (index < 0 && pci_bus_id.empty()) {
        info_.note = "OpenCL did not report a PCI bus ID";
        return false;
    }
    auto impl = std::make_unique<Impl>();
    NvmlApi& api = impl->api;
    if (!api.load()) {
        info_.note = "NVML not found";
        return false;
    }
    if (api.init() != 0) {
        info_.note = "NVML failed to initialize";
        api.unload();
        return false;
    }
    impl->initialized = true;

    std::string normalized;
    int rc = 1;
    bool by_bus = false;
    if (api.handle_by_pci != nullptr && !pci_bus_id.empty() && normalize_bus_id(pci_bus_id, normalized)) {
        rc = api.handle_by_pci(normalized.c_str(), &impl->device);
        by_bus = rc == 0 && impl->device != nullptr;
    }
    if (!by_bus && index >= 0) {
        impl->device = nullptr;
        rc = api.handle_by_index(static_cast<unsigned int>(index), &impl->device);
    }
    if (rc != 0 || impl->device == nullptr) {
        info_.note = "GPU " + (index < 0 ? pci_bus_id : std::to_string(index)) + " not found in NVML";
        api.shutdown();
        api.unload();
        return false;
    }

    void* dev = impl->device;
    char text[128] = {};
    if (api.device_name != nullptr && api.device_name(dev, text, sizeof(text)) == 0) {
        info_.name = text;
    }
    text[0] = '\0';
    if (api.driver_version != nullptr && api.driver_version(text, sizeof(text)) == 0) {
        info_.driver = text;
    }
    text[0] = '\0';
    if (api.nvml_version != nullptr && api.nvml_version(text, sizeof(text)) == 0) {
        info_.nvml_version = text;
    }
    unsigned int value = 0;
    NvmlMemory memory = {};
    if (api.memory != nullptr && api.memory(dev, &memory) == 0) {
        info_.vram_total_mb = static_cast<double>(memory.total) / 1048576.0;
    }
    if (api.clock_max != nullptr) {
        if (api.clock_max(dev, kClockSm, &value) == 0) {
            info_.sm_max_mhz = value;
        }
        if (api.clock_max(dev, kClockMem, &value) == 0) {
            info_.mem_max_mhz = value;
        }
    }
    if (api.temperature_threshold != nullptr) {
        if (api.temperature_threshold(dev, kThresholdSlowdown, &value) == 0) {
            info_.temp_slowdown_c = value;
        }
        if (api.temperature_threshold(dev, kThresholdShutdown, &value) == 0) {
            info_.temp_shutdown_c = value;
        }
    }
    if (api.power_default != nullptr && api.power_default(dev, &value) == 0) {
        info_.power_default_w = value / 1000.0;
    }
    if (api.pcie_gen_max != nullptr && api.pcie_gen_max(dev, &value) == 0) {
        info_.pcie_gen_max = static_cast<int>(value);
    }
    if (api.pcie_width_max != nullptr && api.pcie_width_max(dev, &value) == 0) {
        info_.pcie_width_max = static_cast<int>(value);
    }
    info_.pci_bus_id = by_bus ? normalized : std::string();
    info_.available = true;

    if (voltage_probe) {
        const std::string target = by_bus ? normalized : std::to_string(index);
        impl->probe_started = impl->probe.start(target);
        if (impl->probe_started) {
            info_.voltage_source = "nvidia-smi";
        }
    }
    impl_ = std::move(impl);
    return true;
}

void Telemetry::close()
{
    if (!impl_) {
        return;
    }
    impl_->probe.stop();
    if (impl_->initialized && impl_->api.shutdown != nullptr) {
        impl_->api.shutdown();
    }
    impl_->api.unload();
    impl_.reset();
}

bool Telemetry::is_open() const
{
    return impl_ != nullptr && impl_->device != nullptr;
}

const TelemetryInfo& Telemetry::info() const
{
    return info_;
}

TelemetrySample Telemetry::sample()
{
    TelemetrySample s;
    if (!is_open()) {
        return s;
    }
    const NvmlApi& api = impl_->api;
    void* dev = impl_->device;
    unsigned int u = 0;
    unsigned long long ull = 0;
    int i = 0;
    if (api.power_usage != nullptr && api.power_usage(dev, &u) == 0) {
        s.power_w = make_metric(u / 1000.0);
    }
    if (api.power_limit != nullptr && api.power_limit(dev, &u) == 0) {
        s.power_limit_w = make_metric(u / 1000.0);
    }
    if (api.energy != nullptr && api.energy(dev, &ull) == 0) {
        s.energy_j = make_metric(static_cast<double>(ull) / 1000.0);
    }
    if (api.temperature != nullptr && api.temperature(dev, kTempGpu, &u) == 0) {
        s.temp_c = make_metric(u);
    }
    if (api.fan != nullptr && api.fan(dev, &u) == 0) {
        s.fan_pct = make_metric(u);
    }
    if (api.clock != nullptr) {
        if (api.clock(dev, kClockSm, &u) == 0) {
            s.sm_mhz = make_metric(u);
        }
        if (api.clock(dev, kClockMem, &u) == 0) {
            s.mem_mhz = make_metric(u);
        }
    }
    NvmlUtilization utilization = {};
    if (api.utilization != nullptr && api.utilization(dev, &utilization) == 0) {
        s.util_gpu = make_metric(utilization.gpu);
        s.util_mem = make_metric(utilization.memory);
    }
    NvmlMemory memory = {};
    if (api.memory != nullptr && api.memory(dev, &memory) == 0) {
        s.vram_used_mb = make_metric(static_cast<double>(memory.used) / 1048576.0);
    }
    if (api.pstate != nullptr && api.pstate(dev, &i) == 0 && i >= 0 && i <= 15) {
        s.pstate = make_metric(i);
    }
    if (api.throttle != nullptr && api.throttle(dev, &ull) == 0) {
        s.throttle_ok = true;
        s.throttle_mask = ull;
    }
    if (api.pcie_gen != nullptr && api.pcie_gen(dev, &u) == 0) {
        s.pcie_gen = make_metric(u);
    }
    if (api.pcie_width != nullptr && api.pcie_width(dev, &u) == 0) {
        s.pcie_width = make_metric(u);
    }
    if (impl_->probe_started) {
        const int state = impl_->probe.state();
        if (state == 1) {
            s.voltage_v = make_metric(impl_->probe.volts());
            s.voltage_state = VoltageState::Ok;
        } else if (state == 0) {
            s.voltage_state = VoltageState::Pending;
        } else {
            s.voltage_state = VoltageState::Unavailable;
        }
    }
    return s;
}
