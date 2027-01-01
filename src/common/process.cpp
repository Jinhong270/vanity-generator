#include "process.h"

#include <chrono>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

bool capture_process(const std::filesystem::path& exe, const std::vector<std::string>& args, const std::filesystem::path& directory,
                     std::string& output, unsigned timeout_ms, bool merge_errors, bool (*cancelled)())
{
    const size_t limit = merge_errors ? 4 * 1024 * 1024 : 64 * 1024;
    std::wstring command = L"\"" + exe.native() + L"\"";
    for (const auto& arg : args) {
        if (arg.find('"') != arg.npos || arg.ends_with('\\')) {
            return false;
        }
        command += L" \"" + std::filesystem::path(std::u8string(arg.begin(), arg.end())).wstring() + L"\"";
    }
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
    startup.StartupInfo.hStdError = merge_errors ? write_end : null_err;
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
            if (!ReadFile(read_end, buffer, want, &got, nullptr) || !got || output.size() + got > limit) {
                return false;
            }
            output.append(buffer, got);
        }
        return false;
    };
    bool ok = false;
    for (;;) {
        if ((cancelled && cancelled()) || !drain()) {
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
    if (!ok) {
        WaitForSingleObject(process.hProcess, 5000);
    }
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    CloseHandle(read_end);
    return ok;
}

#else

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

bool capture_process(const std::filesystem::path& exe, const std::vector<std::string>& args, const std::filesystem::path& directory,
                     std::string& output, unsigned timeout_ms, bool merge_errors, bool (*cancelled)())
{
    const size_t limit = merge_errors ? 4 * 1024 * 1024 : 64 * 1024;
    std::vector<std::string> owned{exe.native()};
    owned.insert(owned.end(), args.begin(), args.end());
    std::vector<char*> argv;
    for (auto& item : owned) {
        argv.push_back(item.data());
    }
    argv.push_back(nullptr);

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
    bool ready = posix_spawn_file_actions_addchdir_np(&actions, directory.c_str()) == 0 &&
                 posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO) == 0 &&
                 posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
                 (merge_errors ? posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO)
                               : posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)) == 0;
#if defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 34)
    ready = ready && posix_spawn_file_actions_addclosefrom_np(&actions, STDERR_FILENO + 1) == 0;
#endif
#endif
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
    pollfd reader{fds[0], POLLIN, 0};
    auto drain = [&]() {
        char buffer[1024];
        while ((!cancelled || !cancelled()) && std::chrono::steady_clock::now() < deadline) {
            const ssize_t n = read(fds[0], buffer, sizeof(buffer));
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n == 0) {
                reader.fd = -1;
                return true;
            }
            if (n < 0) {
                return errno == EAGAIN || errno == EWOULDBLOCK;
            }
            if (output.size() + static_cast<size_t>(n) > limit) {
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
        if (poll(&reader, 1, reader.fd < 0 ? 1 : 10) < 0 && errno != EINTR) {
            break;
        }
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    close(fds[0]);
    return false;
}

#endif
