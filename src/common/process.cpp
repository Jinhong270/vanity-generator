#include "process.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <chrono>
#include <filesystem>

bool capture_process(const std::wstring& exe, const std::vector<std::string>& args, const std::wstring& directory,
                     std::string& output, unsigned timeout_ms, bool merge_errors, bool (*cancelled)())
{
    const size_t limit = merge_errors ? 4 * 1024 * 1024 : 64 * 1024;
    std::wstring command = L"\"" + exe + L"\"";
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
