#include "secure.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#elif defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#error "unsupported platform"
#endif

namespace {

constexpr size_t kStackScrubBytes = 32768;

std::atomic<size_t> g_locked_regions{0};
std::atomic<size_t> g_unlocked_regions{0};

[[noreturn]] void fatal_random_failure()
{
    std::fputs("fatal: the operating system random number generator failed\n", stderr);
    std::fflush(stderr);
    std::_Exit(3);
}

#if !defined(_WIN32)

using MemsetFunction = void* (*)(void*, int, size_t);
volatile MemsetFunction g_memset = std::memset;

#endif

#if defined(_WIN32)

std::mutex g_quota_mutex;

size_t page_size()
{
    static const size_t value = [] {
        SYSTEM_INFO info;
        GetSystemInfo(&info);
        return static_cast<size_t>(info.dwPageSize);
    }();
    return value;
}

bool lock_region(void* pointer, size_t bytes)
{
    if (VirtualLock(pointer, bytes) != 0) {
        return true;
    }
    if (GetLastError() != ERROR_WORKING_SET_QUOTA) {
        return false;
    }
    std::lock_guard<std::mutex> guard(g_quota_mutex);
    if (VirtualLock(pointer, bytes) != 0) {
        return true;
    }
    SIZE_T minimum = 0;
    SIZE_T maximum = 0;
    if (GetProcessWorkingSetSize(GetCurrentProcess(), &minimum, &maximum) == 0) {
        return false;
    }
    const SIZE_T extra = static_cast<SIZE_T>(bytes) + (static_cast<SIZE_T>(1) << 20);
    if (SetProcessWorkingSetSize(GetCurrentProcess(), minimum + extra, maximum + extra) == 0) {
        return false;
    }
    return VirtualLock(pointer, bytes) != 0;
}

bool make_user_only_descriptor(PSECURITY_DESCRIPTOR* descriptor, bool inherit = false)
{
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == 0) {
        return false;
    }
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(token);
        return false;
    }
    std::vector<uint8_t> buffer(needed);
    const BOOL read = GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed);
    CloseHandle(token);
    if (read == 0) {
        return false;
    }
    const TOKEN_USER* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    LPWSTR sid_text = nullptr;
    if (ConvertSidToStringSidW(user->User.Sid, &sid_text) == 0) {
        return false;
    }
    std::wstring sddl = inherit ? L"D:P(A;OICI;FA;;;" : L"D:P(A;;FA;;;";
    sddl += sid_text;
    sddl += L")";
    LocalFree(sid_text);
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, descriptor, nullptr) != 0;
}

#else

size_t page_size()
{
    static const size_t value = [] {
        const long result = sysconf(_SC_PAGESIZE);
        return static_cast<size_t>(result > 0 ? result : 4096);
    }();
    return value;
}

#endif

size_t round_to_pages(size_t size)
{
    const size_t page = page_size();
    return (std::max<size_t>(size, 1) + page - 1) / page * page;
}

}

void secure_wipe(void* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(data, size);
#else
    g_memset(data, 0, size);
    __asm__ __volatile__("" : : "r"(data) : "memory");
#endif
}

#if defined(_MSC_VER)
__declspec(noinline)
#else
__attribute__((noinline))
#endif
void secure_scrub_stack()
{
    uint8_t buffer[kStackScrubBytes];
    secure_wipe(buffer, sizeof(buffer));
}

void secure_harden_process()
{
#if defined(_WIN32)
    const UINT previous = SetErrorMode(0);
    SetErrorMode(previous | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#else
    rlimit limit;
    limit.rlim_cur = 0;
    limit.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &limit);
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

void* secure_alloc(size_t size)
{
    if (size > static_cast<size_t>(-1) - 2 * page_size()) {
        return nullptr;
    }
    const size_t bytes = round_to_pages(size);
#if defined(_WIN32)
    void* pointer = VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (pointer == nullptr) {
        return nullptr;
    }
    if (lock_region(pointer, bytes)) {
        ++g_locked_regions;
    } else {
        ++g_unlocked_regions;
    }
    return pointer;
#else
    void* pointer = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pointer == MAP_FAILED) {
        return nullptr;
    }
#if defined(MADV_DONTDUMP)
    madvise(pointer, bytes, MADV_DONTDUMP);
#endif
    if (mlock(pointer, bytes) == 0) {
        ++g_locked_regions;
    } else {
        ++g_unlocked_regions;
    }
    return pointer;
#endif
}

void secure_free(void* pointer, size_t size)
{
    if (pointer == nullptr) {
        return;
    }
    const size_t bytes = round_to_pages(size);
    secure_wipe(pointer, bytes);
#if defined(_WIN32)
    VirtualUnlock(pointer, bytes);
    VirtualFree(pointer, 0, MEM_RELEASE);
#else
    munlock(pointer, bytes);
    munmap(pointer, bytes);
#endif
}

bool secure_memory_locked()
{
    return g_locked_regions.load() > 0 && g_unlocked_regions.load() == 0;
}

void secure_random(uint8_t* data, size_t size)
{
#if defined(_WIN32)
    size_t done = 0;
    while (done < size) {
        const ULONG chunk = static_cast<ULONG>(std::min<size_t>(size - done, 1u << 20));
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, data + done, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            fatal_random_failure();
        }
        done += chunk;
    }
#else
    size_t done = 0;
    while (done < size) {
        const ssize_t n = getrandom(data + done, size - done, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            fatal_random_failure();
        }
        done += static_cast<size_t>(n);
    }
#endif
}

bool secure_random_self_check()
{
    uint8_t first[32];
    uint8_t second[32];
    secure_random(first, sizeof(first));
    secure_random(second, sizeof(second));
    bool all_zero = true;
    bool identical = true;
    for (size_t i = 0; i < sizeof(first); ++i) {
        all_zero = all_zero && first[i] == 0;
        identical = identical && first[i] == second[i];
    }
    secure_wipe(first, sizeof(first));
    secure_wipe(second, sizeof(second));
    return !all_zero && !identical;
}

#if defined(_WIN32)

static bool write_private_file(const std::string& path_utf8, const char* content, size_t size, bool exclusive, std::string& error)
{
    const int wide_size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_utf8.c_str(), -1, nullptr, 0);
    if (wide_size <= 0) {
        error = "the output path is not valid UTF-8";
        return false;
    }
    std::wstring wide(static_cast<size_t>(wide_size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_utf8.c_str(), -1, &wide[0], wide_size);

    HANDLE file = INVALID_HANDLE_VALUE;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (make_user_only_descriptor(&descriptor)) {
        SECURITY_ATTRIBUTES attributes = {};
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor;
        attributes.bInheritHandle = FALSE;
        file = CreateFileW(wide.c_str(), FILE_APPEND_DATA, 0, &attributes, exclusive ? CREATE_NEW : OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, nullptr);
        LocalFree(descriptor);
    }
    if (file == INVALID_HANDLE_VALUE && !exclusive) {
        file = CreateFileW(wide.c_str(), FILE_APPEND_DATA, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, nullptr);
    }
    if (file == INVALID_HANDLE_VALUE) {
        error = exclusive ? "cannot create a new keypair file (choose an unused path)" : "cannot open the output file for writing";
        return false;
    }
    size_t total = 0;
    while (total < size) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - total, 1u << 20));
        if (!WriteFile(file, content + total, chunk, &written, nullptr) || written == 0) {
            CloseHandle(file);
            error = "cannot write to the output file";
            return false;
        }
        total += written;
    }
    const BOOL flushed = FlushFileBuffers(file);
    CloseHandle(file);
    if (!flushed) {
        error = "cannot flush the output file";
        return false;
    }
    return true;
}

bool create_private_directory(const std::string& path_utf8, bool must_be_new, std::string& error)
{
    const int wide_size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_utf8.c_str(), -1, nullptr, 0);
    if (wide_size <= 0) {
        error = "the output path is not valid UTF-8";
        return false;
    }
    std::wstring wide(static_cast<size_t>(wide_size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_utf8.c_str(), -1, &wide[0], wide_size);

    BOOL created = FALSE;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (make_user_only_descriptor(&descriptor, true)) {
        SECURITY_ATTRIBUTES attributes = {};
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor;
        attributes.bInheritHandle = FALSE;
        created = CreateDirectoryW(wide.c_str(), &attributes);
        LocalFree(descriptor);
    } else {
        created = CreateDirectoryW(wide.c_str(), nullptr);
    }
    if (created != 0) {
        return true;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        const DWORD attributes = GetFileAttributesW(wide.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            error = "the path exists and is not a directory";
            return false;
        }
        if (must_be_new) {
            error = "the directory already exists";
            return false;
        }
        return true;
    }
    error = "cannot create the directory (does its parent folder exist?)";
    return false;
}

#else

static bool write_private_file(const std::string& path_utf8, const char* content, size_t size, bool exclusive, std::string& error)
{
    const int fd = open(path_utf8.c_str(), O_WRONLY | O_CREAT | (exclusive ? O_EXCL : O_APPEND) | O_CLOEXEC, 0600);
    if (fd < 0) {
        error = exclusive ? "cannot create a new keypair file (choose an unused path)" : "cannot open the output file for writing";
        return false;
    }
    size_t total = 0;
    while (total < size) {
        const ssize_t n = write(fd, content + total, size - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            error = "cannot write to the output file";
            return false;
        }
        total += static_cast<size_t>(n);
    }
    if (fsync(fd) != 0 && errno != EINVAL && errno != ENOTSUP) {
        close(fd);
        error = "cannot flush the output file";
        return false;
    }
    if (close(fd) != 0) {
        error = "cannot close the output file";
        return false;
    }
    return true;
}

bool create_private_directory(const std::string& path_utf8, bool must_be_new, std::string& error)
{
    if (mkdir(path_utf8.c_str(), 0700) == 0) {
        return true;
    }
    if (errno == EEXIST) {
        struct stat info;
        if (stat(path_utf8.c_str(), &info) != 0 || !S_ISDIR(info.st_mode)) {
            error = "the path exists and is not a directory";
            return false;
        }
        if (must_be_new) {
            error = "the directory already exists";
            return false;
        }
        return true;
    }
    error = "cannot create the directory (does its parent folder exist?)";
    return false;
}

#endif

bool append_private_file(const std::string& path_utf8, const char* content, size_t size, std::string& error)
{
    return write_private_file(path_utf8, content, size, false, error);
}

bool create_private_file(const std::string& path_utf8, const char* content, size_t size, std::string& error)
{
    return write_private_file(path_utf8, content, size, true, error);
}
