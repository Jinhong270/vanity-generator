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
#include <aclapi.h>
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
    std::wstring sddl = L"O:";
    sddl += sid_text;
    sddl += inherit ? L"D:P(A;OICI;FA;;;" : L"D:P(A;;FA;;;";
    sddl += sid_text;
    sddl += L")";
    LocalFree(sid_text);
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, descriptor, nullptr) != 0;
}

bool private_acl(PACL acl, PSID user)
{
    if (!acl || !IsValidAcl(acl) || !acl->AceCount) {
        return false;
    }
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(acl, i, &entry)) {
            return false;
        }
        const auto ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || !EqualSid(&ace->SidStart, user)) {
            return false;
        }
    }
    return true;
}

bool check_output_handle(HANDLE handle, PSECURITY_DESCRIPTOR expected, bool directory, bool require_private)
{
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(handle) != FILE_TYPE_DISK || !GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory ||
        (!directory && info.nNumberOfLinks != 1)) {
        return false;
    }
    PSID user = nullptr;
    BOOL defaulted = FALSE;
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR actual = nullptr;
    if (!GetSecurityDescriptorOwner(expected, &user, &defaulted) || !user ||
        GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &actual) != ERROR_SUCCESS) {
        return false;
    }
    const bool ok = owner && EqualSid(user, owner) && (!require_private || private_acl(acl, user));
    LocalFree(actual);
    return ok;
}

bool output_path(const std::string& path, std::wstring& wide, std::string& error)
{
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, nullptr, 0);
    if (size <= 1 || path.find('\0') != path.npos) {
        error = "the output path is empty or not valid UTF-8";
        return false;
    }
    wide.resize(static_cast<size_t>(size));
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, wide.data(), size)) {
        error = "cannot convert the output path";
        return false;
    }
    wide.pop_back();
    std::replace(wide.begin(), wide.end(), L'/', L'\\');
    if (wide.starts_with(L"\\\\.\\") || wide.starts_with(L"\\\\?\\") ||
        wide.find(L':', wide.size() >= 2 && wide[1] == L':' ? 2 : 0) != wide.npos) {
        error = "choose an ordinary output path without a device prefix or alternate stream";
        return false;
    }
    return true;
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
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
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
    bool first_zero = true;
    bool second_zero = true;
    bool identical = true;
    for (size_t i = 0; i < sizeof(first); ++i) {
        first_zero = first_zero && first[i] == 0;
        second_zero = second_zero && second[i] == 0;
        identical = identical && first[i] == second[i];
    }
    secure_wipe(first, sizeof(first));
    secure_wipe(second, sizeof(second));
    return !first_zero && !second_zero && !identical;
}

#if defined(_WIN32)

bool is_private_file_handle(void* file)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!make_user_only_descriptor(&descriptor)) {
        return false;
    }
    const bool safe = check_output_handle(file, descriptor, false, true);
    LocalFree(descriptor);
    return safe;
}

static bool write_private_file(const std::string& path_utf8, const char* content, size_t size, bool exclusive, std::string& error)
{
    std::wstring wide;
    if (!output_path(path_utf8, wide, error)) {
        return false;
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!make_user_only_descriptor(&descriptor)) {
        error = "cannot set private file permissions";
        return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    HANDLE file = CreateFileW(wide.c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL, 0, &attributes,
                              exclusive ? CREATE_NEW : OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NOT_CONTENT_INDEXED | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    const bool safe = file != INVALID_HANDLE_VALUE && check_output_handle(file, descriptor, false, true);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) {
        error = exclusive ? "cannot create a new output file (choose an unused path)" : "cannot open the output file for writing";
        return false;
    }
    if (!safe) {
        CloseHandle(file);
        error = "choose a private, regular output file owned only by your account, without links";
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
    const BOOL closed = CloseHandle(file);
    if (!flushed || !closed) {
        error = "cannot flush or close the output file";
        return false;
    }
    return true;
}

void* open_private_directory(const std::string& path_utf8, bool must_be_new, std::string& error)
{
    std::wstring wide;
    if (!output_path(path_utf8, wide, error)) {
        return nullptr;
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!make_user_only_descriptor(&descriptor, true)) {
        error = "cannot set private directory permissions";
        return nullptr;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const BOOL created = CreateDirectoryW(wide.c_str(), &attributes);
    if (!created) {
        const DWORD code = GetLastError();
        if (must_be_new || code != ERROR_ALREADY_EXISTS) {
            LocalFree(descriptor);
            error = code == ERROR_ALREADY_EXISTS ? "the directory already exists" : "cannot create the directory (does its parent folder exist?)";
            return nullptr;
        }
    }
    HANDLE directory = CreateFileW(wide.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    const bool safe = directory != INVALID_HANDLE_VALUE && check_output_handle(directory, descriptor, true, created != FALSE);
    LocalFree(descriptor);
    if (!safe) {
        if (directory != INVALID_HANDLE_VALUE) {
            CloseHandle(directory);
        }
        error = "choose a directory owned by your account without links or reparse points";
        return nullptr;
    }
    return directory;
}

bool create_private_directory(const std::string& path_utf8, bool must_be_new, std::string& error)
{
    HANDLE directory = open_private_directory(path_utf8, must_be_new, error);
    if (!directory) {
        return false;
    }
    CloseHandle(directory);
    return true;
}

#else

bool is_private_file_handle(int file, uint64_t* size)
{
    struct stat info{};
    if (fstat(file, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() || info.st_nlink != 1 ||
        (info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        return false;
    }
    if (size) {
        *size = static_cast<uint64_t>(info.st_size);
    }
    return true;
}

static bool write_private_file(const std::string& path_utf8, const char* content, size_t size, bool exclusive,
                               std::string& error, int directory = AT_FDCWD)
{
    if (path_utf8.find('\0') != path_utf8.npos) {
        error = "invalid output path";
        return false;
    }
    const int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY | O_NONBLOCK | (exclusive ? O_EXCL : O_APPEND);
    const int fd = openat(directory, path_utf8.c_str(), flags, 0600);
    if (fd < 0) {
        error = exclusive ? "cannot create a new output file (choose an unused path)" : "cannot open the output file for writing";
        return false;
    }
    if (!is_private_file_handle(fd)) {
        close(fd);
        error = "choose a private, regular output file owned only by your account, without links";
        return false;
    }
    size_t total = 0;
    while (total < size) {
        const ssize_t n = write(fd, content + total, size - total);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            close(fd);
            error = "cannot write to the output file";
            return false;
        }
        total += static_cast<size_t>(n);
    }
    if (fsync(fd) != 0) {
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

bool create_private_file_at(int directory, const std::string& name, const char* content, size_t size, std::string& error)
{
    return write_private_file(name, content, size, true, error, directory);
}

bool create_private_directory(const std::string& path_utf8, bool must_be_new, std::string& error)
{
    if (path_utf8.find('\0') != path_utf8.npos) {
        error = "invalid output path";
        return false;
    }
    const auto last = path_utf8.find_last_not_of('/');
    const auto path = last == std::string::npos ? path_utf8 : path_utf8.substr(0, last + 1);
    const bool created = mkdir(path.c_str(), 0700) == 0;
    if (!created && (must_be_new || errno != EEXIST)) {
        error = errno == EEXIST ? "the directory already exists" : "cannot create the directory (does its parent folder exist?)";
        return false;
    }
    struct stat info{};
    const mode_t disallowed = created ? (S_IRWXG | S_IRWXO) : (S_IWGRP | S_IWOTH);
    if (lstat(path.c_str(), &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != geteuid() || (info.st_mode & disallowed)) {
        error = "choose a directory owned by your account without links or shared write access";
        return false;
    }
    return true;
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
