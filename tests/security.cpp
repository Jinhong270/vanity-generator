#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#else
#include <sys/stat.h>
#endif

#include "../src/common/secure.h"

#if defined(NDEBUG)
#error "Build the security tests with assertions enabled"
#endif

namespace fs = std::filesystem;

std::string utf8(const fs::path& path)
{
    auto text = path.u8string();
    return std::string(text.begin(), text.end());
}

int main()
{
    std::string error;
    uint64_t nonce = 0;
    secure_random(reinterpret_cast<uint8_t*>(&nonce), sizeof(nonce));
    const auto dir = fs::temp_directory_path() / ("vg-security-" + std::to_string(nonce));
    const auto file = dir / "private.txt";
    const auto alias = dir / "alias";
    const auto path = utf8(file);
    assert(create_private_directory(utf8(dir), true, error));
    assert(!create_private_directory(utf8(dir), true, error));
    assert(create_private_directory(utf8(dir), false, error));
    assert(!append_private_file(utf8(dir), "x", 1, error));
    assert(create_private_file(path, "one", 3, error));
    assert(!create_private_file(path, "x", 1, error));
    assert(append_private_file(path, "two", 3, error));
    assert(!append_private_file(path + '\0' + "ignored", "x", 1, error));
    fs::create_hard_link(file, alias);
    assert(!append_private_file(path, "x", 1, error));
    assert(!append_private_file(utf8(alias), "x", 1, error));
    fs::remove(alias);
    std::error_code ec;
    fs::create_symlink(file, alias, ec);
#if defined(_WIN32)
    assert(!ec || ec.value() == ERROR_PRIVILEGE_NOT_HELD);
    if (ec) {
        std::puts("Skipping symbolic links because the account cannot create them.");
    }
#else
    assert(!ec);
#endif
    if (!ec) {
        assert(!append_private_file(utf8(alias), "x", 1, error));
        fs::remove(alias);
        fs::create_directory_symlink(dir, alias);
        assert(!create_private_directory(utf8(alias), false, error));
        fs::remove(alias);
    }
#if defined(_WIN32)
    assert(!append_private_file(path + ":stream", "x", 1, error));
    assert(!append_private_file("NUL", "x", 1, error));
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    assert(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FR;;;SY)", SDDL_REVISION_1,
                                                                &descriptor, nullptr));
    assert(SetFileSecurityW(file.c_str(), DACL_SECURITY_INFORMATION, descriptor));
    LocalFree(descriptor);
#else
    struct stat info{};
    assert(stat(dir.c_str(), &info) == 0 && (info.st_mode & 0777) == 0700);
    assert(stat(file.c_str(), &info) == 0 && (info.st_mode & 0777) == 0600);
    assert(mkfifo(alias.c_str(), 0600) == 0);
    assert(!append_private_file(utf8(alias), "x", 1, error));
    fs::remove(alias);
    assert(!append_private_file("/dev/null", "x", 1, error));
    assert(chmod(file.c_str(), 0644) == 0);
#endif
    assert(!append_private_file(path, "x", 1, error));
    std::string data;
    std::ifstream(file) >> data;
    assert(data == "onetwo");
    fs::remove(file);
    fs::remove(dir);
    std::puts("Private file and directory checks passed.");
}
