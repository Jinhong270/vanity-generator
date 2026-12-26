#include "opencl_cache.h"

#include <bcrypt.h>
#include <cstring>
#include <dpapi.h>

#include "../common/format.h"
#include "../common/hash.h"
#include "../common/secure.h"

namespace {

constexpr size_t kMaxBinarySize = 64 * 1024 * 1024;
constexpr size_t kMaxSealSize = 4096;
constexpr size_t kMaxOverhead = kMaxSealSize + sizeof(DWORD);

struct LocalBlob {
    DATA_BLOB data{};
    ~LocalBlob() { LocalFree(data.pbData); }
    LocalBlob() = default;
    LocalBlob(const LocalBlob&) = delete;
    LocalBlob& operator=(const LocalBlob&) = delete;
};

std::string digest_hex(const std::string& text)
{
    const auto hash = sha256(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    return to_hex(hash.data(), hash.size(), true);
}

std::string cache_path(const std::string& identity, const char* options)
{
    return "kernels\\opencl-" + digest_hex(identity + options) + ".bin";
}

DATA_BLOB binding(std::string& path)
{
    return {static_cast<DWORD>(path.size()), reinterpret_cast<BYTE*>(path.data())};
}

bool binary_digest(uint8_t* binary, size_t size, Sha256Digest& digest)
{
    return BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, binary, static_cast<ULONG>(size),
                                     digest.data(), static_cast<ULONG>(digest.size())));
}

bool read_binary(const std::string& path, std::vector<uint8_t>& bytes)
{
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    std::unique_ptr<void, decltype(&CloseHandle)> guard(file, CloseHandle);
    LARGE_INTEGER size{};
    if (!is_private_file_handle(file) || !GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > kMaxBinarySize + kMaxOverhead) {
        return false;
    }
    bytes.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    return ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) && read == bytes.size();
}

bool publish_binary(const std::string& path, const std::vector<uint8_t>& bytes)
{
    DWORD flags = 0;
    HANDLE file = CreateFileA(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        const bool safe = is_private_file_handle(file);
        CloseHandle(file);
        if (!safe) {
            return false;
        }
        flags = MOVEFILE_REPLACE_EXISTING;
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
        return false;
    }
    const std::string temp = path + "." + std::to_string(GetCurrentProcessId()) + "." + std::to_string(GetTickCount64()) + ".tmp";
    std::string error;
    if (!create_private_file(temp, reinterpret_cast<const char*>(bytes.data()), bytes.size(), error)) {
        return false;
    }
    if (!MoveFileExA(temp.c_str(), path.c_str(), flags)) {
        DeleteFileA(temp.c_str());
        return false;
    }
    return true;
}

}

OpenClCache::OpenClCache(const OpenClDevice& device, const std::string& source) : device_(device.id)
{
    const auto& api = opencl_api();
    std::string id = "vanity-generator/opencl/1/" + digest_hex(source);
    const auto append = [&](auto query, auto object, auto key) {
        char value[4096];
        size_t length = 0;
        if (query(object, key, sizeof(value), value, &length) != CL_SUCCESS || length < 2 || length > sizeof(value)) {
            return false;
        }
        id.append(value, length);
        return true;
    };
    for (const auto key : {CL_PLATFORM_VENDOR, CL_PLATFORM_NAME, CL_PLATFORM_VERSION}) {
        if (!append(api.clGetPlatformInfo, device.platform, key)) {
            return;
        }
    }
    for (const auto key : {CL_DEVICE_VENDOR, CL_DEVICE_NAME, CL_DEVICE_VERSION, CL_DEVICE_OPENCL_C_VERSION, CL_DRIVER_VERSION}) {
        if (!append(api.clGetDeviceInfo, device.id, key)) {
            return;
        }
    }
    std::string error;
    directory_.reset(open_private_directory("kernels", false, error));
    if (directory_) {
        identity_ = digest_hex(id + device.info.pci_bus_id);
    }
}

cl_program OpenClCache::load(cl_context context, const char* options) const
{
    if (identity_.empty()) {
        return nullptr;
    }
    auto path = cache_path(identity_, options);
    std::vector<uint8_t> bytes;
    if (!read_binary(path, bytes) || bytes.size() <= sizeof(DWORD)) {
        return nullptr;
    }
    DWORD seal_size = 0;
    std::memcpy(&seal_size, bytes.data() + bytes.size() - sizeof(seal_size), sizeof(seal_size));
    if (!seal_size || seal_size > kMaxSealSize || bytes.size() <= seal_size + sizeof(seal_size)) {
        return nullptr;
    }
    const size_t size = bytes.size() - seal_size - sizeof(seal_size);
    if (size > kMaxBinarySize) {
        return nullptr;
    }
    DATA_BLOB input{seal_size, bytes.data() + size};
    auto entropy = binding(path);
    LocalBlob decoded;
    Sha256Digest hash;
    if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &decoded.data) ||
        decoded.data.cbData != hash.size() || !binary_digest(bytes.data(), size, hash) ||
        std::memcmp(hash.data(), decoded.data.pbData, hash.size()) != 0) {
        return nullptr;
    }
    const unsigned char* binary = bytes.data();
    const auto& api = opencl_api();
    cl_int status = CL_SUCCESS, binary_status = CL_SUCCESS;
    cl_program program = api.clCreateProgramWithBinary(context, 1, &device_, &size, &binary, &binary_status, &status);
    if (!program) {
        return nullptr;
    }
    if (status != CL_SUCCESS || binary_status != CL_SUCCESS ||
        api.clBuildProgram(program, 1, &device_, options, nullptr, nullptr) != CL_SUCCESS) {
        api.clReleaseProgram(program);
        return nullptr;
    }
    return program;
}

bool OpenClCache::save(cl_program program, const char* options) const
{
    const auto& api = opencl_api();
    size_t size = 0;
    if (identity_.empty() || api.clGetProgramInfo(program, CL_PROGRAM_BINARY_SIZES, sizeof(size), &size, nullptr) != CL_SUCCESS ||
        !size || size > kMaxBinarySize) {
        return false;
    }
    std::vector<uint8_t> bytes(size + kMaxOverhead);
    auto* binary = bytes.data();
    if (api.clGetProgramInfo(program, CL_PROGRAM_BINARIES, sizeof(binary), &binary, nullptr) != CL_SUCCESS) {
        return false;
    }
    Sha256Digest hash;
    if (!binary_digest(binary, size, hash)) {
        return false;
    }
    auto path = cache_path(identity_, options);
    auto entropy = binding(path);
    DATA_BLOB input{static_cast<DWORD>(hash.size()), hash.data()};
    LocalBlob encoded;
    if (!CryptProtectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &encoded.data) ||
        !encoded.data.cbData || encoded.data.cbData > kMaxSealSize) {
        return false;
    }
    const DWORD seal_size = encoded.data.cbData;
    std::memcpy(binary + size, encoded.data.pbData, seal_size);
    std::memcpy(binary + size + seal_size, &seal_size, sizeof(seal_size));
    bytes.resize(size + seal_size + sizeof(seal_size));
    return publish_binary(path, bytes);
}
