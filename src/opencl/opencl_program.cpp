#include "opencl_program.h"
#include "opencl_cache.h"

#include <cstdio>
#include <vector>

#if !defined(_WIN32)
#include "opencl_sources.h"
#endif

namespace {

constexpr const char* kBuildOptions = "-cl-std=CL1.2";
constexpr const char* kPortableOptions = "-cl-std=CL1.2 -DVG_PORTABLE=1";

bool append_source(std::string& source, const std::string& label, std::string& error)
{
#if defined(_WIN32)
    const std::wstring name(label.begin(), label.end());
    const HRSRC resource = FindResourceW(nullptr, name.c_str(), RT_RCDATA);
    const HGLOBAL handle = resource ? LoadResource(nullptr, resource) : nullptr;
    const char* bytes = handle ? static_cast<const char*>(LockResource(handle)) : nullptr;
    const DWORD size = resource ? SizeofResource(nullptr, resource) : 0;
#else
    const auto part = embedded_opencl_source(label);
    const char* bytes = part.data();
    const size_t size = part.size();
#endif
    if (bytes == nullptr || size == 0) {
        error = "missing embedded OpenCL source " + label;
        return false;
    }
    source += "\n#line 1 \"" + label + "\"\n";
    source.append(bytes, size);
    source += '\n';
    return true;
}

bool search_source(GpuTask task, std::string& source, std::string& error)
{
    source = "#define VG_MAX_HITS " + std::to_string(kOpenClMaxHits) + "\n";
    std::vector<const char*> parts{"VG_COMMON"};
    if (task != GpuTask::Gpg) {
        parts.push_back("VG_UINT256");
    }
    if (task == GpuTask::Gpg) {
        source += "#define VG_GPG 1\n";
        parts.push_back("VG_SHA1");
    } else if (ed25519_task(task)) {
        const bool ton = task == GpuTask::TonKey || task == GpuTask::TonMnemonic;
        source += ton ? "#define VG_TON 1\n" : "#define VG_SOL 1\n";
        if (task == GpuTask::SolMnemonic || task == GpuTask::TonMnemonic) {
            source += ton ? "#define VG_TON_MNEMONIC 1\n" : "#define VG_SOL_MNEMONIC 1\n";
        }
        parts.insert(parts.end(), {"VG_SHA2", "VG_BIP39", "VG_FE25519", "VG_ED25519", ton ? "VG_TON" : "VG_SOL"});
    } else {
        parts.insert(parts.end(), {"VG_SHA1", "VG_SECP", "VG_KECCAK"});
        if (task == GpuTask::Onion) {
            source += "#define VG_ONION 1\n";
            parts.insert(parts.end(), {"VG_FE25519", "VG_ONION"});
        } else {
            parts.insert(parts.end(), {"VG_SHA2", "VG_BIP39", "VG_MNEMONIC", "VG_ETH"});
            if (task == GpuTask::TronKey || task == GpuTask::TronMnemonic) {
                source += "#define VG_TRON 1\n";
                parts.push_back("VG_TRON");
            }
            if (task == GpuTask::EthMnemonic || task == GpuTask::TronMnemonic) {
                source += "#define VG_MNEMONIC 1\n";
            } else {
                parts.push_back("VG_KEYS");
            }
        }
    }
    parts.push_back("VG_SEARCH");
    for (const auto* part : parts) {
        if (!append_source(source, part, error)) {
            return false;
        }
    }
    std::erase(source, '\r');
    return true;
}

cl_kernel create_kernels(cl_program program, GpuTask task, cl_kernel& advance, std::string& error)
{
    const auto& api = opencl_api();
    cl_int status = CL_SUCCESS;
    cl_kernel kernel = api.clCreateKernel(program, "search", &status);
    if (!cl_check(status, "kernel creation", error)) {
        return nullptr;
    }
    if (task == GpuTask::TonMnemonic) {
        advance = api.clCreateKernel(program, "advance_seed", &status);
        if (!cl_check(status, "TON seed kernel creation", error)) {
            api.clReleaseKernel(kernel);
            return nullptr;
        }
    }
    return kernel;
}

}

cl_kernel build_search_kernel(cl_context context, const OpenClDevice& device, GpuTask task, cl_kernel& advance, std::string& error)
{
    const auto& api = opencl_api();
    std::string source;
    if (!search_source(task, source, error)) {
        return nullptr;
    }
    const OpenClCache cache(device, source);
    for (const char* options : {kBuildOptions, kPortableOptions}) {
        if (cl_program cached = cache.load(context, options)) {
            std::string ignored;
            cl_kernel kernel = create_kernels(cached, task, advance, ignored);
            api.clReleaseProgram(cached);
            if (kernel) {
                std::fprintf(stderr, "OpenCL: loaded cached kernel for %s from ./kernels/\n", device.info.name.c_str());
                return kernel;
            }
        }
    }
    std::fprintf(stderr, "OpenCL: building the search kernel for %s ...\n", device.info.name.c_str());
    const char* text = source.c_str();
    cl_int status = CL_SUCCESS;
    cl_program program = api.clCreateProgramWithSource(context, 1, &text, nullptr, &status);
    if (!cl_check(status, "program creation", error)) {
        return nullptr;
    }
    cl_kernel kernel = nullptr;
    const char* options = kBuildOptions;
    status = api.clBuildProgram(program, 1, &device.id, options, nullptr, nullptr);
    if (status == CL_BUILD_PROGRAM_FAILURE) {
        options = kPortableOptions;
        status = api.clBuildProgram(program, 1, &device.id, options, nullptr, nullptr);
    }
    if (!cl_check(status, "kernel build", error)) {
        size_t size = 0;
        if (api.clGetProgramBuildInfo(program, device.id, CL_PROGRAM_BUILD_LOG, 0, nullptr, &size) == CL_SUCCESS && size > 1) {
            std::vector<char> log(size + 1);
            if (api.clGetProgramBuildInfo(program, device.id, CL_PROGRAM_BUILD_LOG, size, log.data(), nullptr) == CL_SUCCESS) {
                error += "\n";
                error += log.data();
            }
        }
    } else {
        kernel = create_kernels(program, task, advance, error);
        if (kernel) {
            std::fputs(cache.save(program, options) ? "OpenCL: saved compiled kernel to ./kernels/\n"
                                                   : "OpenCL: kernel cache unavailable, continuing without saving.\n", stderr);
        }
    }
    api.clReleaseProgram(program);
    return kernel;
}
