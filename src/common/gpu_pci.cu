#include "gpu_pci.h"

#include <cuda_runtime.h>

bool gpu_pci_bus_id(int device, std::string& out)
{
    char buffer[64] = {};
    const cudaError_t status = cudaDeviceGetPCIBusId(buffer, static_cast<int>(sizeof(buffer)), device);
    if (status != cudaSuccess) {
        cudaGetLastError();
        return false;
    }
    out = buffer;
    return true;
}
