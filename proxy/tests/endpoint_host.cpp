// SPDX-License-Identifier: BSD-3-Clause
#include "libssh2_proxy.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

namespace {
using StartFn = int (*)(const char*);
using StopFn = void (*)(void);
using StatusFn = int (*)(void);
using ErrorFn = size_t (*)(char*, size_t);

bool exists(const std::string& path)
{
    std::ifstream input(path, std::ios::binary);
    return static_cast<bool>(input);
}
} // namespace

int main(int argc, char** argv)
{
    if(argc != 4) {
        std::cerr << "usage: endpoint_host.exe libssh2.dll forward.ini stop-file\n";
        return 2;
    }

    HMODULE module = LoadLibraryA(argv[1]);
    if(!module) {
        std::cerr << "LoadLibrary failed: " << GetLastError() << "\n";
        return 3;
    }

    const auto start = reinterpret_cast<StartFn>(
        GetProcAddress(module, "libssh2_proxy_start"));
    const auto stop = reinterpret_cast<StopFn>(
        GetProcAddress(module, "libssh2_proxy_stop"));
    const auto status = reinterpret_cast<StatusFn>(
        GetProcAddress(module, "libssh2_proxy_get_status"));
    const auto last_error = reinterpret_cast<ErrorFn>(
        GetProcAddress(module, "libssh2_proxy_last_error"));

    if(!start || !stop || !status || !last_error) {
        std::cerr << "proxy ABI exports are missing\n";
        FreeLibrary(module);
        return 4;
    }

    if(start(argv[2]) != 0) {
        std::cerr << "proxy start was rejected\n";
        FreeLibrary(module);
        return 5;
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while(std::chrono::steady_clock::now() < deadline) {
        const int current = status();
        if(current == LIBSSH2_PROXY_RUNNING) break;
        if(current == LIBSSH2_PROXY_ERROR) {
            char buffer[512]{};
            last_error(buffer, sizeof(buffer));
            std::cerr << "endpoint error: " << buffer << "\n";
            stop();
            FreeLibrary(module);
            return 6;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if(status() != LIBSSH2_PROXY_RUNNING) {
        std::cerr << "endpoint did not reach running state\n";
        stop();
        FreeLibrary(module);
        return 7;
    }

    std::cout << "endpoint running\n";
    while(!exists(argv[3])) {
        if(status() == LIBSSH2_PROXY_ERROR) {
            char buffer[512]{};
            last_error(buffer, sizeof(buffer));
            std::cerr << "endpoint error: " << buffer << "\n";
            stop();
            FreeLibrary(module);
            return 8;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    stop();
    if(status() != LIBSSH2_PROXY_STOPPED &&
       status() != LIBSSH2_PROXY_ERROR) {
        std::cerr << "endpoint did not stop cleanly\n";
        FreeLibrary(module);
        return 9;
    }

    if(!FreeLibrary(module)) {
        std::cerr << "FreeLibrary failed: " << GetLastError() << "\n";
        return 10;
    }
    std::cout << "endpoint stopped and DLL unloaded\n";
    return 0;
}
