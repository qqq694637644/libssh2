// SPDX-License-Identifier: BSD-3-Clause
#include "libssh2_proxy.h"
#include "config.hpp"
#include "protocol.hpp"
#include "ssh2_transport.hpp"

#include <winsock2.h>
#include <libssh2.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;

struct Tunnel {
    std::string id;
    SOCKET socket = INVALID_SOCKET;
    LIBSSH2_CHANNEL* channel = nullptr;
    proxy::ByteQueue to_socket;
    proxy::ByteQueue to_channel;
    bool local_eof = false;
    bool channel_eof_sent = false;
    bool dead = false;
};

struct Runtime {
    std::mutex mutex;
    std::thread worker;
    std::atomic<int> status{LIBSSH2_PROXY_STOPPED};
    std::atomic_bool stop{false};
    std::string config_path;
    std::string error;
} runtime;

proxy::Config load_config(const std::string& path)
{
    std::ifstream input(path, std::ios::binary);
    if(!input) throw std::runtime_error("cannot open endpoint configuration");
    return proxy::parse_config(input, proxy::Role::endpoint);
}

void set_error(const std::string& error)
{
    std::lock_guard<std::mutex> lock(runtime.mutex);
    runtime.error = error;
}

bool would_block()
{
    return WSAGetLastError() == WSAEWOULDBLOCK;
}

void close_socket(SOCKET& socket)
{
    if(socket != INVALID_SOCKET) {
        shutdown(socket, SD_BOTH);
        closesocket(socket);
        socket = INVALID_SOCKET;
    }
}

bool flush_socket(Tunnel& tunnel)
{
    while(!tunnel.to_socket.empty()) {
        const int length = static_cast<int>(std::min<std::size_t>(
            tunnel.to_socket.contiguous_size(), 1u << 20));
        const int written = send(tunnel.socket, tunnel.to_socket.data(), length, 0);
        if(written > 0) {
            tunnel.to_socket.consume(static_cast<std::size_t>(written));
            continue;
        }
        if(written == SOCKET_ERROR && would_block()) return true;
        return false;
    }
    return true;
}

bool flush_channel(Tunnel& tunnel)
{
    while(!tunnel.to_channel.empty()) {
        const auto written = libssh2_channel_write(
            tunnel.channel, tunnel.to_channel.data(),
            tunnel.to_channel.contiguous_size());
        if(written > 0) {
            tunnel.to_channel.consume(static_cast<std::size_t>(written));
            continue;
        }
        if(written == LIBSSH2_ERROR_EAGAIN) return true;
        return false;
    }
    return true;
}

bool pump_tunnel(Tunnel& tunnel)
{
    char buffer[proxy::kIoChunk];

    if(!tunnel.local_eof) {
        for(;;) {
            const int received = recv(tunnel.socket, buffer, sizeof(buffer), 0);
            if(received > 0) {
                if(!tunnel.to_channel.append(buffer,
                                             static_cast<std::size_t>(received))) {
                    return false;
                }
                continue;
            }
            if(received == 0) {
                tunnel.local_eof = true;
                break;
            }
            if(would_block()) break;
            return false;
        }
    }

    if(!flush_channel(tunnel)) return false;

    if(tunnel.local_eof && tunnel.to_channel.empty() &&
       !tunnel.channel_eof_sent) {
        const int result = libssh2_channel_send_eof(tunnel.channel);
        if(result == 0) tunnel.channel_eof_sent = true;
        else if(result != LIBSSH2_ERROR_EAGAIN) return false;
    }

    for(;;) {
        const auto received = libssh2_channel_read(tunnel.channel,
                                                   buffer, sizeof(buffer));
        if(received > 0) {
            if(!tunnel.to_socket.append(buffer,
                                        static_cast<std::size_t>(received))) {
                return false;
            }
            continue;
        }
        if(received == 0 || received == LIBSSH2_ERROR_EAGAIN) break;
        return false;
    }

    if(!flush_socket(tunnel)) return false;
    if(libssh2_channel_eof(tunnel.channel) && tunnel.to_socket.empty()) {
        return false;
    }
    return true;
}

std::vector<std::string> split_words(const std::string& line)
{
    std::vector<std::string> words;
    std::size_t start = 0;
    while(start < line.size()) {
        while(start < line.size() && line[start] == ' ') ++start;
        if(start == line.size()) break;
        const auto end = line.find(' ', start);
        words.push_back(line.substr(start, end == std::string::npos ?
                                           std::string::npos : end - start));
        if(end == std::string::npos) break;
        start = end + 1;
    }
    return words;
}

bool queue_control(proxy::ByteQueue& output, const std::string& line,
                   std::string& error)
{
    if(output.append(line)) return true;
    error = "control output queue exceeded limit";
    return false;
}

bool flush_control(LIBSSH2_CHANNEL* control, proxy::ByteQueue& output,
                   std::string& error)
{
    while(!output.empty()) {
        const auto written = libssh2_channel_write(
            control, output.data(), output.contiguous_size());
        if(written > 0) {
            output.consume(static_cast<std::size_t>(written));
            continue;
        }
        if(written == 0 || written == LIBSSH2_ERROR_EAGAIN) return true;
        error = "control channel write failed (" +
                std::to_string(written) + ")";
        return false;
    }
    return true;
}

bool handle_open(const proxy::Config& config,
                 proxy::Ssh2Connection& ssh,
                  proxy::ByteQueue& control_output,
                 const std::vector<std::string>& words,
                 std::vector<std::unique_ptr<Tunnel>>& tunnels,
                 std::string& error)
{
    if(words.size() != 3 || words[0] != "OPEN" ||
       !proxy::protocol_atom(words[1]) || !proxy::protocol_atom(words[2])) {
        error = "invalid relay OPEN request";
        return false;
    }
    const auto mapping = config.mappings.find(words[2]);
    if(mapping == config.mappings.end()) {
        return queue_control(control_output,
                             "FAIL " + words[1] + "\n", error);
    }

    SOCKET target = proxy::connect_loopback(mapping->second, error);
    if(target == INVALID_SOCKET) {
        return queue_control(control_output,
                             "FAIL " + words[1] + "\n", error);
    }
    if(!proxy::socket_nonblocking(target, error)) {
        closesocket(target);
        return false;
    }
    std::cerr << "endpoint OPEN " << words[1] << " mapping=" << words[2]
              << " target=127.0.0.1:" << mapping->second << "\n";

    auto tunnel = std::make_unique<Tunnel>();
    tunnel->id = words[1];
    tunnel->socket = target;
    tunnel->channel = proxy::ssh2_open_channel_with_header(
        ssh, "ATTACH " + tunnel->id + "\n", error);
    if(!tunnel->channel) {
        close_socket(tunnel->socket);
        return queue_control(control_output,
                             "FAIL " + tunnel->id + "\n", error);
    }
    std::cerr << "endpoint ATTACH " << tunnel->id << "\n";
    tunnels.push_back(std::move(tunnel));
    return true;
}

void worker_main(std::string config_path)
{
    try {
        runtime.status = LIBSSH2_PROXY_STARTING;
        const auto config = load_config(config_path);
        std::string error;

        if(!proxy::winsock_start(error)) throw std::runtime_error(error);
        struct WinsockCleanup {
            ~WinsockCleanup() { proxy::winsock_stop(); }
        } winsock_cleanup;

        if(libssh2_init(0) != 0) {
            throw std::runtime_error("libssh2 initialization failed");
        }
        struct LibsshCleanup {
            ~LibsshCleanup() { libssh2_exit(); }
        } libssh_cleanup;

        proxy::Ssh2Connection ssh;
        if(!proxy::ssh2_connect(ssh, config, "endpoint",
                                proxy::fingerprint_sidecar(config_path), error)) {
            throw std::runtime_error(error);
        }
        struct SshCleanup {
            proxy::Ssh2Connection& ssh;
            ~SshCleanup() { proxy::ssh2_disconnect(ssh); }
        } ssh_cleanup{ssh};

        LIBSSH2_CHANNEL* control =
            proxy::ssh2_open_channel_with_header(ssh, "CONTROL endpoint\n", error);
        if(!control) throw std::runtime_error(error);

        std::vector<std::unique_ptr<Tunnel>> tunnels;
        struct EndpointIoCleanup {
            proxy::Ssh2Connection& ssh;
            LIBSSH2_CHANNEL*& control;
            std::vector<std::unique_ptr<Tunnel>>& tunnels;

            void close()
            {
                for(auto& tunnel : tunnels) {
                    close_socket(tunnel->socket);
                    proxy::ssh2_close_channel(ssh, tunnel->channel);
                }
                tunnels.clear();
                proxy::ssh2_close_channel(ssh, control);
            }

            ~EndpointIoCleanup() { close(); }
        } io_cleanup{ssh, control, tunnels};

        for(const auto& mapping : config.mappings) {
            if(!proxy::ssh2_write_line(
                   ssh, control,
                   "REGISTER " + mapping.first + " " +
                       std::to_string(mapping.second) + "\n",
                   error)) {
                proxy::ssh2_close_channel(ssh, control);
                throw std::runtime_error(error);
            }
        }
        if(!proxy::ssh2_write_line(ssh, control, "READY\n", error)) {
            throw std::runtime_error(error);
        }
        std::cerr << "endpoint registration sent; waiting for READY OK\n";

        proxy::LineBuffer control_lines;
        proxy::ByteQueue control_output;
        auto last_ping = Clock::now();
        auto last_pong = Clock::now();
        bool relay_ready = false;

        while(!runtime.stop) {
            char buffer[2048];
            for(;;) {
                const auto result =
                    libssh2_channel_read(control, buffer, sizeof(buffer));
                if(result > 0) {
                    if(!control_lines.append(buffer,
                                             static_cast<std::size_t>(result))) {
                        throw std::runtime_error("control channel input exceeded limit");
                    }
                    std::string line;
                    while(control_lines.next(line)) {
                        const auto words = split_words(line);
                        if(words.size() == 2 && words[0] == "PONG") {
                            last_pong = Clock::now();
                        }
                        else if(words.size() == 2 && words[0] == "READY" &&
                                words[1] == "OK") {
                            relay_ready = true;
                            runtime.status = LIBSSH2_PROXY_RUNNING;
                            std::cerr << "endpoint READY OK\n";
                        }
                        else if(!words.empty() && words[0] == "OPEN") {
                            if(!relay_ready) {
                                throw std::runtime_error(
                                    "relay sent OPEN before registration acknowledgement");
                            }
                            if(!handle_open(config, ssh, control_output, words,
                                            tunnels, error)) {
                                throw std::runtime_error(error);
                            }
                        }
                        else {
                            throw std::runtime_error("unexpected relay control message");
                        }
                    }
                    continue;
                }
                if(result == 0 || result == LIBSSH2_ERROR_EAGAIN) break;
                throw std::runtime_error("relay control channel read failed");
            }

            if(libssh2_channel_eof(control)) {
                throw std::runtime_error("relay closed endpoint control channel");
            }

            if(!relay_ready &&
               Clock::now() - last_pong >
                   std::chrono::seconds(config.heartbeat_timeout)) {
                throw std::runtime_error("relay did not acknowledge endpoint registration");
            }

            const auto now = Clock::now();
            if(now - last_ping >= std::chrono::seconds(config.heartbeat_interval)) {
                const auto value =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        now.time_since_epoch()).count();
                if(!queue_control(
                       control_output,
                       "PING " + std::to_string(value) + "\n", error)) {
                    throw std::runtime_error(error);
                }
                last_ping = now;
            }
            if(!flush_control(control, control_output, error)) {
                throw std::runtime_error(error);
            }
            if(now - last_pong >= std::chrono::seconds(config.heartbeat_timeout)) {
                throw std::runtime_error("relay heartbeat timed out");
            }

            for(auto& tunnel : tunnels) {
                if(!tunnel->dead && !pump_tunnel(*tunnel)) tunnel->dead = true;
            }
            for(auto it = tunnels.begin(); it != tunnels.end();) {
                if(!(*it)->dead) {
                    ++it;
                    continue;
                }
                close_socket((*it)->socket);
                proxy::ssh2_close_channel(ssh, (*it)->channel);
                it = tunnels.erase(it);
            }

            Sleep(5);
        }

        runtime.status = LIBSSH2_PROXY_STOPPING;
        io_cleanup.close();
        runtime.status = LIBSSH2_PROXY_STOPPED;
    }
    catch(const std::exception& error) {
        set_error(error.what());
        runtime.status = runtime.stop ? LIBSSH2_PROXY_STOPPED : LIBSSH2_PROXY_ERROR;
    }
}

void join_worker()
{
    if(runtime.worker.joinable()) runtime.worker.join();
}

} // namespace

extern "C" {

int libssh2_proxy_start(const char* config_path)
{
    if(!config_path || !*config_path) return -1;
    std::lock_guard<std::mutex> lock(runtime.mutex);
    const int current = runtime.status.load();
    if(current == LIBSSH2_PROXY_STARTING || current == LIBSSH2_PROXY_RUNNING ||
       current == LIBSSH2_PROXY_STOPPING || runtime.worker.joinable()) {
        return -2;
    }
    runtime.config_path = config_path;
    runtime.error.clear();
    runtime.stop = false;
    runtime.status = LIBSSH2_PROXY_STARTING;
    try {
        runtime.worker = std::thread(worker_main, runtime.config_path);
    }
    catch(...) {
        runtime.status = LIBSSH2_PROXY_ERROR;
        runtime.error = "cannot create endpoint worker thread";
        return -3;
    }
    return 0;
}

void libssh2_proxy_stop(void)
{
    runtime.stop = true;
    join_worker();
    if(runtime.status != LIBSSH2_PROXY_ERROR) runtime.status = LIBSSH2_PROXY_STOPPED;
}

int libssh2_proxy_get_status(void)
{
    return runtime.status.load();
}

size_t libssh2_proxy_last_error(char* buffer, size_t buffer_size)
{
    std::lock_guard<std::mutex> lock(runtime.mutex);
    if(runtime.error.empty()) {
        if(buffer && buffer_size) buffer[0] = '\0';
        return 0;
    }
    const size_t required = runtime.error.size() + 1;
    if(buffer && buffer_size) {
        const size_t count = std::min(buffer_size - 1, runtime.error.size());
        std::memcpy(buffer, runtime.error.data(), count);
        buffer[count] = '\0';
    }
    return required;
}

} // extern "C"
