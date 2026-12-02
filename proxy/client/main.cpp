// SPDX-License-Identifier: BSD-3-Clause
#include "config.hpp"
#include "protocol.hpp"
#include "ssh2_transport.hpp"

#include <winsock2.h>
#include <libssh2.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;

std::atomic_bool stop_requested{false};

BOOL WINAPI console_handler(DWORD signal)
{
    if(signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT ||
       signal == CTRL_CLOSE_EVENT || signal == CTRL_SHUTDOWN_EVENT) {
        stop_requested = true;
        return TRUE;
    }
    return FALSE;
}

proxy::Config load_config(const std::string& path)
{
    std::ifstream input(path, std::ios::binary);
    if(!input) throw std::runtime_error("cannot open client configuration");
    return proxy::parse_config(input, proxy::Role::access);
}

struct Listener {
    std::string mapping;
    SOCKET socket = INVALID_SOCKET;
};

struct Tunnel {
    std::string id;
    std::string mapping;
    SOCKET socket = INVALID_SOCKET;
    LIBSSH2_CHANNEL* channel = nullptr;
    proxy::ByteQueue to_socket;
    proxy::ByteQueue to_channel;
    bool local_eof = false;
    bool channel_eof_sent = false;
    bool dead = false;
};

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
        const auto length = static_cast<int>(std::min<std::size_t>(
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

bool read_control(LIBSSH2_CHANNEL* control, proxy::LineBuffer& lines,
                  Clock::time_point& last_pong, bool& endpoint_ready,
                  std::string& error)
{
    char buffer[2048];
    for(;;) {
        const auto result = libssh2_channel_read(control, buffer, sizeof(buffer));
        if(result > 0) {
            if(!lines.append(buffer, static_cast<std::size_t>(result))) {
                error = "control channel input exceeded limit";
                return false;
            }
            std::string line;
            while(lines.next(line)) {
                if(line.rfind("PONG ", 0) == 0) last_pong = Clock::now();
                else if(line == "READY 1") endpoint_ready = true;
                else if(line == "READY 0") endpoint_ready = false;
                else {
                    error = "unexpected relay control message";
                    return false;
                }
            }
            continue;
        }
        if(result == 0 || result == LIBSSH2_ERROR_EAGAIN) break;
        error = "control channel read failed";
        return false;
    }
    if(libssh2_channel_eof(control)) {
        error = "relay closed control channel";
        return false;
    }
    return true;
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

bool queue_ping(proxy::ByteQueue& output, Clock::time_point now,
                std::string& error)
{
    const auto value = std::chrono::duration_cast<std::chrono::milliseconds>(
                           now.time_since_epoch()).count();
    if(!output.append("PING " + std::to_string(value) + "\n")) {
        error = "control output queue exceeded limit";
        return false;
    }
    return true;
}

int run(const std::string& config_path)
{
    const auto config = load_config(config_path);
    std::string error;

    if(!proxy::winsock_start(error)) throw std::runtime_error(error);
    struct WinsockCleanup {
        ~WinsockCleanup() { proxy::winsock_stop(); }
    } winsock_cleanup;

    if(libssh2_init(0) != 0) throw std::runtime_error("libssh2 initialization failed");
    struct Libssh2Cleanup {
        ~Libssh2Cleanup() { libssh2_exit(); }
    } libssh_cleanup;

    proxy::Ssh2Connection ssh;
    if(!proxy::ssh2_connect(ssh, config, "access",
                            proxy::fingerprint_sidecar(config_path), error)) {
        throw std::runtime_error(error);
    }
    struct SshCleanup {
        proxy::Ssh2Connection& ssh;
        ~SshCleanup() { proxy::ssh2_disconnect(ssh); }
    } ssh_cleanup{ssh};

    LIBSSH2_CHANNEL* control =
        proxy::ssh2_open_channel_with_header(ssh, "CONTROL access\n", error);
    if(!control) throw std::runtime_error(error);

    std::vector<Listener> listeners;
    for(const auto& mapping : config.mappings) {
        Listener listener;
        listener.mapping = mapping.first;
        listener.socket = proxy::listen_loopback(mapping.second, error);
        if(listener.socket == INVALID_SOCKET) {
            for(auto& item : listeners) close_socket(item.socket);
            proxy::ssh2_close_channel(ssh, control);
            throw std::runtime_error(error);
        }
        listeners.push_back(listener);
        std::cout << "listening 127.0.0.1:" << mapping.second
                  << " -> " << mapping.first << "\n";
    }

    std::vector<std::unique_ptr<Tunnel>> tunnels;
    std::uint64_t next_id = 1;
    proxy::LineBuffer control_lines;
    proxy::ByteQueue control_output;
    auto last_ping = Clock::now();
    auto last_pong = Clock::now();
    bool endpoint_ready = false;

    std::cout << "waiting for endpoint registration\n";
    const auto ready_deadline =
        Clock::now() + std::chrono::seconds(config.heartbeat_timeout);
    while(!stop_requested && !endpoint_ready) {
        if(!read_control(control, control_lines, last_pong, endpoint_ready,
                         error)) {
            throw std::runtime_error(error);
        }
        const auto now = Clock::now();
        if(now - last_ping >= std::chrono::seconds(config.heartbeat_interval)) {
            if(!queue_ping(control_output, now, error)) {
                throw std::runtime_error(error);
            }
            last_ping = now;
        }
        if(!flush_control(control, control_output, error)) {
            throw std::runtime_error(error);
        }
        if(now >= ready_deadline ||
           now - last_pong >= std::chrono::seconds(config.heartbeat_timeout)) {
            throw std::runtime_error("endpoint did not become ready");
        }
        Sleep(5);
    }
    if(stop_requested) return 0;
    std::cout << "endpoint ready\n";

    while(!stop_requested) {
        if(!read_control(control, control_lines, last_pong, endpoint_ready,
                         error)) {
            throw std::runtime_error(error);
        }

        const auto now = Clock::now();
        if(now - last_ping >= std::chrono::seconds(config.heartbeat_interval)) {
            if(!queue_ping(control_output, now, error)) {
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

        for(auto& listener : listeners) {
            if(!endpoint_ready) break;
            for(;;) {
                SOCKET accepted = accept(listener.socket, nullptr, nullptr);
                if(accepted == INVALID_SOCKET) {
                    if(would_block()) break;
                    throw std::runtime_error("local accept failed");
                }
                if(!proxy::socket_nonblocking(accepted, error)) {
                    closesocket(accepted);
                    throw std::runtime_error(error);
                }

                auto tunnel = std::make_unique<Tunnel>();
                tunnel->mapping = listener.mapping;
                tunnel->socket = accepted;
                tunnel->id = "a" + std::to_string(next_id++);
                const std::string header = "OPEN " + tunnel->id + " " +
                                           tunnel->mapping + "\n";
                tunnel->channel =
                    proxy::ssh2_open_channel_with_header(ssh, header, error);
                if(!tunnel->channel) {
                    close_socket(tunnel->socket);
                    std::cerr << "connection rejected: " << error << "\n";
                    continue;
                }
                std::cerr << "client OPEN " << tunnel->id
                          << " mapping=" << tunnel->mapping << "\n";
                tunnels.push_back(std::move(tunnel));
            }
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

    for(auto& listener : listeners) close_socket(listener.socket);
    for(auto& tunnel : tunnels) {
        close_socket(tunnel->socket);
        proxy::ssh2_close_channel(ssh, tunnel->channel);
    }
    proxy::ssh2_close_channel(ssh, control);
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    SetConsoleCtrlHandler(console_handler, TRUE);
    if(argc != 2) {
        std::cerr << "usage: client.exe client.ini\n";
        return 2;
    }
    try {
        return run(argv[1]);
    }
    catch(const std::exception& error) {
        std::cerr << "client error: " << error.what() << "\n";
        return 1;
    }
}
