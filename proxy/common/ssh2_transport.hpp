// SPDX-License-Identifier: BSD-3-Clause
#ifndef PROXY_SSH2_TRANSPORT_HPP
#define PROXY_SSH2_TRANSPORT_HPP

#include "config.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <libssh2.h>

#include <cstdint>
#include <string>

namespace proxy {

struct Ssh2Connection {
    SOCKET socket = INVALID_SOCKET;
    LIBSSH2_SESSION* session = nullptr;
};

bool winsock_start(std::string& error);
void winsock_stop();
bool socket_nonblocking(SOCKET socket, std::string& error);
SOCKET connect_ipv4(const std::string& address, std::uint16_t port,
                    std::string& error);
SOCKET connect_loopback(std::uint16_t port, std::string& error);
SOCKET listen_loopback(std::uint16_t port, std::string& error);

bool ssh2_connect(Ssh2Connection& connection, const Config& config,
                  const std::string& username,
                  const std::string& fingerprint_path,
                  std::string& error);
void ssh2_disconnect(Ssh2Connection& connection);

LIBSSH2_CHANNEL* ssh2_open_channel_with_header(Ssh2Connection& connection,
                                                const std::string& header,
                                                std::string& error);
bool ssh2_write_line(Ssh2Connection& connection, LIBSSH2_CHANNEL* channel,
                     const std::string& line, std::string& error);
void ssh2_close_channel(Ssh2Connection& connection, LIBSSH2_CHANNEL*& channel);

std::string fingerprint_sidecar(const std::string& config_path);

} // namespace proxy
#endif
