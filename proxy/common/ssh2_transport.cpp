// SPDX-License-Identifier: BSD-3-Clause
#include "ssh2_transport.hpp"

#include <ws2tcpip.h>

#include <array>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace proxy {
namespace {

std::string socket_error(const char* what)
{
    return std::string(what) + " (winsock=" + std::to_string(WSAGetLastError()) + ")";
}

std::string hex_hash(const unsigned char* data, std::size_t size)
{
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for(std::size_t i = 0; i < size; ++i) out << std::setw(2) << unsigned(data[i]);
    return out.str();
}

bool verify_or_pin(LIBSSH2_SESSION* session, const std::string& path,
                   std::string& error)
{
    const auto* hash = reinterpret_cast<const unsigned char*>(
        libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_SHA256));
    if(!hash) {
        error = "server host key SHA-256 is unavailable";
        return false;
    }
    const auto current = hex_hash(hash, 32);
    std::ifstream existing(path, std::ios::binary);
    if(existing) {
        std::string pinned;
        std::getline(existing, pinned);
        while(!pinned.empty() && (pinned.back() == '\r' || pinned.back() == '\n' ||
                                  pinned.back() == ' ' || pinned.back() == '\t')) {
            pinned.pop_back();
        }
        if(pinned != current) {
            error = "server host key fingerprint changed";
            return false;
        }
        return true;
    }
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if(!output) {
        error = "cannot create server fingerprint sidecar";
        return false;
    }
    output << current << "\n";
    if(!output) {
        error = "cannot persist server fingerprint sidecar";
        return false;
    }
    return true;
}

bool write_all(LIBSSH2_CHANNEL* channel, const char* data, std::size_t size,
               std::string& error)
{
    std::size_t offset = 0;
    while(offset < size) {
        const auto written = libssh2_channel_write(channel, data + offset,
                                                    size - offset);
        if(written < 0) {
            error = "SSH channel write failed (" + std::to_string(written) + ")";
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

constexpr long kCleanupTimeoutMs = 1000;

} // namespace

bool winsock_start(std::string& error)
{
    WSADATA data{};
    if(WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        error = socket_error("WSAStartup failed");
        return false;
    }
    return true;
}

void winsock_stop()
{
    WSACleanup();
}

bool socket_nonblocking(SOCKET socket, std::string& error)
{
    u_long mode = 1;
    if(ioctlsocket(socket, FIONBIO, &mode) != 0) {
        error = socket_error("cannot enable nonblocking socket mode");
        return false;
    }
    return true;
}

SOCKET connect_ipv4(const std::string& address, std::uint16_t port,
                    std::string& error)
{
    SOCKET socket_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(socket_fd == INVALID_SOCKET) {
        error = socket_error("socket creation failed");
        return INVALID_SOCKET;
    }
    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    if(inet_pton(AF_INET, address.c_str(), &target.sin_addr) != 1) {
        error = "invalid IPv4 address";
        closesocket(socket_fd);
        return INVALID_SOCKET;
    }
    if(connect(socket_fd, reinterpret_cast<sockaddr*>(&target), sizeof(target)) != 0) {
        error = socket_error("TCP connect failed");
        closesocket(socket_fd);
        return INVALID_SOCKET;
    }
    return socket_fd;
}

SOCKET connect_loopback(std::uint16_t port, std::string& error)
{
    return connect_ipv4("127.0.0.1", port, error);
}

SOCKET listen_loopback(std::uint16_t port, std::string& error)
{
    SOCKET socket_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(socket_fd == INVALID_SOCKET) {
        error = socket_error("listener socket creation failed");
        return INVALID_SOCKET;
    }
    BOOL exclusive = TRUE;
    setsockopt(socket_fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if(bind(socket_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
       listen(socket_fd, SOMAXCONN) != 0) {
        error = socket_error("listener bind/listen failed");
        closesocket(socket_fd);
        return INVALID_SOCKET;
    }
    if(!socket_nonblocking(socket_fd, error)) {
        closesocket(socket_fd);
        return INVALID_SOCKET;
    }
    return socket_fd;
}

bool ssh2_connect(Ssh2Connection& connection, const Config& config,
                  const std::string& username,
                  const std::string& fingerprint_path,
                  std::string& error)
{
    connection.socket = connect_ipv4(config.address, config.port, error);
    if(connection.socket == INVALID_SOCKET) return false;
    connection.session = libssh2_session_init();
    if(!connection.session) {
        error = "libssh2 session allocation failed";
        closesocket(connection.socket);
        connection.socket = INVALID_SOCKET;
        return false;
    }
    libssh2_session_set_timeout(connection.session, 10000);
    if(libssh2_session_handshake(connection.session, connection.socket) != 0) {
        error = "SSH handshake failed";
        ssh2_disconnect(connection);
        return false;
    }
    if(!verify_or_pin(connection.session, fingerprint_path, error)) {
        ssh2_disconnect(connection);
        return false;
    }
    if(libssh2_userauth_password_ex(connection.session, username.c_str(),
                                    static_cast<unsigned>(username.size()),
                                    config.token.c_str(),
                                    static_cast<unsigned>(config.token.size()),
                                    nullptr) != 0 ||
       !libssh2_userauth_authenticated(connection.session)) {
        error = "shared token authentication failed";
        ssh2_disconnect(connection);
        return false;
    }
    libssh2_session_set_blocking(connection.session, 0);
    return true;
}

void ssh2_disconnect(Ssh2Connection& connection)
{
    if(connection.session) {
        libssh2_session_set_timeout(connection.session, kCleanupTimeoutMs);
        libssh2_session_set_blocking(connection.session, 1);
        libssh2_session_disconnect(connection.session, "proxy shutdown");
        libssh2_session_free(connection.session);
        connection.session = nullptr;
    }
    if(connection.socket != INVALID_SOCKET) {
        shutdown(connection.socket, SD_BOTH);
        closesocket(connection.socket);
        connection.socket = INVALID_SOCKET;
    }
}

LIBSSH2_CHANNEL* ssh2_open_channel_with_header(Ssh2Connection& connection,
                                                const std::string& header,
                                                std::string& error)
{
    libssh2_session_set_blocking(connection.session, 1);
    LIBSSH2_CHANNEL* channel = libssh2_channel_open_session(connection.session);
    if(!channel) {
        error = "cannot open SSH session channel";
        libssh2_session_set_blocking(connection.session, 0);
        return nullptr;
    }
    if(!write_all(channel, header.data(), header.size(), error)) {
        libssh2_channel_close(channel);
        libssh2_channel_free(channel);
        libssh2_session_set_blocking(connection.session, 0);
        return nullptr;
    }
    libssh2_session_set_blocking(connection.session, 0);
    return channel;
}

bool ssh2_write_line(Ssh2Connection& connection, LIBSSH2_CHANNEL* channel,
                     const std::string& line, std::string& error)
{
    libssh2_session_set_blocking(connection.session, 1);
    const bool result = write_all(channel, line.data(), line.size(), error);
    libssh2_session_set_blocking(connection.session, 0);
    return result;
}

void ssh2_close_channel(Ssh2Connection& connection, LIBSSH2_CHANNEL*& channel)
{
    if(!channel) return;
    const long previous_timeout =
        libssh2_session_get_timeout(connection.session);
    libssh2_session_set_timeout(connection.session, kCleanupTimeoutMs);
    libssh2_session_set_blocking(connection.session, 1);
    libssh2_channel_send_eof(channel);
    libssh2_channel_close(channel);
    libssh2_channel_free(channel);
    libssh2_session_set_blocking(connection.session, 0);
    libssh2_session_set_timeout(connection.session, previous_timeout);
    channel = nullptr;
}

std::string fingerprint_sidecar(const std::string& config_path)
{
    return config_path + ".server.sha256";
}

} // namespace proxy
