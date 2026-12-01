// SPDX-License-Identifier: BSD-3-Clause
// Test-only fixture: one loopback socket pair per case; no forwarding,
// remote destinations, command execution, or reusable service listener.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <libssh2.h>
#include <array>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <thread>
#include <type_traits>

namespace {
constexpr char user[] = "fixture";
constexpr char password[] = "test-only-password-not-a-real-secret";

void require(bool ok, const char* description)
{
    if(!ok) throw std::runtime_error(description);
}

struct Socket {
    SOCKET fd = INVALID_SOCKET;
    ~Socket() { if(fd != INVALID_SOCKET) closesocket(fd); }
    Socket() = default;
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};

struct Libraries {
    bool winsock = false, ssh = false, ssh2 = false;
    void initialize()
    {
        WSADATA data{};
        winsock = WSAStartup(MAKEWORD(2, 2), &data) == 0;
        require(winsock, "Winsock initialization");
        ssh = ssh_init() == SSH_OK;
        require(ssh, "libssh initialization");
        ssh2 = libssh2_init(0) == 0;
        require(ssh2, "libssh2 initialization");
    }
    ~Libraries()
    {
        if(ssh2) libssh2_exit();
        if(ssh) ssh_finalize();
        if(winsock) WSACleanup();
    }
};

enum class Case { valid, invalid_password, invalid_host };

void run(Case test)
{
    using Bind = std::unique_ptr<std::remove_pointer_t<ssh_bind>, decltype(&ssh_bind_free)>;
    using Session = std::unique_ptr<std::remove_pointer_t<ssh_session>, decltype(&ssh_free)>;
    using Key = std::unique_ptr<std::remove_pointer_t<ssh_key>, decltype(&ssh_key_free)>;

    Bind bind_options(ssh_bind_new(), ssh_bind_free);
    Session server(ssh_new(), ssh_free);
    require(bind_options && server, "server allocation");
    const bool no_config = false;
    require(ssh_bind_options_set(bind_options.get(), SSH_BIND_OPTIONS_PROCESS_CONFIG,
                                 &no_config) == SSH_OK, "disable external config");

    ssh_key raw = nullptr;
    require(ssh_pki_generate(SSH_KEYTYPE_RSA, 3072, &raw) == SSH_OK,
            "temporary fixture host key generation");
    Key private_key(raw, ssh_key_free);
    ssh_key pub = nullptr;
    require(ssh_pki_export_privkey_to_pubkey(private_key.get(), &pub) == SSH_OK,
            "fixture public key export");
    Key public_key(pub, ssh_key_free);
    unsigned char* hash = nullptr;
    size_t hash_size = 0;
    require(ssh_get_publickey_hash(public_key.get(), SSH_PUBLICKEY_HASH_SHA256,
                                   &hash, &hash_size) == SSH_OK, "fixture fingerprint");
    std::array<unsigned char, 32> expected{};
    if(hash_size == expected.size()) std::memcpy(expected.data(), hash, hash_size);
    ssh_clean_pubkey_hash(&hash);
    require(hash_size == expected.size(), "SHA256 hash size");
    if(test == Case::invalid_host) expected[0] ^= 1;
    require(ssh_bind_options_set(bind_options.get(), SSH_BIND_OPTIONS_IMPORT_KEY,
                                 private_key.get()) == SSH_OK, "import fixture host key");
    private_key.release(); // The libssh bind owns the imported key.

    Socket listener, client_socket, accepted;
    listener.fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    require(listener.fd != INVALID_SOCKET, "fixture listener socket");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0; // Ephemeral port, never configurable.
    require(::bind(listener.fd, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)) == 0, "fixture loopback bind");
    require(listen(listener.fd, 1) == 0, "fixture listen");
    int address_size = sizeof(address);
    require(getsockname(listener.fd, reinterpret_cast<sockaddr*>(&address),
                        &address_size) == 0, "fixture port");

    client_socket.fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    require(client_socket.fd != INVALID_SOCKET, "fixture client socket");
    require(connect(client_socket.fd, reinterpret_cast<sockaddr*>(&address),
                    sizeof(address)) == 0, "fixture loopback connect");
    accepted.fd = accept(listener.fd, nullptr, nullptr);
    require(accepted.fd != INVALID_SOCKET, "fixture accept");
    closesocket(listener.fd);
    listener.fd = INVALID_SOCKET; // Exactly one connection; no persistent listener.

    const long timeout = 5;
    require(ssh_options_set(server.get(), SSH_OPTIONS_TIMEOUT, &timeout) == SSH_OK,
            "server timeout");
    const int accept_result = ssh_bind_accept_fd(bind_options.get(), server.get(),
                                                 accepted.fd);
    if(ssh_get_fd(server.get()) == accepted.fd) accepted.fd = INVALID_SOCKET;
    require(accept_result == SSH_OK, "libssh accept_fd");
    ssh_set_auth_methods(server.get(), SSH_AUTH_METHOD_PASSWORD);
    std::unique_ptr<LIBSSH2_SESSION, decltype(&libssh2_session_free)>
        client(libssh2_session_init(), libssh2_session_free);
    require(client != nullptr, "libssh2 session");
    libssh2_session_set_timeout(client.get(), 5000);

    bool server_handshake = false, auth_seen = false, auth_allowed = false;
    bool server_reply_ok = false;
    std::thread worker([&] {
        server_handshake = ssh_handle_key_exchange(server.get()) == SSH_OK;
        if(!server_handshake) return;
        // Bounded number of fixture requests, no channels or commands accepted.
        for(int attempt = 0; attempt < 4; ++attempt) {
            ssh_message msg = ssh_message_get(server.get());
            if(!msg) break;
            if(ssh_message_type(msg) == SSH_REQUEST_AUTH &&
               ssh_message_subtype(msg) == SSH_AUTH_METHOD_PASSWORD) {
                auth_seen = true;
                const char* u = ssh_message_auth_user(msg);
                const char* p = ssh_message_auth_password(msg);
                auth_allowed = u && p && std::strcmp(u, user) == 0 &&
                               std::strcmp(p, password) == 0;
                server_reply_ok = (auth_allowed ?
                    ssh_message_auth_reply_success(msg, 0) :
                    ssh_message_reply_default(msg)) == SSH_OK;
                ssh_message_free(msg);
                break;
            }
            ssh_message_reply_default(msg);
            ssh_message_free(msg);
        }
    });

    const bool handshake = libssh2_session_handshake(client.get(),
                                                       client_socket.fd) == 0;
    bool verified = false, authenticated = false;
    int auth_result = -1;
    if(handshake) {
        const char* actual = libssh2_hostkey_hash(client.get(),
                                                 LIBSSH2_HOSTKEY_HASH_SHA256);
        verified = actual && std::memcmp(actual, expected.data(), expected.size()) == 0;
        if(verified) {
            const char* input = test == Case::invalid_password ? "incorrect" : password;
            auth_result = libssh2_userauth_password(client.get(), user, input);
            authenticated = libssh2_userauth_authenticated(client.get()) != 0;
        }
    }
    shutdown(client_socket.fd, SD_BOTH);
    worker.join();

    require(handshake && server_handshake, "SSH handshake compatibility");
    if(test == Case::invalid_host) {
        require(!verified && !auth_seen && !authenticated, "reject mismatched fingerprint before auth");
        std::cout << "PASS mismatched fingerprint: password not sent\n";
    }
    else if(test == Case::invalid_password) {
        require(verified && auth_seen && !auth_allowed && server_reply_ok &&
                auth_result == LIBSSH2_ERROR_AUTHENTICATION_FAILED && !authenticated,
                "reject wrong password");
        std::cout << "PASS wrong password rejected\n";
    }
    else {
        require(verified && auth_seen && auth_allowed && server_reply_ok &&
                auth_result == 0 && authenticated, "accept valid password");
        std::cout << "PASS verified host and correct password\n";
    }
}
} // namespace

int main()
{
    try {
        Libraries libraries;
        libraries.initialize();
        run(Case::valid);
        run(Case::invalid_password);
        run(Case::invalid_host);
        std::cout << "Loopback-only SSH authentication fixture passed. No channels opened.\n";
        return 0;
    }
    catch(const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
