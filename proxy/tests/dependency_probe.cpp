// SPDX-License-Identifier: BSD-3-Clause
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <libssh2.h>
#include <iostream>

int main()
{
    if(ssh_init() != SSH_OK) {
        std::cerr << "libssh initialization failed\n";
        return 1;
    }
    ssh_session server_session = ssh_new();
    ssh_bind server_bind = ssh_bind_new();
    if(!server_session || !server_bind) {
        if(server_session) ssh_free(server_session);
        if(server_bind) ssh_bind_free(server_bind);
        ssh_finalize();
        std::cerr << "libssh offline server allocation failed\n";
        return 1;
    }
    ssh_bind_free(server_bind);
    ssh_free(server_session);
    std::cout << "libssh: " << ssh_version(0) << '\n';
    ssh_finalize();

    if(libssh2_init(0) != 0) {
        std::cerr << "libssh2 initialization failed\n";
        return 1;
    }
    LIBSSH2_SESSION* session = libssh2_session_init();
    if(!session) {
        libssh2_exit();
        std::cerr << "libssh2 session allocation failed\n";
        return 1;
    }
    const int result = libssh2_session_free(session);
    std::cout << "libssh2: " << libssh2_version(0) << '\n';
    libssh2_exit();
    if(result != 0) {
        std::cerr << "libssh2 session cleanup failed\n";
        return 1;
    }
    std::cout << "Offline dependency probe passed; no SSH connection attempted.\n";
    return 0;
}
