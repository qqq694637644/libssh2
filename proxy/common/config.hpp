// SPDX-License-Identifier: BSD-3-Clause
#ifndef PROXY_CONFIG_HPP
#define PROXY_CONFIG_HPP

#include <cstdint>
#include <istream>
#include <map>
#include <string>

namespace proxy {

enum class Role { relay, access };

struct Config {
    Role role;
    std::string address;
    std::uint16_t port = 0;
    std::string token;
    unsigned heartbeat_interval = 15;
    unsigned heartbeat_timeout = 45;
    // Relay: authorized service port; access: local listener port.
    std::map<std::string, std::uint16_t> mappings;
};

// Throws std::runtime_error without echoing configuration values or secrets.
Config parse_config(std::istream& input, Role role);

} // namespace proxy
#endif
