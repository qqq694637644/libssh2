// SPDX-License-Identifier: BSD-3-Clause
#ifndef PROXY_CONFIG_HPP
#define PROXY_CONFIG_HPP

#include <cstdint>
#include <istream>
#include <map>
#include <string>

namespace proxy {

enum class Role { relay, access, endpoint };

struct Config {
    Role role;
    std::string address;
    std::uint16_t port = 0;
    std::string token;
    std::string server_fingerprint;
    unsigned heartbeat_interval = 15;
    unsigned heartbeat_timeout = 45;
    // Only loopback TCP services are in scope. No target host is accepted.
    // Relay: authorized service port; endpoint: service port; access: local port.
    std::map<std::string, std::uint16_t> mappings;
};

// Throws std::runtime_error without echoing configuration values or secrets.
Config parse_config(std::istream& input, Role role);

// Offline policy validation. Authentication and transport are separate concerns.
void validate_mapping_group(const Config& relay, const Config& access,
                            const Config& endpoint);

} // namespace proxy
#endif
