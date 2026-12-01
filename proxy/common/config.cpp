// SPDX-License-Identifier: BSD-3-Clause
#include "config.hpp"

#include <algorithm>
#include <set>
#include <stdexcept>
#include <utility>

namespace proxy {
namespace {
using Section = std::map<std::string, std::string>;
using Ini = std::map<std::string, Section>;

[[noreturn]] void invalid(const char* message)
{
    throw std::runtime_error(message);
}

std::string trim(const std::string& s)
{
    const auto start = s.find_first_not_of(" \t\r");
    if(start == std::string::npos) {
        return {};
    }
    return s.substr(start, s.find_last_not_of(" \t\r") - start + 1);
}

bool identifier(const std::string& s)
{
    return !s.empty() && s.size() <= 64 &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) {
               return (c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-';
           });
}

unsigned number(const std::string& s, unsigned minimum, unsigned maximum)
{
    if(s.empty() || s.size() > 5) {
        invalid("invalid numeric value");
    }
    unsigned value = 0;
    for(unsigned char c : s) {
        if(c < '0' || c > '9') {
            invalid("invalid numeric value");
        }
        value = value * 10 + (c - '0');
        if(value > maximum) {
            invalid("numeric value out of range");
        }
    }
    if(value < minimum) {
        invalid("numeric value out of range");
    }
    return value;
}

bool ipv4(const std::string& s)
{
    unsigned octets[4] = {};
    std::size_t start = 0;
    for(unsigned i = 0; i < 4; ++i) {
        const auto end = s.find('.', start);
        if((i < 3 && end == std::string::npos) ||
           (i == 3 && end != std::string::npos)) {
            return false;
        }
        const auto part = s.substr(start, end == std::string::npos ?
                                              std::string::npos : end - start);
        if(part.empty() || part.size() > 3 ||
           (part.size() > 1 && part.front() == '0')) {
            return false;
        }
        try {
            octets[i] = number(part, 0, 255);
        }
        catch(const std::runtime_error&) {
            return false;
        }
        if(i < 3) {
            start = end + 1;
        }
    }
    // Explicit unicast address only. Wildcards and multicast are forbidden.
    return octets[0] != 0 && octets[0] < 224;
}

Ini read_ini(std::istream& input)
{
    Ini ini;
    std::string current, line;
    std::size_t total = 0;
    bool first = true;
    while(std::getline(input, line)) {
        total += line.size() + 1;
        if(total > 65536 || line.size() > 1024 ||
           line.find('\0') != std::string::npos) {
            invalid("configuration size or encoding is invalid");
        }
        if(first && line.compare(0, 3, "\xef\xbb\xbf") == 0) {
            line.erase(0, 3);
        }
        first = false;
        line = trim(line);
        if(line.empty() || line.front() == '#' || line.front() == ';') {
            continue;
        }
        if(line.front() == '[' && line.back() == ']') {
            current = trim(line.substr(1, line.size() - 2));
            if(!identifier(current) || !ini.emplace(current, Section{}).second) {
                invalid("invalid or duplicate section");
            }
            continue;
        }
        const auto equals = line.find('=');
        if(current.empty() || equals == std::string::npos) {
            invalid("invalid configuration line");
        }
        auto key = trim(line.substr(0, equals));
        auto value = trim(line.substr(equals + 1));
        if(!identifier(key) ||
           !ini.at(current).emplace(std::move(key), std::move(value)).second) {
            invalid("invalid or duplicate configuration key");
        }
    }
    if(input.bad()) {
        invalid("configuration read failed");
    }
    return ini;
}

const Section& section(const Ini& ini, const char* name)
{
    const auto it = ini.find(name);
    if(it == ini.end()) {
        invalid("required section is missing");
    }
    return it->second;
}

const std::string& required(const Section& sec, const char* name)
{
    const auto it = sec.find(name);
    if(it == sec.end() || it->second.empty()) {
        invalid("required configuration value is missing");
    }
    return it->second;
}

void exact_keys(const Section& sec, const std::set<std::string>& keys)
{
    for(const auto& entry : sec) {
        if(keys.count(entry.first) == 0) {
            invalid("unknown configuration key");
        }
    }
}

bool fingerprint(const std::string& s)
{
    return s.size() == 64 &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) {
               return (c >= '0' && c <= '9') ||
                      (c >= 'a' && c <= 'f') ||
                      (c >= 'A' && c <= 'F');
           });
}
} // namespace

Config parse_config(std::istream& input, Role role)
{
    const Ini ini = read_ini(input);
    for(const auto& entry : ini) {
        if(entry.first != "auth" && entry.first != "network" &&
           entry.first != "mappings" && entry.first != "heartbeat") {
            invalid("unknown configuration section");
        }
    }
    const auto& auth = section(ini, "auth");
    const auto& network = section(ini, "network");
    const auto& mappings = section(ini, "mappings");
    exact_keys(auth, role == Role::relay ?
                     std::set<std::string>{"token"} :
                     std::set<std::string>{"token", "server_fingerprint"});
    exact_keys(network, {"address", "port"});
    Config result{};
    result.role = role;
    result.token = required(auth, "token");
    if(result.token.size() < 32 || result.token.size() > 128 ||
       !std::all_of(result.token.begin(), result.token.end(),
                    [](unsigned char c) { return c >= 33 && c <= 126; })) {
        invalid("invalid token format or length");
    }
    if(role != Role::relay) {
        result.server_fingerprint = required(auth, "server_fingerprint");
        if(!fingerprint(result.server_fingerprint)) {
            invalid("invalid trusted server fingerprint");
        }
    }
    result.address = required(network, "address");
    if(!ipv4(result.address)) {
        invalid("network address must be an explicit IPv4 unicast address");
    }
    result.port = static_cast<std::uint16_t>(
        number(required(network, "port"), 1, 65535));
    if(mappings.empty() || mappings.size() > 32) {
        invalid("invalid mapping count");
    }
    std::set<unsigned> ports;
    for(const auto& entry : mappings) {
        const auto port = number(entry.second, 1, 65535);
        if(!ports.insert(port).second) {
            invalid("duplicate mapping port");
        }
        result.mappings.emplace(entry.first, static_cast<std::uint16_t>(port));
    }
    const auto heartbeat = ini.find("heartbeat");
    if(heartbeat != ini.end()) {
        exact_keys(heartbeat->second, {"interval", "timeout"});
        const auto interval = heartbeat->second.find("interval");
        const auto timeout = heartbeat->second.find("timeout");
        if(interval != heartbeat->second.end()) {
            result.heartbeat_interval = number(interval->second, 5, 120);
        }
        if(timeout != heartbeat->second.end()) {
            result.heartbeat_timeout = number(timeout->second, 10, 600);
        }
    }
    if(result.heartbeat_timeout < 2 * result.heartbeat_interval) {
        invalid("heartbeat timeout is too short");
    }
    return result;
}

void validate_mapping_group(const Config& relay, const Config& access,
                            const Config& endpoint)
{
    if(relay.role != Role::relay || access.role != Role::access ||
       endpoint.role != Role::endpoint) {
        invalid("invalid group roles");
    }
    // Every endpoint mapping must have explicit relay approval for the same
    // destination port. No wildcard names or caller-supplied destination.
    for(const auto& mapping : endpoint.mappings) {
        const auto approved = relay.mappings.find(mapping.first);
        if(approved == relay.mappings.end() || approved->second != mapping.second) {
            invalid("endpoint mapping is not authorized");
        }
    }
    for(const auto& mapping : access.mappings) {
        if(relay.mappings.count(mapping.first) == 0 ||
           endpoint.mappings.count(mapping.first) == 0) {
            invalid("access mapping is not authorized or available");
        }
    }
}

} // namespace proxy
