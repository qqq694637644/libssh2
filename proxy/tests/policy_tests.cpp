// SPDX-License-Identifier: BSD-3-Clause
#include "config.hpp"

#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {
using proxy::Role;

std::string config(Role role, const std::string& mappings,
                   const std::string& token = std::string(32, 't'))
{
    std::string text = "[auth]\ntoken=" + token + "\n";
    return text + "[network]\naddress=127.0.0.1\nport=22022\n"
                  "[mappings]\n" + mappings;
}

proxy::Config parse(const std::string& text, Role role)
{
    std::istringstream in(text);
    return proxy::parse_config(in, role);
}

void require(bool condition, const char* message)
{
    if(!condition) {
        throw std::runtime_error(message);
    }
}

template<class F>
void reject(F action, const char* name)
{
    try {
        action();
    }
    catch(const std::runtime_error&) {
        std::cout << "PASS reject " << name << '\n';
        return;
    }
    throw std::runtime_error(std::string("unexpected acceptance: ") + name);
}
} // namespace

int main()
{
    try {
        const auto relay = parse(config(Role::relay, "alpha=41001\nbeta=41002\n"), Role::relay);
        const auto access = parse(config(Role::access, "alpha=42001\nbeta=42002\n"), Role::access);
        const auto endpoint = parse(config(Role::endpoint, "alpha=41001\nbeta=41002\n"), Role::endpoint);
        proxy::validate_mapping_group(relay, access, endpoint);
        require(relay.heartbeat_interval == 15 && relay.heartbeat_timeout == 45,
                "default heartbeat");
        require(access.mappings.size() == 2, "mapping count");
        std::cout << "PASS explicit authorized group and defaults\n";
        {
            auto wildcard = config(Role::relay, "alpha=41001\n");
            wildcard.replace(wildcard.find("127.0.0.1"), 9, "0.0.0.0");
            const auto relay_wildcard = parse(wildcard, Role::relay);
            require(relay_wildcard.address == "0.0.0.0",
                    "relay wildcard listener");
            std::cout << "PASS relay wildcard listener\n";
        }
        {
            std::string many;
            for(unsigned i = 0; i < 64; ++i) {
                many += "m" + std::to_string(i) + "=" +
                        std::to_string(43000 + i) + "\n";
            }
            const auto expanded = parse(config(Role::access, many), Role::access);
            require(expanded.mappings.size() == 64,
                    "mapping count should not have an artificial 32-entry cap");
            std::cout << "PASS mapping count is bounded by configuration size, not 32\n";
        }
        reject([&] {
            const auto rogue = parse(config(Role::endpoint, "unknown=41001\n"), Role::endpoint);
            proxy::validate_mapping_group(relay, access, rogue);
        }, "unknown mapping");
        reject([&] {
            const auto wrong = parse(config(Role::endpoint, "alpha=41003\nbeta=41002\n"), Role::endpoint);
            proxy::validate_mapping_group(relay, access, wrong);
        }, "unapproved destination port");
        reject([&] {
            const auto partial = parse(config(Role::endpoint, "alpha=41001\n"), Role::endpoint);
            proxy::validate_mapping_group(relay, access, partial);
        }, "unavailable mapping");
        reject([&] { proxy::validate_mapping_group(relay, endpoint, access); }, "role mismatch");
        reject([&] { parse(config(Role::relay, "alpha=41001\n", ""), Role::relay); }, "empty token");
        reject([&] { parse(config(Role::relay, "alpha=41001\n", "short"), Role::relay); }, "short token");
        reject([&] { parse(config(Role::endpoint, "alpha=192.0.2.1:80\n"), Role::endpoint); }, "arbitrary host");
        reject([&] { parse(config(Role::access, "alpha=42001\nalpha=42002\n"), Role::access); }, "duplicate name");
        reject([&] { parse(config(Role::access, "alpha=42001\nbeta=42001\n"), Role::access); }, "duplicate port");
        reject([&] { parse(config(Role::access, "alpha=65536\n"), Role::access); }, "invalid port");
        reject([&] { parse(config(Role::access, "alpha=42001\n[heartbeat]\ninterval=60\ntimeout=45\n"), Role::access); }, "invalid heartbeat");
        reject([&] {
            auto text = config(Role::access, "alpha=42001\n");
            text.replace(text.find("127.0.0.1"), 9, "0.0.0.0");
            parse(text, Role::access);
        }, "access wildcard address");
        reject([&] { parse(config(Role::relay, "alpha=41001\n[extra]\nkey=value\n"), Role::relay); }, "unknown section");
        std::cout << "All offline policy tests passed. No sockets opened.\n";
        return 0;
    }
    catch(const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
