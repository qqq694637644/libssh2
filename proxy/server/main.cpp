// SPDX-License-Identifier: BSD-3-Clause
#include "config.hpp"
#include "protocol.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <libssh/libssh.h>
#include <libssh/server.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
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
    if(!input) throw std::runtime_error("cannot open server configuration");
    return proxy::parse_config(input, proxy::Role::relay);
}

bool file_exists(const std::string& path)
{
    std::ifstream input(path, std::ios::binary);
    return static_cast<bool>(input);
}

void ensure_host_key(const std::string& path)
{
    if(file_exists(path)) return;
    ssh_key key = nullptr;
    if(ssh_pki_generate(SSH_KEYTYPE_RSA, 3072, &key) != SSH_OK || !key) {
        throw std::runtime_error("cannot generate SSH server host key");
    }
    const int result = ssh_pki_export_privkey_file(
        key, nullptr, nullptr, nullptr, path.c_str());
    ssh_key_free(key);
    if(result != SSH_OK) {
        throw std::runtime_error("cannot persist SSH server host key");
    }
}

enum class Side { access, endpoint };

const char* side_name(Side side)
{
    return side == Side::access ? "access" : "endpoint";
}

struct Tunnel {
    explicit Tunnel(std::string tunnel_id, std::string service)
        : id(std::move(tunnel_id)), mapping(std::move(service)),
          created(Clock::now())
    {
    }

    std::string id;
    std::string mapping;
    Clock::time_point created;
    std::mutex mutex;
    proxy::ByteQueue access_to_endpoint;
    proxy::ByteQueue endpoint_to_access;
    bool access_present = true;
    bool endpoint_present = false;
    bool closed = false;
};

class RelayState {
public:
    explicit RelayState(const proxy::Config& config) : config_(config) {}

    bool claim_role(Side side)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        bool& claimed = side == Side::access ? access_connected_ : endpoint_connected_;
        if(claimed) return false;
        claimed = true;
        return true;
    }

    void release_role(Side side)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(side == Side::access) access_connected_ = false;
        else {
            endpoint_connected_ = false;
            endpoint_ready_ = false;
            registered_.clear();
            endpoint_commands_.clear();
        }
        for(auto& entry : tunnels_) {
            std::lock_guard<std::mutex> tunnel_lock(entry.second->mutex);
            entry.second->closed = true;
        }
    }

    bool register_mapping(const std::string& name, std::uint16_t port)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto approved = config_.mappings.find(name);
        if(approved == config_.mappings.end() || approved->second != port) return false;
        registered_.insert(name);
        std::cerr << "relay registered mapping " << name << ':' << port << "\n";
        return true;
    }

    bool finish_registration()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(registered_.size() != config_.mappings.size()) return false;
        endpoint_ready_ = true;
        std::cerr << "relay endpoint registration ready (" << registered_.size()
                  << " mappings)\n";
        return true;
    }

    std::shared_ptr<Tunnel> open_access(const std::string& id,
                                        const std::string& mapping)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(!endpoint_ready_ || !proxy::protocol_atom(id) ||
           !proxy::protocol_atom(mapping) ||
           config_.mappings.count(mapping) == 0 ||
           registered_.count(mapping) == 0 || tunnels_.count(id) != 0) {
            return {};
        }
        auto tunnel = std::make_shared<Tunnel>(id, mapping);
        tunnels_.emplace(id, tunnel);
        endpoint_commands_.push_back("OPEN " + id + " " + mapping + "\n");
        std::cerr << "relay OPEN " << id << " mapping=" << mapping << "\n";
        return tunnel;
    }

    std::shared_ptr<Tunnel> attach_endpoint(const std::string& id)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = tunnels_.find(id);
        if(it == tunnels_.end()) return {};
        {
            std::lock_guard<std::mutex> tunnel_lock(it->second->mutex);
            if(it->second->closed || it->second->endpoint_present) return {};
            it->second->endpoint_present = true;
        }
        std::cerr << "relay ATTACH " << id << "\n";
        return it->second;
    }

    void fail(const std::string& id)
    {
        std::shared_ptr<Tunnel> tunnel;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = tunnels_.find(id);
            if(it == tunnels_.end()) return;
            tunnel = it->second;
        }
        std::lock_guard<std::mutex> tunnel_lock(tunnel->mutex);
        tunnel->closed = true;
    }

    void close_side(const std::shared_ptr<Tunnel>& tunnel, Side side)
    {
        if(!tunnel) return;
        std::lock_guard<std::mutex> relay_lock(mutex_);
        std::lock_guard<std::mutex> lock(tunnel->mutex);
        if(side == Side::access) tunnel->access_present = false;
        else tunnel->endpoint_present = false;
        tunnel->closed = true;
        if(!tunnel->access_present && !tunnel->endpoint_present) {
            const auto it = tunnels_.find(tunnel->id);
            if(it != tunnels_.end() && it->second == tunnel) tunnels_.erase(it);
        }
    }

    bool push(const std::shared_ptr<Tunnel>& tunnel, Side from,
              const char* data, std::size_t size)
    {
        std::lock_guard<std::mutex> lock(tunnel->mutex);
        if(tunnel->closed) return false;
        auto& queue = from == Side::access ?
                      tunnel->access_to_endpoint : tunnel->endpoint_to_access;
        if(!queue.append(data, size)) {
            tunnel->closed = true;
            return false;
        }
        return true;
    }

    std::string take(const std::shared_ptr<Tunnel>& tunnel, Side to,
                     std::size_t maximum)
    {
        std::lock_guard<std::mutex> lock(tunnel->mutex);
        auto& queue = to == Side::access ?
                      tunnel->endpoint_to_access : tunnel->access_to_endpoint;
        return queue.take(maximum);
    }

    bool closed(const std::shared_ptr<Tunnel>& tunnel)
    {
        std::lock_guard<std::mutex> lock(tunnel->mutex);
        return tunnel->closed;
    }

    bool pending_expired(const std::shared_ptr<Tunnel>& tunnel)
    {
        std::lock_guard<std::mutex> lock(tunnel->mutex);
        return !tunnel->endpoint_present &&
               Clock::now() - tunnel->created > std::chrono::seconds(10);
    }

    std::string next_endpoint_command()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(endpoint_commands_.empty()) return {};
        std::string value = std::move(endpoint_commands_.front());
        endpoint_commands_.pop_front();
        return value;
    }

    bool endpoint_ready()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return endpoint_ready_;
    }

private:
    const proxy::Config& config_;
    std::mutex mutex_;
    bool access_connected_ = false;
    bool endpoint_connected_ = false;
    bool endpoint_ready_ = false;
    std::set<std::string> registered_;
    std::unordered_map<std::string, std::shared_ptr<Tunnel>> tunnels_;
    std::deque<std::string> endpoint_commands_;
};

enum class ChannelKind { unknown, control, data };

struct ChannelContext {
    ssh_channel channel = nullptr;
    ChannelKind kind = ChannelKind::unknown;
    proxy::LineBuffer lines;
    proxy::ByteQueue output;
    std::shared_ptr<Tunnel> tunnel;
    Clock::time_point last_ping = Clock::now();
    int advertised_ready = -1;
};

bool parse_words(const std::string& line, std::vector<std::string>& words)
{
    words.clear();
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
    return true;
}

bool handle_control_line(ChannelContext& context, Side side,
                         RelayState& relay, const std::string& line)
{
    std::vector<std::string> words;
    parse_words(line, words);
    if(words.empty()) return false;

    if(words[0] == "PING" && words.size() == 2) {
        context.last_ping = Clock::now();
        return context.output.append("PONG " + words[1] + "\n");
    }

    if(side == Side::endpoint && words[0] == "REGISTER" && words.size() == 3) {
        if(!proxy::protocol_atom(words[1])) return false;
        unsigned long port = 0;
        try {
            port = std::stoul(words[2]);
        }
        catch(...) {
            return false;
        }
        return port >= 1 && port <= 65535 &&
               relay.register_mapping(words[1], static_cast<std::uint16_t>(port));
    }

    if(side == Side::endpoint && words[0] == "READY" && words.size() == 1) {
        if(!relay.finish_registration()) return false;
        return context.output.append("READY OK\n");
    }

    if(side == Side::endpoint && words[0] == "FAIL" && words.size() == 2) {
        if(!proxy::protocol_atom(words[1])) return false;
        relay.fail(words[1]);
        return true;
    }
    return false;
}

bool initialize_channel(ChannelContext& context, Side side,
                        RelayState& relay, const std::string& line)
{
    std::vector<std::string> words;
    parse_words(line, words);
    if(words.size() == 2 && words[0] == "CONTROL" &&
       ((side == Side::access && words[1] == "access") ||
        (side == Side::endpoint && words[1] == "endpoint"))) {
        context.kind = ChannelKind::control;
        context.last_ping = Clock::now();
        std::cerr << "relay control channel ready: " << side_name(side) << "\n";
        return true;
    }

    if(side == Side::access && words.size() == 3 && words[0] == "OPEN") {
        context.tunnel = relay.open_access(words[1], words[2]);
        if(!context.tunnel) return false;
        context.kind = ChannelKind::data;
        return true;
    }

    if(side == Side::endpoint && words.size() == 2 && words[0] == "ATTACH") {
        context.tunnel = relay.attach_endpoint(words[1]);
        if(!context.tunnel) return false;
        context.kind = ChannelKind::data;
        return true;
    }
    return false;
}

bool flush_output(ChannelContext& context)
{
    while(!context.output.empty()) {
        const int written = ssh_channel_write(
            context.channel, context.output.data(),
            static_cast<uint32_t>(context.output.contiguous_size()));
        if(written > 0) {
            context.output.consume(static_cast<std::size_t>(written));
            continue;
        }
        if(written == SSH_AGAIN) break;
        return false;
    }
    return true;
}

bool process_channel(ChannelContext& context, Side side, RelayState& relay,
                     unsigned heartbeat_timeout)
{
    char buffer[proxy::kIoChunk];
    for(;;) {
        const int result = ssh_channel_read_nonblocking(
            context.channel, buffer, sizeof(buffer), 0);
        if(result > 0) {
            if(context.kind == ChannelKind::data) {
                if(!relay.push(context.tunnel, side, buffer,
                               static_cast<std::size_t>(result))) {
                    return false;
                }
            }
            else {
                if(!context.lines.append(buffer, static_cast<std::size_t>(result))) {
                    return false;
                }
                std::string line;
                while(context.lines.next(line)) {
                    if(context.kind == ChannelKind::unknown) {
                        if(!initialize_channel(context, side, relay, line)) return false;
                        if(context.kind == ChannelKind::data) {
                            const auto remainder = context.lines.take_remainder();
                            if(!remainder.empty() &&
                               !relay.push(context.tunnel, side, remainder.data(),
                                           remainder.size())) {
                                return false;
                            }
                        }
                    }
                    else if(context.kind == ChannelKind::control) {
                        if(!handle_control_line(context, side, relay, line)) return false;
                    }
                }
            }
            continue;
        }
        if(result == SSH_AGAIN || result == 0) break;
        return false;
    }

    if(context.kind == ChannelKind::control) {
        if(side == Side::access) {
            const int ready = relay.endpoint_ready() ? 1 : 0;
            if(context.advertised_ready != ready) {
                if(!context.output.append(std::string("READY ") +
                                          (ready ? "1\n" : "0\n"))) {
                    return false;
                }
                context.advertised_ready = ready;
            }
        }
        if(side == Side::endpoint) {
            for(;;) {
                auto command = relay.next_endpoint_command();
                if(command.empty()) break;
                if(!context.output.append(command)) return false;
            }
        }
        if(Clock::now() - context.last_ping >
           std::chrono::seconds(heartbeat_timeout)) {
            return false;
        }
    }
    else if(context.kind == ChannelKind::data) {
        if(relay.pending_expired(context.tunnel)) {
            relay.close_side(context.tunnel, side);
            return false;
        }
        auto data = relay.take(context.tunnel, side, proxy::kIoChunk);
        if(!data.empty() && !context.output.append(data)) return false;
        if(relay.closed(context.tunnel) && context.output.empty()) return false;
    }

    if(!flush_output(context)) return false;
    if(ssh_channel_is_closed(context.channel) || ssh_channel_is_eof(context.channel)) {
        return false;
    }
    return true;
}

bool authenticate(ssh_session session, const proxy::Config& config,
                  RelayState& relay, Side& side)
{
    ssh_set_auth_methods(session, SSH_AUTH_METHOD_PASSWORD);
    for(int attempts = 0; attempts < 8 && !stop_requested; ++attempts) {
        ssh_message message = ssh_message_get(session);
        if(!message) return false;
        if(ssh_message_type(message) == SSH_REQUEST_AUTH &&
           ssh_message_subtype(message) == SSH_AUTH_METHOD_PASSWORD) {
            const char* user = ssh_message_auth_user(message);
            const char* password = ssh_message_auth_password(message);
            bool role_ok = false;
            Side requested = Side::access;
            if(user && std::string(user) == "access") {
                requested = Side::access;
                role_ok = true;
            }
            else if(user && std::string(user) == "endpoint") {
                requested = Side::endpoint;
                role_ok = true;
            }
            const bool token_ok = password && config.token == password;
            if(role_ok && token_ok && relay.claim_role(requested)) {
                side = requested;
                const int result = ssh_message_auth_reply_success(message, 0);
                ssh_message_free(message);
                if(result == SSH_OK) {
                    std::cerr << "relay authenticated role: "
                              << side_name(requested) << "\n";
                    return true;
                }
                relay.release_role(requested);
                return false;
            }
        }
        ssh_message_reply_default(message);
        ssh_message_free(message);
    }
    return false;
}

void session_worker(ssh_session session, const proxy::Config& config,
                    RelayState& relay)
{
    Side side = Side::access;
    bool claimed = false;
    std::vector<ChannelContext> channels;

    try {
        const long timeout = 10;
        ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
        ssh_set_blocking(session, 1);
        if(ssh_handle_key_exchange(session) != SSH_OK) {
            throw std::runtime_error("SSH key exchange failed");
        }
        if(!authenticate(session, config, relay, side)) {
            throw std::runtime_error("authentication failed");
        }
        claimed = true;
        ssh_set_blocking(session, 0);
        bool control_established = false;
        const auto control_deadline =
            Clock::now() + std::chrono::seconds(config.heartbeat_timeout);

        while(!stop_requested) {
            for(;;) {
                ssh_message message = ssh_message_get(session);
                if(!message) break;
                if(ssh_message_type(message) == SSH_REQUEST_CHANNEL_OPEN &&
                   ssh_message_subtype(message) == SSH_CHANNEL_SESSION) {
                    ssh_channel channel =
                        ssh_message_channel_request_open_reply_accept(message);
                    ssh_message_free(message);
                    if(channel) channels.push_back(ChannelContext{channel});
                    continue;
                }
                ssh_message_reply_default(message);
                ssh_message_free(message);
            }

            for(auto& channel : channels) {
                bool keep = true;
                if(channel.channel) {
                    keep = process_channel(channel, side, relay,
                                           config.heartbeat_timeout);
                    if(channel.kind == ChannelKind::control) {
                        control_established = true;
                    }
                }
                if(channel.channel && !keep) {
                    if(channel.tunnel) relay.close_side(channel.tunnel, side);
                    ssh_channel_close(channel.channel);
                    ssh_channel_free(channel.channel);
                    channel.channel = nullptr;
                }
            }
            channels.erase(
                std::remove_if(channels.begin(), channels.end(),
                               [](const ChannelContext& channel) {
                                   return channel.channel == nullptr;
                               }),
                channels.end());

            const bool control_alive =
                std::any_of(channels.begin(), channels.end(),
                            [](const ChannelContext& channel) {
                                return channel.channel &&
                                       channel.kind == ChannelKind::control;
                            });
            if(control_established && !control_alive) break;
            if(!control_established && Clock::now() >= control_deadline) {
                throw std::runtime_error("control channel setup timed out");
            }

            // Channel writes can be accepted into libssh's session buffer
            // before the underlying socket is writable. Give the session one
            // short bounded opportunity per loop to drain all channel output.
            // This avoids per-channel blocking while ensuring a quiet final
            // packet is not left queued forever.
            const int flushed = ssh_blocking_flush(session, 10);
            if(flushed == SSH_ERROR) {
                throw std::runtime_error("SSH output flush failed");
            }

            if(!ssh_is_connected(session)) break;
            Sleep(3);
        }
    }
    catch(const std::exception& error) {
        std::cerr << "session ended: " << error.what() << "\n";
    }

    for(auto& channel : channels) {
        if(channel.tunnel) relay.close_side(channel.tunnel, side);
        if(channel.channel) {
            ssh_channel_close(channel.channel);
            ssh_channel_free(channel.channel);
        }
    }
    if(claimed) relay.release_role(side);
    ssh_disconnect(session);
    ssh_free(session);
}

struct SessionWorker {
    std::thread thread;
    std::shared_ptr<std::atomic_bool> done;
};

void reap_workers(std::vector<SessionWorker>& workers)
{
    for(auto it = workers.begin(); it != workers.end();) {
        if(!it->done->load()) {
            ++it;
            continue;
        }
        if(it->thread.joinable()) it->thread.join();
        it = workers.erase(it);
    }
}

int run(const std::string& config_path)
{
    const auto config = load_config(config_path);
    const std::string host_key_path = config_path + ".hostkey";
    if(ssh_init() != SSH_OK) throw std::runtime_error("libssh initialization failed");
    struct LibsshCleanup {
        ~LibsshCleanup() { ssh_finalize(); }
    } libssh_cleanup;
    ensure_host_key(host_key_path);

    ssh_bind bind = ssh_bind_new();
    if(!bind) throw std::runtime_error("ssh bind allocation failed");
    struct BindCleanup {
        ssh_bind bind;
        ~BindCleanup() { ssh_bind_free(bind); }
    } bind_cleanup{bind};

    const bool process_config = false;
    int port = config.port;
    if(ssh_bind_options_set(bind, SSH_BIND_OPTIONS_PROCESS_CONFIG,
                            &process_config) != SSH_OK ||
       ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDADDR,
                            config.address.c_str()) != SSH_OK ||
       ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT, &port) != SSH_OK ||
       ssh_bind_options_set(bind, SSH_BIND_OPTIONS_RSAKEY,
                            host_key_path.c_str()) != SSH_OK) {
        throw std::runtime_error("cannot configure SSH relay listener");
    }
    if(ssh_bind_listen(bind) != SSH_OK) {
        throw std::runtime_error("cannot listen on relay address");
    }
    ssh_bind_set_blocking(bind, 0);

    RelayState relay(config);
    std::vector<SessionWorker> workers;
    std::cout << "server listening on " << config.address << ':' << config.port
              << "\n";

    while(!stop_requested) {
        reap_workers(workers);
        ssh_session session = ssh_new();
        if(!session) throw std::runtime_error("ssh session allocation failed");
        const int result = ssh_bind_accept(bind, session);
        if(result == SSH_OK) {
            auto done = std::make_shared<std::atomic_bool>(false);
            workers.push_back(SessionWorker{
                std::thread([session, &config, &relay, done] {
                    try {
                        session_worker(session, config, relay);
                    }
                    catch(...) {
                        std::cerr << "session ended: unexpected exception\n";
                    }
                    done->store(true);
                }),
                std::move(done)});
        }
        else {
            ssh_free(session);
            if(result != SSH_AGAIN) {
                Sleep(25);
            }
        }
        Sleep(10);
    }

    for(auto& worker : workers) {
        if(worker.thread.joinable()) worker.thread.join();
    }
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    SetConsoleCtrlHandler(console_handler, TRUE);
    if(argc != 2) {
        std::cerr << "usage: server.exe server.ini\n";
        return 2;
    }
    try {
        return run(argv[1]);
    }
    catch(const std::exception& error) {
        std::cerr << "server error: " << error.what() << "\n";
        return 1;
    }
}
