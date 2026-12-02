# Windows x64 three-end TCP relay

This directory implements the architecture in ../PLAN.md:

```text
local TCP application
        |
     client.exe
        |
   SSH connection
        |
     server.exe
        |
   SSH connection
        |
    libssh2.dll
        |
loopback TCP service on the DLL host
```

The implementation is intentionally limited to explicitly configured TCP service
names and loopback targets on the DLL host. It does not provide UDP, SOCKS,
remote command execution, file transfer, arbitrary target host selection, or
automatic reconnect.

## Authentication and SSH identity

All three components use the same shared token from their INI files. There is no
client public/private key configuration.

server.exe automatically creates a persistent SSH host key next to server.ini as
`server.ini.hostkey`. client.exe and the DLL endpoint use trust-on-first-use:
the first successful SSH handshake stores the SHA-256 server fingerprint next to
their configuration file as `*.server.sha256`; later changes are rejected.
Delete a sidecar only when intentionally replacing the relay identity and verify
the first replacement connection through a trusted path.

Tokens and generated host keys must not be committed.

## Components

- `server.exe server.ini`: SSH relay. It stays running when either side
  disconnects and accepts a manually restarted side.
- `client.exe client.ini`: binds the configured local ports on
  `127.0.0.1`. Each accepted TCP connection gets its own SSH session channel.
  A relay disconnect or heartbeat timeout makes the process exit with failure.
- `libssh2.dll`: keeps the normal libssh2 API and adds the endpoint C ABI in
  `endpoint/libssh2_proxy.h`. The endpoint connects configured loopback target
  ports. It does not terminate the host process on errors.
- `endpoint_host.exe`: test-only normal LoadLibrary/GetProcAddress host used by
  CI. Production integration should use the same exported C ABI from the user's
  own host.

## Endpoint C ABI

```c
int libssh2_proxy_start(const char *config_path);
void libssh2_proxy_stop(void);
int libssh2_proxy_get_status(void);
size_t libssh2_proxy_last_error(char *buffer, size_t buffer_size);
```

Call `libssh2_proxy_stop()` before unloading the DLL. Do not call
`libssh2_exit()` from another thread while the endpoint worker is running.

## Configuration

Each INI has `[auth]`, `[network]`, `[mappings]`, and optional
`[heartbeat]` sections.

- token: 32-128 printable non-space characters.
- network.address: relay bind/address. `server.exe` accepts an explicit IPv4
  unicast address or `0.0.0.0`; client.exe and the DLL endpoint require a
  concrete IPv4 relay address.
- network.port: relay SSH port.
- server mappings: service name -> authorized destination port.
- endpoint mappings: service name -> loopback destination port.
- client mappings: service name -> local loopback listener port.
- heartbeat defaults: 15 second interval, 45 second timeout.
- configuration is not hot-reloaded.

The endpoint announces every configured service name/port after authentication,
then sends `READY`. The relay acknowledges `READY OK` only after the complete
mapping set has been registered. The relay accepts a client OPEN only when the
service was explicitly approved in server.ini and the endpoint is ready. No
caller-controlled target host or port is carried in the data-channel request.

## Data-channel protocol

Two SSH connections are maintained: access-to-relay and endpoint-to-relay.
Both authenticate with the shared token using fixed usernames `access` and
`endpoint`.

Each side opens one control SSH channel for heartbeat messages. The endpoint
also registers configured mappings and completes a READY handshake on its
control channel. For each local TCP
connection, client.exe opens a new SSH session channel and sends
`OPEN <id> <mapping>`. The relay asks the endpoint to open the mapping; the
endpoint connects the configured loopback service, opens a second SSH session
channel and sends `ATTACH <id>`. The relay then bridges the two SSH channels.
This provides multiple concurrent TCP streams multiplexed over each side's
single SSH connection.

Per-direction queued data is capped at 1 MiB. Pending opens time out after
10 seconds.

## Build

The GitHub Actions workflow `.github/workflows/windows-proxy.yml` builds on
windows-2022 with MSVC 2022. libssh is installed with the pinned vcpkg baseline
and static Windows triplet; libssh2 uses the WinCNG backend.

The workflow builds and validates:

- server.exe
- client.exe
- libssh2.dll with the endpoint ABI
- endpoint_host.exe
- offline policy tests
- libssh/libssh2 authentication compatibility fixture
- wrong-token rejection
- two mappings with concurrent round trips
- endpoint stop/unload and manual endpoint reconnect
- relay staying alive after endpoint disconnect
- client exit after relay disconnect
- client and DLL endpoint heartbeat timeout when relay stays connected but stops responding
- no third-party/MSVC runtime DLL dependency in delivered binaries
- zero PE Thread Storage Directory for libssh2.dll
- SHA-256 hashes for delivered binaries

The workflow artifact is named `ssh-proxy-windows-x64-release`.

libssh has LGPL licensing requirements. Review the bundled libssh copyright and
license terms before distributing a statically linked server.exe.
