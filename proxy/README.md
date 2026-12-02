# Windows x64 proxy transport

This directory now builds only the relay and access executables:

- `server.exe`: SSH relay.
- `client.exe`: local TCP access client.

The proxy build no longer creates or modifies `libssh2.dll`. The former DLL
endpoint implementation, exported C ABI, test host, DLL workflow, and DLL
artifact checks have been removed.

`client.exe` still uses libssh2 internally, but it is linked statically. The
relay uses a statically linked libssh build. No proxy DLL is produced.

## Runtime model

`server.exe` retains the relay protocol for a compatible endpoint peer, but
this repository no longer builds an endpoint implementation. A full forwarding
deployment therefore requires an external compatible endpoint implementation.

`client.exe` binds explicitly configured loopback ports and opens one SSH
channel per accepted TCP connection. `server.exe` authenticates peers with the
configured shared token and keeps running when a peer disconnects.

## Authentication and SSH identity

The relay and access client use the shared token from their INI files. There is
no client public/private key configuration.

`server.exe` automatically creates its persistent SSH host key next to
`server.ini` as `server.ini.hostkey`. `client.exe` uses trust-on-first-use:
the first successful SSH handshake stores the SHA-256 relay fingerprint beside
its configuration as `*.server.sha256`; later changes are rejected.

Tokens and generated host keys must not be committed.

## Configuration

The retained templates are:

- `config/server.ini`
- `config/client.ini`

Both use `[auth]`, `[network]`, `[mappings]`, and optional
`[heartbeat]` sections.

- token: 32-128 printable non-space characters.
- server network.address: IPv4 unicast or `0.0.0.0`.
- client network.address: concrete IPv4 relay address.
- network.port: relay SSH port.
- server mappings: service name -> authorized service port.
- client mappings: service name -> local loopback listener port.
- heartbeat defaults: 15 second interval, 45 second timeout.
- configuration is not hot-reloaded.

## Build

The GitHub Actions workflow `.github/workflows/windows-proxy.yml` builds on
Windows Server 2022 with MSVC 2022.

The proxy CMake build explicitly disables libssh2 shared-library output and
builds the libssh2 static target for `client.exe`. The workflow produces and
packages only:

- `server.exe`
- `client.exe`
- `server.ini`
- `client.ini`
- dependency reports
- SHA-256 hashes

The workflow also runs the offline configuration tests, libssh/libssh2
authentication compatibility fixture, and the server Ctrl+C shutdown regression
test.

The workflow artifact is named `ssh-proxy-windows-x64-release`.

libssh has LGPL licensing requirements. Review the bundled libssh copyright and
license terms before distributing a statically linked `server.exe`.
