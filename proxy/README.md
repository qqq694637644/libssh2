# Proxy preflight milestone

This directory currently contains an offline, strict INI configuration and service
mapping policy validator, unit tests, and a Windows static dependency probe.
It does not open TCP sockets, implement an SSH transport or tunnel, or provide
production executables or a forwarding DLL.

Authorized service scope: one access/endpoint group, explicit service names
and destination ports approved by the relay, loopback-only local access and
endpoint services, no arbitrary target host field. Authentication and actual
transport enforcement are separate, not yet implemented.

Configuration syntax:
- `[auth]`: token (32–128 printable non-space characters). Access and endpoint
  roles also require a 64-hex-digit trusted server SHA-256 fingerprint.
- `[network]`: explicit IPv4 unicast address and numeric SSH port.
- `[mappings]`: name=port. Relay lists approved service ports; endpoint lists
  local service ports; access lists local listener ports.
- Optional `[heartbeat]`: interval (default 15), timeout (default 45), in seconds.
- Unknown or duplicate fields and sections, arbitrary host/port strings and
  mismatched mapping approvals are rejected. Configuration values are not
  echoed in parser errors. Never commit actual tokens.

The policy tests are offline and use dummy values. They do not establish
authentication, perform real TCP forwarding, or prove that the future
transport enforces this policy. The optional dependency probe initializes and
frees libssh and libssh2 objects without listening or dialing. Static linking
and libssh's LGPL-2.1-only license implications must be reviewed before any
distribution of a linked executable.

The dependency build additionally includes a test-only loopback SSH authentication
fixture. It generates a disposable server identity, accepts exactly one
connection per case on an ephemeral localhost port, and checks valid/invalid
passwords and a mismatched host fingerprint. The test never opens SSH channels,
forwards traffic, executes commands, accepts remote endpoints, or persists keys.
It is not a production authentication or relay implementation.
