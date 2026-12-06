# Initial Threat Model

This is a preliminary threat model and must be expanded before a production release.

## Assets

- Device private keys
- Device identity and enrollment credentials
- Network membership and access policies
- Control-plane signing/authentication material
- Peer configuration and audit records

## Threats

- Unauthorized device enrollment
- Stolen enrollment credentials
- Compromised control plane distributing malicious peer configuration
- Malicious or compromised enrolled device
- Replay, downgrade, or tampering of control-plane messages
- Leakage of secrets through logs, crash reports, or backups
- Privilege escalation through the Linux agent
- Denial of service against the control plane or relay

## Baseline mitigations

- Generate WireGuard private keys locally and never upload them.
- Use authenticated transport for control-plane communication.
- Require administrator-controlled enrollment and revocation.
- Bind configuration to authenticated device identity and version it to prevent stale replay.
- Validate all API input and enforce authorization server-side.
- Keep privileged operations narrow and auditable.
- Redact secrets from logs and test fixtures.
- Document firewall behavior and avoid opening inbound ports unnecessarily.

## Residual risks

A compromised endpoint can expose its own traffic and credentials. A malicious administrator can alter network policy. WireGuard does not by itself solve endpoint compromise, identity lifecycle, or authorization policy.
