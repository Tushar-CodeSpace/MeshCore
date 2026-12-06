# Security Policy

## Status

MeshCore is experimental and is not suitable for production or safety-critical use.

## Reporting a vulnerability

Please do not report exploitable vulnerabilities in public issues. Until a private security contact is configured, contact the repository maintainers through GitHub's private vulnerability reporting feature (if enabled). If unavailable, open a minimal issue requesting a private reporting channel without including exploit details.

## Security design requirements

- Never implement custom cryptographic primitives.
- Generate private keys on the device and do not transmit them to the control plane.
- Authenticate devices and authorize every configuration change.
- Treat control-plane responses as untrusted input at the agent boundary.
- Avoid logging private keys, authentication tokens, or sensitive peer metadata.
- Require explicit approval for privileged network changes.
- Validate firewall and routing behavior; fail closed where feasible.
- Document threat-model assumptions and known limitations.
