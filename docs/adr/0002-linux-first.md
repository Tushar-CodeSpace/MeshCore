# ADR 0002: Linux-first implementation

- Status: Accepted
- Date: 2026-12-06

## Context

The project needs a small, testable initial scope and a reproducible environment.

## Decision

The first supported agent platform is Linux. The first proof of concept will connect two Linux hosts using WireGuard.

## Consequences

- Enables focused development around Linux networking and systemd.
- Defers cross-platform abstractions until the core control and data-plane contracts stabilize.
- Documentation must state supported distributions and kernel requirements once implementation begins.
