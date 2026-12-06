# Contributing to MeshCore

Thanks for considering a contribution.

## Before you start

1. Read the project principles and architecture overview.
2. Search existing issues before opening a new one.
3. For significant changes, open an issue to discuss the design first.
4. Do not submit code that introduces custom cryptography or silently weakens security controls.

## Development workflow

- Use focused branches: `feature/<short-name>`, `fix/<short-name>`, or `docs/<short-name>`.
- Keep pull requests small and explain the problem, solution, test coverage, and security impact.
- Add tests for behavior changes.
- Update documentation and ADRs when architecture or protocol decisions change.
- Do not commit credentials, private keys, real device identifiers, or production configuration.

## Commit messages

Use concise imperative messages, for example: `docs: define Linux agent boundary`.

## Pull requests

A pull request should include:

- Context and motivation
- Design summary
- How it was tested
- Risks and rollback considerations
- Documentation updates

By submitting a contribution, you agree that it is offered under the repository's AGPL-3.0-only license. Any separate contributor agreement, if introduced, will be discussed publicly first.
