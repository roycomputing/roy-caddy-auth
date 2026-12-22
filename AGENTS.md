# Contributing

This service runs alongside Caddy on the RoyComputing computer host and protects private websites served from its Incus workspaces. The workspace identifier is RoyComputing's `roy_unique_id`, the last group of `volatile.uuid` (12 lowercase hexadecimal characters). Keep the CLI, Caddy snippet, examples and tests consistent with this convention.

Use Node 26 and pnpm 12. Run `pnpm install --frozen-lockfile`, `pnpm check`, `pnpm test` and `pnpm exec oxfmt --check`. Build with Bun and run the Caddy integration test as described in README.md.

This repository and its build logs are public. Keep examples and fixtures synthetic. Never include customer data, private infrastructure details, cookies or tickets in logs or issues. Only use publicly available dependencies. Anyone should be able to build and test this repository without credentials. Add dependencies only when explicitly requested. Put agent documentation in `agent-notes/`.
