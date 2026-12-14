# 0003. Keep dependency minimums loose; bump only the lockfile

- Status: Proposed
- Date: 2026-12-14

## Context

`pwned` is a CLI and also a library that other projects install. The minimum versions in
`pyproject.toml` (`pydantic-settings>=2.0`, `cryptography>=44.0`) limit what those projects can
resolve. `uv.lock` pins the exact versions CI and the Docker image use.

Dependabot's default strategy for uv raises the minimums on every update. PR #37 changed
`cryptography>=44.0` to `>=51.0.1`, which forces a major upgrade on anyone using the `crypto` extra,
even though nothing in `pwned` needs 51.

CI runs `uv sync --frozen` without extras, so it never tests the minimums or the optional extras.

## Decision

- Raise a minimum only when `pwned` needs a newer feature or fix, and say why in the commit.
- Set `versioning-strategy: lockfile-only` for the `uv` ecosystem in `.github/dependabot.yml`, so
  routine updates change `uv.lock` only.
- Security fixes in a dependency do not by themselves justify raising the minimum. Users get them
  from their own resolver.

## Consequences

- Downstream projects keep the widest range that works.
- The lockfile still moves forward, so CI and the Docker image test current releases.
- A new `pwned` feature could quietly depend on a recent version while the minimum still says
  older. Catching that needs a CI job that resolves lowest versions (`uv sync --resolution
  lowest-direct`) with all extras. That job does not exist yet.
