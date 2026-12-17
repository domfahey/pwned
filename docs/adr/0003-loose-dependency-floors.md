# 0003. Keep dependency minimums loose; bump only the lockfile

- Status: Accepted
- Date: 2026-12-14

## Context

`pwned` is a CLI and also a library that other projects install. The minimum versions in
`pyproject.toml` (`pydantic-settings>=2.0`, `cryptography>=44.0`) limit what those projects can
resolve. `uv.lock` pins the exact versions CI and the Docker image use.

Dependabot's default strategy for uv raises the minimums on every update. PR #37 changed
`cryptography>=44.0` to `>=51.0.1`, which forces a major upgrade on anyone using the `crypto` extra,
even though nothing in `pwned` needs 51.

When this was decided, CI ran `uv sync --frozen` without extras, so it never tested the minimums or
the optional extras.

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
  older. The `extras` CI job catches this: it runs the unit tests and the tests of the real optional
  packages with all extras, once on the lockfile and once on the minimums (`uv sync --resolution
  lowest-direct`, on the oldest supported Python).
- The first run on the minimums found three that did not work on Python 3.12, so they were raised:
  - `pydantic` 2.0 to 2.3. 2.0 has no Python 3.12 wheel and its source build fails.
    `pydantic-settings` 2.1 needs 2.3.
  - `pydantic-settings` 2.0 to 2.1. 2.0 crashes if `.env` has any key of five characters or
    fewer, such as `DEBUG` or `PORT`.
  - `pykeepass` 4.0 to 4.1. 4.0.0 cannot be installed, and 4.0.7 fails to import without
    setuptools.
