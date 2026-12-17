# 0004. Tests never touch real OS secret stores

- Status: Accepted
- Date: 2026-12-14

## Context

`pwned auth` can save the API key in the OS keyring (macOS Keychain, Windows Credential Manager,
Secret Service). `keyring` is an optional extra. The main CI jobs do not install it, so code
paths that use it fall back to the config file there.

On a developer machine with the extra installed, the auth tests used the real keyring. `auth set`
saved test keys under the service `pwned`, and `auth clear` deleted that entry. That would erase a
real stored key. CI could not catch it.

## Decision

An autouse fixture in `tests/conftest.py` sets `sys.modules["keyring"]` to `None`. Every test sees
`keyring` as not installed unless it puts its own fake in `sys.modules`, as the tests in
`tests/unit/test_config.py` do.

The same rule applies to any future integration with user state outside the test's temporary
directory, such as other credential stores, browser profiles, or password-manager CLIs. Tests
replace it with a fake. They never read or write the real one.

## Consequences

- The test suite gives the same results with or without optional extras, matching CI.
- Running the tests can no longer change a developer's stored credentials.
- Tests of the real `keyring` integration need a fake backend. `tests/unit/test_extras.py` selects
  the null backend before importing `keyring`, then stores keys in memory. To check by hand with the extra
  installed, set `PYTHON_KEYRING_BACKEND=keyring.backends.fail.Keyring` so nothing can reach the
  real store.
