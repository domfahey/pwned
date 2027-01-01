# Design: incomplete offline data

- Status: Accepted. Lookups, `--allow-partial` and the evidence record are done. `compact`, `build-bloom` and `doctor` are not.
- Date: 2027-01-01

## Summary

`pwned` can check passwords against a downloaded copy of the breach data. If part of that copy is missing, breached passwords in the missing part are reported as not found.

`pwned serve` stopped doing this in v0.12.0. Everything else that reads offline data still does it: `pwned password`, `pwned audit`, `pwned mcp`, and apps that use `OfflinePasswordsClient`.

**Recommendation:** make a lookup fail when the data has no hashes for that password's range, with `--allow-partial` for people who use partial data on purpose. This changes behavior, so it belongs in v0.13.0.

## What happens today

I checked the password `password`, one of the most breached there is, against sample data without its range (`5BAA6`):

| Offline data | `pwned password` | `pwned doctor` |
|---|---|---|
| Folder with 2 of 1,048,576 ranges | "not found", exit 0 | `ok` |
| Text file, compact index or Bloom filter with the same 2 ranges | "not found", exit 0 | `ok` |
| **Empty folder** | "not found", exit 0 | Warns |

- **Audits are affected too.** `pwned audit` reported no compromised entries, and its [evidence record](compliance-evidence.md) said `completed`.
- **Indexes hide the problem.** `pwned offline compact` and `build-bloom` accept a partial folder without a warning. The result looks like any other index.

Data can be incomplete because a download stopped early, a copy was cut short, or a path points to the wrong folder.

## Why a missing range means missing data

Every range in the real data has hashes. I downloaded 1,001 evenly spaced ranges of each type:

| Hash type | Smallest range | Average |
|---|---|---|
| SHA-1 | 1,820 hashes | 1,971 |
| NTLM | 1,849 hashes | 1,975 |

An empty range is therefore a fault in the data, not an answer. The online clients already treat an empty answer from the official service as an error.

## Proposal

### Lookups

If the data has no hashes for a password's range, `OfflinePasswordsClient` raises an error. `allow_partial=True` keeps today's behavior. A password that is found is still reported as breached, whatever else is missing.

| Format | How it is checked | Time for each lookup |
|---|---|---|
| Folder | The range file is missing or has no hashes | About 500 µs, unchanged |
| Compact index | The index already knows the size of each range. **Existing files work without rebuilding** | 5 µs instead of 4 µs |
| Text file | Look at the entries next to where the hash would be, which the search has already read | About 46 µs, unchanged |
| Bloom filter | Lookups can't tell. See below | None |

The error is a kind of `OSError`, so existing code handles it:

- Commands stop with exit code 7. An audit's evidence record says `failed`.
- `password_status` returns `UNKNOWN`, so the [login recipes](../login-checks.md) need no change.
- Validators raise it, even with `fail_open=True`, which is documented as not covering problems with an offline file. In a web app, affected sign-ups fail with a server error until the data is fixed.

The message says that the data is incomplete and suggests running `pwned offline download` again. It leaves out the range, because that is part of the password's hash.

### Bloom filters

A Bloom filter keeps no list of its ranges, so it must be checked when it is built:

- `build-bloom` and `compact` refuse a source with missing ranges unless you pass `--allow-partial`.
- New Bloom filters record how many ranges they cover, in a header field that is unused today. v0.12.0 can still read these files.
- Opening a filter that is known to be partial also needs `--allow-partial`.
- Filters built before this change keep working, because nothing shows whether they are complete. `doctor` suggests rebuilding them.

### Commands

- `password`, `audit` and `mcp` get `--allow-partial`, like `serve`.
- An evidence record notes when `--allow-partial` was used.
- `doctor` warns when a folder, compact index or new Bloom filter has missing ranges, and gives the number.

## Who has to change something

- **People with a full download:** nothing.
- **People who check against their own short list**, such as company-specific banned passwords: add `--allow-partial`, or `allow_partial=True` in Python. Without it, nearly every lookup fails.
- **People with partial data who didn't know it:** commands that used to succeed will fail. That is the purpose of the change.

## Alternatives

- **Warn and carry on.** It breaks nothing, but scripts and scheduled jobs look at the exit code, and a library can't rely on anyone reading a warning.
- **Check everything when opening the data.** It would catch the problem before the first lookup. But it means listing about a million files for every command, and it would miss files that disappear later.
- **Make the strict check optional.** People who need it most don't know that their data is incomplete.

## Decisions for you

| Question | Recommendation | Why |
|---|---|---|
| What should happen when a range is missing? | Fail, with `--allow-partial` to opt out | A failed lookup is safer than a wrong "not found", and it matches `serve` |
| Should a batch or audit stop at the first missing range? | Yes | It already stops on other offline file errors, and the remaining results can't be relied on |
| What about Bloom filters that already exist? | Keep accepting them, and have `doctor` suggest rebuilding | Refusing them would break complete filters too |
| Should `compact` and `build-bloom` refuse partial sources? | Yes, with the same option | It is better to find out during the build than from a later lookup |

## What this can't detect

- **A range with only some of its hashes missing.** This could be the last range of a text file that was cut short.
- **Old data.** A complete copy from last year still looks complete.
- **Incomplete Bloom filters built by earlier versions.**

## Order of work

1. Lookups, `--allow-partial` and the evidence record.
2. `compact`, `build-bloom` and `doctor`.

Both would go into v0.13.0, as two PRs. In the trial version, about 80 of the 3,216 unit tests failed. The failures I looked at came from tests that use a few sample hashes as their data. Those tests would need to opt in to partial data or use fuller samples.
