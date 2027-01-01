# Design: deploying `pwned serve`

- Status: Accepted. The three server fixes are built. The guide is not written yet.
- Date: 2026-12-31

## Summary

The goal is to run your own breached-password server, with data that stays up to date, including on networks with no internet access.

**Recommendation:** fix three problems in the server first, then write a tested guide with Docker Compose and plain Kubernetes files. **Do not publish a Helm chart yet.**

## Fix these first

I ran the published v0.11.0 container image and found three problems.

| Problem | What happens today | Proposed fix |
|---|---|---|
| **Missing data looks like a safe password** | With an empty or incomplete data folder, the server starts, `/healthz` says `ok`, and lookups in the missing ranges return an empty list. Clients read that as "not breached" | Return 503 for an empty range. Add `--allow-partial` for people who serve partial data on purpose |
| **The container ignores stop requests** | `docker stop` waits out its time limit, then kills the server (exit code 137) | Stop cleanly on `SIGTERM` |
| **Connections are dropped under load** | Only 5 connections can wait at once. Extra ones are delayed by a second or more, or fail | Let 128 wait |

- **The 503 fix is safe for complete data.** In the real data every range has entries: the average is about 1,975 hashes, and the client already treats an empty range from the official service as an error.
- **It changes behavior.** Anyone serving partial data must add `--allow-partial`, so it belongs in the upgrade notes.
- **It covers only the server.** Commands and apps that read an incomplete folder or index directly (`--offline-db`, `OfflinePasswordsClient`) also answer "not breached". That needs its own decision.
- **A health check can then use `/range/00000`**, which fails when the data is missing. `/healthz` only shows that the process is running.

Trying the other two fixes gave these results:

| Test | Today | With the fix |
|---|---|---|
| `docker stop` | Killed, exit 137 | Stopped in 1 second, exit 0 |
| 100 clients at once: slowest 1% | 2.0 seconds | 0.3 seconds |
| 100 clients at once: failed requests in 8 seconds | 67 | 0 |

The load tests ran directly on a Mac with 2,000 ranges of sample data.

## How much space and time

Estimated from samples of the current data, which holds about 2.07 billion SHA-1 hashes:

| | Folder of ranges | Single index file (`compact`) |
|---|---|---|
| Size | About 81 GB in 1,048,576 files | About 50 GB |
| First download | About 3 hours | The same, plus building the index |
| Refresh | About 2 hours | The same, plus building the index again |
| **Picks up new data** | **At once, with no restart** | Only after a restart |

Download times are scaled up from 3,000 ranges on my internet connection, so treat them as rough.

One server answered about 500 requests a second in the load test and used less than 130 MB of memory.

## Recommended setup

**Connected networks: the folder of ranges.** A scheduled job runs `pwned offline download` on the same storage. It fetches only the ranges that changed, and the running server uses each one as soon as it is written. There is no index to build and nothing to restart.

**Networks with no internet: the single file.** Build the index on a connected machine, record its checksum, and carry one file across. Then replace the old file and restart the server. A truncated file is refused at startup.

Both use the published image, with:

- a read-only filesystem, no extra privileges and the image's own user (65532). The download job must run as the same user, because it makes files that only their owner can read
- data mounted read-only for the server, and writable only for the download job
- HTTPS and connection limits from a reverse proxy or ingress. The server itself speaks only HTTP. Without HTTPS, someone on the network could alter an answer
- an alert if the download job fails, because old data still gives answers that look normal

## Why not a Helm chart?

- **The setup is small:** one server, one scheduled job, one volume and one service.
- **A chart is a second product.** It needs its own versions, releases, settings and upgrade tests.
- **Plain files are easier to check and change**, and can be tested straight from the guide.

If people ask for a chart, these files are the starting point.

## Decisions for you

| Question | Recommendation | Why |
|---|---|---|
| Fix the server before writing the guide? | Yes | Otherwise the guide has to work around a server that can approve breached passwords |
| What should happen when a range is empty? | Return 503, with `--allow-partial` to opt out | A failed lookup is safer than a wrong "not breached" |
| Helm chart? | Not yet. Docker Compose and plain Kubernetes files | Less to maintain, and easy to test |
| Which data format? | Folder on connected networks, single file on isolated ones | No restarts in the first, one file to carry in the second |
| How is the guide tested? | In Extended CI, with Compose and a throwaway Kubernetes cluster, on a small set of ranges | The full data is too big for CI |

## Order of work

1. Fix the three server problems, with tests.
2. Write the guide and its tests.

## What was not tested

- **Kubernetes.** I have not run any of this on a cluster.
- **The full data set.** Sizes and times are scaled up from samples.
- **Network storage.** A folder of a million small files can be slow on some systems.
- **File ownership.** Docker on a Mac hides permission problems, so the shared user needs a test on Linux.
- **Several servers sharing one volume.**
