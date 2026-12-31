# Design: Linux password filter

- Status: Proposed. Nothing here is built yet.
- Date: 2026-12-31

## Summary

The goal is to reject breached passwords when someone runs `passwd`, with a local file and no network calls.

**Recommendation: do not build the `pam_exec` hook that the roadmap describes.** On four of the seven Linux versions tested, it accepted a breached password while looking installed. Instead, document how to use `pwned` with [passwdqc](https://www.openwall.com/passwdqc/), an existing PAM module that already does this check. `pwned` downloads the hashes, and passwdqc's own `pwqfilter` tool turns them into a filter.

## Why not `pam_exec`

`pam_exec` runs a program during a password change and gives it the new password on standard input. It does this for password changes only since [Linux-PAM 1.6.0](https://github.com/linux-pam/linux-pam/blob/master/NEWS). Before that, the program runs but receives nothing.

A test program that rejects a known "breached" password gave these results:

| System | Linux-PAM | Breached password |
|---|---|---|
| Ubuntu 22.04 | 1.4.0 | **Accepted** |
| Rocky Linux 9 | 1.5.1 | **Accepted** |
| Debian 12 | 1.5.2 | **Accepted** |
| Ubuntu 24.04 | 1.5.3 | **Accepted** |
| Rocky Linux 10 | 1.6.1 | Rejected |
| Debian 13 | 1.7.0 | Rejected |
| Fedora 43 | 1.7.1 | Rejected |

A hook could refuse to work when it receives nothing, but then nobody on the older systems could change a password.

There are more problems on the newer systems, seen on Debian 13:

- **Every failure looks the same.** PAM gets one error whether the password is breached, the program is missing or it crashed. The user sees "System error" and has to start again.
- **No safe middle setting.** With `requisite`, a missing program blocks every password change, including those made by root. With `optional`, breached passwords are accepted.
- **It runs as the user.** Without the `seteuid` option, the check has only the permissions of the person it is checking.
- **`pwned` is not written for this.** It reads `.env` from the current directory, which the user controls. A specially made `.env` left the command waiting until the test stopped it. It also takes about 0.14 seconds to start.
- **False alarms.** A `PWNL` filter at the default setting wrongly rejects about 1 good password in 100, and tells the user it was breached.

## Proposed: `pwned` with passwdqc

```bash
# 1. Download the NTLM hashes (about 75 GB as text)
pwned offline download hibp-ntlm.txt --single --mode ntlm

# 2. Keep passwords seen at least 10 times, and count them
awk -F: '$2 >= 10' hibp-ntlm.txt > common.txt
n=$(wc -l < common.txt)

# 3. Build the filter with 5% spare room, then swap it into place
pwqfilter --create=$((n * 105 / 100)) --pre-hashed --hash-ntlm-cp1252 \
  -o hibp.pwq.new < common.txt && mv hibp.pwq.new hibp.pwq
```

```ini
# /etc/passwdqc.conf: a minimum length and the breach check, with few other rules
min=15,15,15,15,15
max=64
passphrase=0
match=0
similar=permit
enforce=everyone
retry=3
filter=/etc/security/hibp.pwq
```

Results on all seven systems, with a small test filter:

| Test | Debian 12 and 13, Ubuntu 22.04 and 24.04 | Rocky Linux 9 and 10, Fedora 43 |
|---|---|---|
| Good password | Accepted | Accepted |
| Breached password, then a good one | Rejected, then accepted at the next prompt | Same |
| Breached password set by root with `passwd` | Rejected | Rejected |
| Breached password set with `chpasswd` | Rejected | **Accepted** |
| Filter missing or cut short | All changes blocked | All changes blocked |

**Cost.** The filter needs about 4 bytes per hash, on disk and in memory while it is built. A test with 8 million hashes took under a second. The estimates below come from a sample of 40 real ranges:

| Passwords included | Share of all hashes | Filter size |
|---|---|---|
| All (about 2.1 billion) | 100% | 8.7 GB |
| Seen at least 10 times | 23% | 2.1 GB |
| Seen at least 100 times | 3.5% | 0.3 GB |

**False alarms.** passwdqc measured about 1 in 1.3 billion on the test filter.

## Limits to document

- **Non-ASCII passwords are missed.** The filter assumes CP1252 text, while most Linux systems use UTF-8. A breached `Zürich-breached-22` was accepted.
- **Some ways of setting a password skip PAM**, such as `chpasswd` on Rocky Linux and Fedora, and `usermod -p`. Accounts stored elsewhere, such as in LDAP or Active Directory, need the check there.
- **Existing passwords are not checked.** This happens only when a password changes.
- **passwdqc keeps some rules of its own.** It still rejects a password such as one letter repeated 18 times. NIST SP 800-63B-4 says that composition rules other than length and the blocklist "SHALL NOT" be imposed, so anyone who follows it strictly should review this.
- **A damaged filter blocks everyone**, root included. Keep a root session open while installing it, and swap in a new filter with `mv`.

## Decisions for you

| Question | Recommendation | Why |
|---|---|---|
| Build our own hook, or use passwdqc? | Use passwdqc | It works on the older systems, needs no security-critical code from us, and is packaged for all seven systems tested (on Rocky Linux, with EPEL enabled) |
| Which passwords go in the filter? | Those seen at least 10 times | About 2 GB instead of 9 GB. NIST says very large blocklists add "little incremental security benefit" |
| What if the filter is missing? | Block changes, as passwdqc does | Accepting everything silently is the failure this design avoids |
| Does it apply to root? | Yes (`enforce=everyone`) | Administrators often set the first password. `enforce=users` exempts root in `passwd` and `chpasswd` |
| Should CI test it? | Yes, in containers in the manual extended run | The guide depends on software we don't control |

## Alternatives

- **A `pam_exec` hook for Linux-PAM 1.6.0 and later only.** Possible, but it leaves out systems still in wide use and keeps the other problems above.
- **Our own PAM module in C.** It would solve all of these, but adds a compiled, security-critical part to a Python project and repeats passwdqc.

## Order of work

1. Write the guide in `docs/`, using each system's own tool for PAM settings (`pam-auth-update` or `authselect`).
2. Add the container test.

Neither step changes the `pwned` package.

## What was not tested

- A filter built from the full download. Sizes are estimates.
- `pam-auth-update` and `authselect`. The tests edited the PAM files directly.
- The 15-character settings on Debian 12 and Ubuntu, where the password changes used an 8-character policy.
- Graphical tools and remote password changes over SSH.

## Sources

- Linux-PAM [release notes](https://github.com/linux-pam/linux-pam/blob/master/NEWS) and [`pam_exec` source](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_exec/pam_exec.c)
- passwdqc [`pwqfilter` manual](https://github.com/openwall/passwdqc/blob/main/pwqfilter.1) and [settings](https://github.com/openwall/passwdqc/blob/main/passwdqc.conf.5). Openwall also sells ready-made filters.
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), section 3.1.1.2
