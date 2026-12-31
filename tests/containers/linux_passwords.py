"""Run the commands in docs/linux-passwords.md and make real password changes.

This changes the system's PAM settings, so run it only in a throwaway container, as root:

    docker run --rm -v "$PWD:/repo:ro" debian:13 sh /repo/tests/containers/linux_passwords.sh

It needs only the standard library and runs on the container's own Python (3.9 or later).
"""

from __future__ import annotations

import os
import re
import select
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

assert sys.platform != "win32"  # So that mypy accepts the Unix-only calls on Windows.
import pty  # noqa: E402
import pwd  # noqa: E402

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "linux-passwords.md"
FILTER = Path("/etc/security/hibp.pwq")
USER = "pwned-test"

# NTLM hashes with breach counts, in the format of `pwned offline download --single`.
KNOWN = """\
8701C046A9095D9859870537479F9141:50000
2BA49F25BC0AE3A758585E0917F931A8:10
FC4D937505C3335747F0BC6B1EF86974:9
"""
COMMON = "Kvx7-breached-often-22"
RARE = "Kvx7-breached-rarely-22"
GOOD = "Kvx7-never-breached-22"
OTHER = "Zpt4-never-breached-31"

used_blocks: set[str] = set()


def block(title: str) -> str:
    """Return the guide's code block with this title."""
    pattern = rf'^( *)```bash title="{re.escape(title)}"\n(.*?)^\1```$'
    found = re.findall(pattern, GUIDE.read_text(encoding="utf-8"), re.M | re.S)
    if len(found) != 1:
        sys.exit(f"Expected one block titled {title!r} in {GUIDE.name}, found {len(found)}")
    used_blocks.add(title)
    return textwrap.dedent(found[0][1])


def run(script: str, *, check: bool = True) -> str:
    result = subprocess.run(  # noqa: S603
        ["bash", "-e", "-c", script],  # noqa: S607
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if check and result.returncode != 0:
        sys.exit(f"Exit {result.returncode} from:\n{script}\n{result.stdout}")
    return result.stdout


def expect(description: str, condition: bool, detail: str = "") -> None:
    print(f"{'ok  ' if condition else 'FAIL'} {description}", flush=True)
    if not condition:
        sys.exit(detail or 1)


def stored_hash() -> str:
    for line in Path("/etc/shadow").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{USER}:"):
            return line.split(":")[1]
    sys.exit(f"No {USER} in /etc/shadow")


def passwd(*answers: str, as_root: bool = True) -> tuple[bool, str]:
    """Run passwd on a terminal. Return whether the password changed, and the output."""
    before = stored_hash()
    pid, terminal = pty.fork()
    if pid == 0:
        if not as_root:
            account = pwd.getpwnam(USER)
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
        os.execvp("passwd", ["passwd", USER] if as_root else ["passwd"])  # noqa: S606, S607
    remaining = list(answers)
    output = ""
    answered = 0
    while select.select([terminal], [], [], 20)[0]:
        try:
            data = os.read(terminal, 4096)
        except OSError:  # Linux reports the end of a terminal session as an error.
            break
        if not data:
            break
        output += data.decode(errors="replace")
        if output[answered:].rstrip().endswith("password:"):
            answered = len(output)
            os.write(terminal, f"{remaining.pop(0)}\n".encode() if remaining else b"\x04")
    else:
        os.kill(pid, 9)
        output += "\n(timed out)"
    os.waitpid(pid, 0)
    os.close(terminal)
    return stored_hash() != before, output


def build_filter() -> None:
    filler = "".join(f"{os.urandom(16).hex().upper()}:10\n" for _ in range(20_000))
    Path("hibp-ntlm.txt").write_text(KNOWN + filler, encoding="ascii")
    run(block("Build the filter"))


def main() -> None:
    debian = Path("/etc/debian_version").exists()
    release = Path("/etc/os-release").read_text(encoding="utf-8")
    system = "Debian and Ubuntu" if debian else "Rocky Linux and Fedora"
    tools = "Debian and Ubuntu" if debian else "Fedora" if "ID=fedora" in release else "Rocky Linux"
    if debian:
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        # A common starting point, and one that the guide has to replace.
        run("apt-get install -y passwd libpam-pwquality")
    else:
        run("dnf install -y passwd || dnf install -y shadow-utils")
        run("dnf install -y authselect libpwquality diffutils")
        # Rocky Linux 9 images start without a profile. Installed systems have one.
        run("authselect current --raw || authselect select minimal --force")
    run(f"useradd -m {USER}")
    os.chdir(tempfile.mkdtemp())
    pam_file = Path("/etc/pam.d/common-password" if debian else "/etc/pam.d/system-auth")
    original = pam_file.read_text(encoding="utf-8")

    changed, output = passwd(COMMON, COMMON)
    expect("without the filter, a breached password is accepted", changed, output)

    run(block(f"Install the tools ({tools})"))
    build_filter()
    expect("installing the tools leaves PAM alone", pam_file.read_text() == original)
    run(block("Install the filter and settings"))
    output = run(block("Check the settings"), check=False)
    expected = "Bad passphrase (appears to be in a database)"
    expect("the settings check finds a breached password", output.strip() == expected, output)

    run(block(f"Turn it on ({system})"))
    output = run(block("Confirm it is on"), check=False)
    expect("PAM uses the filter", f"{pam_file}:password" in output, output)
    modules = re.findall(r"^password.*(pam_pwquality|pam_passwdqc)", pam_file.read_text(), re.M)
    expect("no other password checker is on", modules == ["pam_passwdqc"], pam_file.read_text())

    changed, output = passwd(GOOD, GOOD)
    expect("a good password is accepted", changed, output)
    changed, output = passwd(COMMON, COMMON, COMMON)
    expect("a breached password is rejected", not changed, output)
    expect("and the reason is shown", "appears to be in a database" in output, output)
    changed, output = passwd(COMMON, OTHER, OTHER)
    expect("after a rejection, another password can be chosen", changed, output)
    changed, output = passwd(OTHER, COMMON, GOOD, GOOD, as_root=False)
    rejected = "appears to be in a database" in output
    expect("users changing their own password are checked too", changed and rejected, output)
    changed, output = passwd("Kvx7-short", "Kvx7-short", "Kvx7-short")
    expect("a short password is rejected", not changed, output)
    changed, output = passwd(RARE, RARE)
    expect("a password seen fewer than 10 times is accepted", changed, output)

    if debian:
        run("apt-get install -y --reinstall libpam-pwquality libpam-passwdqc")
        run("pam-auth-update --package")
    else:
        run("authselect apply-changes")
    changed, output = passwd(COMMON, COMMON, COMMON)
    expect("the filter stays on after a package update", not changed, output)

    filter_data = FILTER.read_bytes()
    FILTER.unlink()
    changed, output = passwd(GOOD, GOOD, GOOD)
    expect("with the filter missing, changes are blocked", not changed, output)
    FILTER.write_bytes(filter_data)

    run(block(f"Turn it off ({system})"))
    expect("turning it off removes it", "passwdqc" not in pam_file.read_text())
    changed, output = passwd(COMMON, COMMON)
    expect("and passwords can be changed again", changed, output)

    # The download is too large to run here. The rest are for other systems.
    titles = set(re.findall(r'title="([^"]+)"', GUIDE.read_text(encoding="utf-8")))
    other = "Fedora" if debian else "Debian"
    skipped = {t for t in titles - used_blocks if other not in t and "Rocky" not in t}
    skipped -= {"Install the tools (Fedora)"}
    expect(
        "every other command in the guide was run", skipped == {"Download the hashes"}, f"{skipped}"
    )


if __name__ == "__main__":
    main()
