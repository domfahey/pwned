"""Run the files and commands in docs/deploy-serve.md, in throwaway containers.

    docker build --tag pwned:ci .
    python3 tests/containers/deploy_serve.py compose
    python3 tests/containers/deploy_serve.py kubernetes

It needs only Docker and the standard library. Each run starts a privileged container that holds
its own Docker or Kubernetes, so nothing is installed on the host. The download job is real, but
the test image limits it to a few ranges.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "deploy-serve.md"
TEXT = GUIDE.read_text(encoding="utf-8")
BUILT_IMAGE = "pwned:ci"
DOCKER_IMAGE = "docker:29-dind"
KUBERNETES_IMAGE = "rancher/k3s:v1.37.4-k3s1"
CADDY_IMAGE = "caddy:2"
NOT_RUN = {"Alert rule"}

# Limit downloads to the range of "password" and the last 16 ranges.
LIMIT_DOWNLOAD = """\
import pwned.offline_download as module
original = module.download_offline_db
async def limited(*args, **kwargs):
    await original(*args, **{**kwargs, "start_prefix": 0x5BAA6, "end_prefix": 0x5BAA7})
    return await original(*args, **{**kwargs, "start_prefix": 0xFFFF0})
module.download_offline_db = limited
"""

used_blocks: set[str] = set()


def block(title: str) -> str:
    """Return the guide's code block with this title."""
    found = re.findall(rf'^( *)```\w+ title="{re.escape(title)}"\n(.*?)^\1```$', TEXT, re.M | re.S)
    if len(found) != 1:
        sys.exit(f"Expected one block titled {title!r} in {GUIDE.name}, found {len(found)}")
    used_blocks.add(title)
    return str(found[0][1])


def guide_image() -> str:
    images = set(re.findall(r"ghcr\.io/domfahey/pwned:[\w.]+", TEXT))
    if len(images) != 1:
        sys.exit(f"The guide should use one image, not {sorted(images)}")
    return str(images.pop())


def host(*command: str, stdin: bytes | None = None) -> str:
    result = subprocess.run(  # noqa: S603
        command, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    output = result.stdout.decode(errors="replace")
    if result.returncode != 0:
        sys.exit(f"Exit {result.returncode} from {' '.join(command)[:300]}\n{output}")
    return output


def expect(description: str, condition: bool, detail: str = "") -> None:
    print(f"{'ok  ' if condition else 'FAIL'} {description}", flush=True)
    if not condition:
        sys.exit(detail or 1)


class Machine:
    """A throwaway container that stands in for a server or a cluster."""

    def __init__(self, image: str, *command: str) -> None:
        self.id = host("docker", "run", "--detach", "--privileged", image, *command).split()[-1]

    def run(self, script: str, *, check: bool = True) -> str:
        result = subprocess.run(  # noqa: S603
            ["docker", "exec", "--interactive", self.id, "sh", "-e"],  # noqa: S607
            input=script.encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        output = result.stdout.decode(errors="replace")
        if check and result.returncode != 0:
            sys.exit(f"Exit {result.returncode} from:\n{script}\n{output}")
        return output

    def write(self, path: str, content: str) -> None:
        # Not through a shell here-document, which could change the guide's text.
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n") as file:
            file.write(content)
            file.flush()
            host("docker", "cp", file.name, f"{self.id}:{path}")
        self.run(f"chmod 755 {path}")

    def wait_for(self, script: str, *, seconds: int = 120) -> None:
        deadline = time.monotonic() + seconds
        while self.run(f"{{ {script}\n}} >/dev/null 2>&1 && echo ready || true").strip() != "ready":
            if time.monotonic() > deadline:
                sys.exit(f"Not ready after {seconds} seconds: {script}")
            time.sleep(1)

    def load(self, command: str, *images: str) -> None:
        with (
            subprocess.Popen(  # noqa: S603
                ["docker", "save", *images],  # noqa: S607
                stdout=subprocess.PIPE,
            ) as save,
        ):
            loaded = subprocess.run(  # noqa: S603
                ["docker", "exec", "--interactive", self.id, "sh", "-c", command],  # noqa: S607
                stdin=save.stdout,
                stdout=subprocess.DEVNULL,
            )
        if save.returncode or loaded.returncode:
            sys.exit(f"Could not copy {images} into the test container")

    def remove(self) -> None:
        host("docker", "rm", "--force", "--volumes", self.id)


def build_test_image() -> None:
    dockerfile = (
        f"FROM {BUILT_IMAGE}\n"
        "COPY sitecustomize.py /opt/limit/sitecustomize.py\n"
        "ENV PYTHONPATH=/opt/limit\n"
    )
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "sitecustomize.py").write_text(LIMIT_DOWNLOAD, encoding="utf-8")
        Path(folder, "Dockerfile").write_text(dockerfile, encoding="utf-8")
        host("docker", "build", "--quiet", "--tag", guide_image(), folder)


def status(machine: Machine, prefix: str) -> str:
    url = f"http://127.0.0.1:8080/range/{prefix}"
    return machine.run(f"curl --silent --output /dev/null --write-out '%{{http_code}}' {url}")


def test_compose(server: Machine) -> None:
    server.wait_for("docker info")
    server.run("apk add --quiet coreutils curl openssl sudo")
    host("docker", "pull", "--quiet", CADDY_IMAGE)
    server.load("docker load", guide_image(), CADDY_IMAGE)
    image = guide_image()

    server.run(block("Compose: create the data folder"))
    server.write("/srv/pwned/compose.yaml", block("compose.yaml"))
    server.run(f"cd /srv/pwned\n{block('Compose: download and start')}")
    expect("Compose serves the last range", status(server, "FFFFF") == "200")
    expect("A range without data is an error", status(server, "00000") == "503")
    count = server.run(block("Check the server"))
    expect("The check finds a breached password", int(count.split(":")[1]) > 1_000_000, count)
    owner = server.run("stat -c '%u %a' /srv/pwned/data/pwned-sha1/FFFFF.txt").strip()
    expect("Data belongs to the image's user", owner == "65532 600", owner)
    listening = server.run("docker ps --format '{{.Ports}}'").strip()
    expect("Only this machine can connect", listening == "127.0.0.1:8080->8080/tcp", listening)

    # Run what follows the five time fields of the crontab line.
    update = block("Compose: crontab").split(maxsplit=5)[5]
    server.write("/usr/local/bin/logger", '#!/bin/sh\necho "$@" >> /tmp/log\n')
    server.run("rm /srv/pwned/data/pwned-sha1/FFFF1.txt")
    expect("A lost range is an error", status(server, "FFFF1") == "503")
    server.run(update)
    expect("An update is used without a restart", status(server, "FFFF1") == "200")
    expect("A good update logs nothing", server.run("cat /tmp/log || true").count("failed") == 0)
    server.run("chown 0:0 /srv/pwned/data /srv/pwned/data/pwned-sha1")
    server.run(update)
    expect("A failed update is logged", "pwned update failed" in server.run("cat /tmp/log"))
    server.run("chown 65532:65532 /srv/pwned/data /srv/pwned/data/pwned-sha1")

    server.run("mkdir /srv/caddy")
    server.write("/srv/caddy/Caddyfile", block("Caddyfile"))
    server.run(
        "cd /srv/caddy\n"
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=pwned.example.com"
        " -addext subjectAltName=DNS:pwned.example.com -keyout pwned.key -out pwned.crt\n"
        f"docker run --detach --network host --volume /srv/caddy:/etc/caddy:ro {CADDY_IMAGE}"
    )
    https = (
        "curl --fail --silent --cacert /srv/caddy/pwned.crt"
        " --resolve pwned.example.com:443:127.0.0.1 https://pwned.example.com/range/FFFFF"
    )
    server.wait_for(https)
    expect("HTTPS works through Caddy", ":" in server.run(https))

    # The image is not published until its release, so it is not pulled.
    prepare = block("Isolated: prepare the files")
    pull = f"docker pull {image}\n"
    expect("The guide pulls the image it saves", pull in prepare)
    server.write(
        "/usr/local/bin/pwned",
        f'#!/bin/sh\nexec docker run --rm --user 0 -v "$PWD:/w" -w /w {image} "$@"\n',
    )
    # This test downloads only a few ranges, so it must allow partial data.
    build = "pwned offline compact "
    expect("The guide builds an index file", prepare.count(build) == 1)
    prepare = prepare.replace(pull, "").replace(build, f"{build}--allow-partial ")
    server.run(f"mkdir /carried\ncd /carried\n{prepare}")
    # The two changes that the guide asks for.
    compose = block("compose.yaml")
    compose = compose[: compose.index("  update:\n")].replace(
        "/data/pwned-sha1", "/data/pwned-sha1.pwnb"
    )
    server.write("/srv/pwned/compose.yaml", compose)
    server.run("rm -r /srv/pwned/data/pwned-sha1")
    server.run(f"cd /carried\n{block('Isolated: install the files')}")
    server.wait_for(block("Check the server"))
    expect("The index file gives the same count", server.run(block("Check the server")) == count)
    command = server.run("docker ps --no-trunc --format '{{.Command}}'")
    expect("The server uses the index file", "/data/pwned-sha1.pwnb" in command, command)


def test_kubernetes(cluster: Machine) -> None:
    cluster.wait_for("kubectl get serviceaccount default")
    cluster.load("ctr images import -", guide_image())
    cluster.write("/pwned.yaml", block("pwned.yaml"))
    install = block("Kubernetes: install")
    create, wait = install.rsplit("kubectl --namespace pwned wait", 1)
    cluster.run(f"cd /\n{create}")
    pods = "kubectl --namespace pwned get pods --selector app=pwned-serve"
    ready = "--output 'jsonpath={.items[*].status.conditions[?(@.type==\"Ready\")].status}'"
    cluster.wait_for(f"{pods} --output wide | grep -q pwned-serve")
    expect("The server is not ready without data", "True" not in cluster.run(f"{pods} {ready}"))
    # A failed job never completes, so do not wait the guide's 24 hours for these few ranges.
    expect("The guide waits for the first download", "--timeout=24h" in wait)
    cluster.run(f"kubectl --namespace pwned wait{wait.replace('24h', '3m')}")
    cluster.run(block("Kubernetes: start the server"))
    proxy = "kubectl get --raw /api/v1/namespaces/pwned/services/pwned-serve:80/proxy"
    expect("The service answers", ":" in cluster.run(f"{proxy}/range/FFFFF"))
    missing = cluster.run(f"{proxy}/range/00000", check=False)
    expect("A range without data is an error", "ServiceUnavailable" in missing, missing)

    again = "kubectl --namespace pwned create job --from=cronjob/pwned-update again\n"
    cluster.run(
        f"{again}kubectl --namespace pwned wait --for=condition=complete --timeout=3m job/again"
    )
    logs = cluster.run("kubectl --namespace pwned logs job/again")
    expect("An update skips unchanged ranges", "prefixes_cached: 16" in logs, logs)
    restarts = cluster.run(
        f"{pods} --output 'jsonpath={{.items[*].status.containerStatuses[0].restartCount}}'"
    )
    expect("The server kept running", restarts.strip() == "0", restarts)


TESTS: dict[str, tuple[Callable[[Machine], None], list[str]]] = {
    "compose": (test_compose, [DOCKER_IMAGE]),
    "kubernetes": (
        test_kubernetes,
        [KUBERNETES_IMAGE, "server", "--disable=traefik,metrics-server,servicelb"],
    ),
}


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in TESTS:
        sys.exit(f"Usage: {Path(__file__).name} {'|'.join(TESTS)}")
    test, command = TESTS[sys.argv[1]]
    build_test_image()
    machine = Machine(*command)
    try:
        test(machine)
    finally:
        machine.remove()
    prefixes = ("Kubernetes: ", "pwned.yaml")
    titles = {title for title in re.findall(r'```\w+ title="(.*?)"', TEXT) if title not in NOT_RUN}
    expected = {
        title for title in titles if title.startswith(prefixes) == (test is test_kubernetes)
    }
    expect("Every block was used", used_blocks == expected, str(used_blocks ^ expected))


if __name__ == "__main__":
    main()
