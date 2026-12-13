#!/usr/bin/env python3
"""Exercise the package hooks in a temporary filesystem with a local mock UI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
BUILDER = HERE / "build-package.py"
MOCK = r"""
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
static volatile sig_atomic_t stopping;
static int logfd;
static void handle(int signal) {
    if (signal == SIGTERM) stopping = 1;
    else (void)write(logfd, "raised\n", 7);
}
int main(void) {
    const char *path = getenv("KINDLE_TEST_UI_LOG");
    if (!path || (logfd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600)) < 0) return 2;
    struct sigaction action = {.sa_handler = handle};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) || sigaction(SIGUSR1, &action, NULL)) return 3;
    (void)write(logfd, "opened\n", 7);
    while (!stopping) nanosleep(&(struct timespec){0, 10000000}, NULL);
    (void)write(logfd, "closed\n", 7);
    return close(logfd);
}
"""


def expect(command, success=True, **options):
    run = subprocess.run(command, timeout=20, capture_output=True, text=True, **options)
    assert (run.returncode == 0) == success, f"{command}: {run.returncode}\n{run.stdout}{run.stderr}"
    return run.stdout


def wait_text(log, text):
    for _ in range(100):
        if log.exists() and text in log.read_text():
            return
        time.sleep(0.02)
    raise AssertionError(f"no {text!r} from mock UI")


def test(stage, root):
    output_a = root / "a"
    output_b = root / "b"
    for output in (output_a, output_b):
        print(expect(["python3", str(BUILDER), "--bin-dir", str(stage), "--output-dir", str(output)]), end="")
    name = "peer-transfer-demo_0.2.0_kindlehf.kpkg"
    archive = output_a / name
    assert hashlib.sha256(archive.read_bytes()).digest() == hashlib.sha256((output_b / name).read_bytes()).digest()
    source = root / "package"
    source.mkdir()
    with tarfile.open(archive) as package:
        members = package.getmembers()
        assert len(members) == 9
        assert all(member.isfile() and "/" not in member.name and member.mtime == 0 for member in members)
        assert json.load(package.extractfile("manifest.json"))["supported_platforms"] == ["kindlehf"]
        package.extractall(source, filter="data")

    pdata = root / "pdata"
    docs = root / "mnt" / "us" / "documents"
    docs.mkdir(parents=True)
    pdata.mkdir()
    for path in source.glob("*.sh"):
        script = path.read_text().replace("/pdata", str(pdata)).replace("/mnt/us/documents", str(docs))
        # The offline WSL host stores its standard commands in the Nix profile.
        script = script.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin", 'export PATH="$PATH"')
        path.write_text(script)
    mock = root / "mock.c"
    mock.write_text(MOCK)
    expect([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", str(mock), "-o", str(source / "peer-demo-kindle-ui")])

    def hook(name, success=True):
        return expect(["sh", str(source / name)], success, env={**os.environ, "KINDLE_TEST_UI_LOG": str(root / "ui.log")})

    app = pdata / ".peer-transfer-demo"
    private = pdata / "peer-transfer-demo" / "runtime"
    library = docs / "近传.sh"
    app.symlink_to(docs, target_is_directory=True)
    hook("install.sh", False)
    app.unlink()
    library.write_text("unrelated user launcher\n")
    hook("install.sh", False)
    assert library.read_text() == "unrelated user launcher\n"
    library.unlink()
    hook("install.sh")
    hook("install.sh")
    hook("verify.sh")
    assert "# Name: 近传\n# DontUseFBInk" in library.read_text()
    assert private.stat().st_mode & 0o777 == 0o700
    (private / "pins").write_text("example state")
    book = docs / "PeerDemo" / "saved.pdf"
    book.parent.mkdir()
    book.touch()
    process = subprocess.Popen(["sh", str(source / "launch.sh")], env={**os.environ, "KINDLE_TEST_UI_LOG": str(root / "ui.log")})
    log = root / "ui.log"
    try:
        wait_text(log, "opened")
        hook("launch.sh")
        wait_text(log, "raised")
        assert log.read_text().count("opened") == 1
        hook("uninstall.sh")
        wait_text(log, "closed")
        assert process.wait(timeout=5) == 0
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
    assert not app.exists() and not library.exists()
    assert (private / "pins").read_text() == "example state" and book.exists()
    hook("install.sh")
    hook("verify.sh")
    unrelated = app / "user-file"
    unrelated.touch()
    hook("uninstall.sh", False)
    assert unrelated.exists() and (app / "peer-demo-kindle").exists()
    unrelated.unlink()
    hook("uninstall.sh")
    print("Reproducible KPM archive and isolated install, verification, duplicate launch, shutdown, uninstall and reinstall passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    with tempfile.TemporaryDirectory(prefix="peer-demo-kpm-") as directory:
        test(parser.parse_args().stage.resolve(), Path(directory))
