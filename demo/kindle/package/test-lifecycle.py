#!/usr/bin/env python3
"""Exercise the package hooks in a temporary filesystem with a local mock UI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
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
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static volatile sig_atomic_t stopping;
static int logfd;
static void log_event(const char *event, size_t length) {
    if (write(logfd, event, length) != (ssize_t)length) _exit(8);
}
static void handle(int signal) {
    if (signal == SIGTERM) stopping = 1;
    else log_event("raised\n", 7);
}
int main(int argc,char **argv) {
    int service=argc==2 && !strcmp(argv[1],"--service");
    const char *path = getenv("KINDLE_TEST_UI_LOG");
    if (!path || (logfd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600)) < 0) return 2;
    struct sigaction action = {.sa_handler = handle};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) || sigaction(SIGUSR1, &action, NULL)) return 3;
    if (service) {
        const char *state=getenv("KINDLE_TEST_STATE");
        if (!state) return 4;
        char pidfile[256];
        if (snprintf(pidfile,sizeof pidfile,"%s/service.pid",state)>=(int)sizeof pidfile) return 5;
        struct sockaddr_un address={.sun_family=AF_UNIX};
        if (snprintf(address.sun_path,sizeof address.sun_path,"%s/mercury.sock",state)>=(int)sizeof address.sun_path) return 5;
        FILE *record=fopen(pidfile,"w"); if (!record) return 6;
        fprintf(record,"%ld\n",(long)getpid()); fclose(record);
        int sock=socket(AF_UNIX,SOCK_STREAM,0);
        if (sock<0 || bind(sock,(struct sockaddr*)&address,sizeof address) || listen(sock,1)) return 7;
        log_event("service-start\n", 14);
        while (!stopping) nanosleep(&(struct timespec){0, 10000000}, NULL);
        close(sock); unlink(address.sun_path); unlink(pidfile);
        log_event("service-stop\n", 13);
    } else {
        log_event("opened\n", 7);
        while (!stopping) nanosleep(&(struct timespec){0, 10000000}, NULL);
        log_event("closed\n", 7);
    }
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
    source = root / "package"
    source.mkdir()
    if stage is not None:
        output_a = root / "a"
        output_b = root / "b"
        for output in (output_a, output_b):
            print(expect(["python3", str(BUILDER), "--bin-dir", str(stage), "--output-dir", str(output)]), end="")
        name = "peer-transfer-demo_1.0.1_kindlehf.kpkg"
        archive = output_a / name
        assert hashlib.sha256(archive.read_bytes()).digest() == hashlib.sha256((output_b / name).read_bytes()).digest()
        with tarfile.open(archive) as package:
            members = package.getmembers()
            expected = {
                "manifest.json", "mercury.png", "install.sh", "verify.sh", "launch.sh",
                "uninstall.sh", "layout.sh", "peer-kindle-ble-helper", "peer-demo-kindle",
                "peer-demo-kindle-ui", "mercury-kfx", "mercury-jxr", "ks-share",
                "LICENSE.jxrlib", "LICENSE.musl", "LICENSE.zig",
            }
            assert len(members) == len(expected) and set(package.getnames()) == expected
            assert all(member.isfile() and "/" not in member.name and member.mtime == 0 for member in members)
            assert json.load(package.extractfile("manifest.json"))["supported_platforms"] == ["kindlehf"]
            package.extractall(source, filter="data")
    else:
        for name in ("install.sh", "launch.sh", "uninstall.sh", "verify.sh", "layout.sh", "mercury.png"):
            shutil.copy(HERE / name, source / name)
        for name in ("peer-kindle-ble-helper", "ks-share", "mercury-kfx", "mercury-jxr", "LICENSE.jxrlib", "LICENSE.musl", "LICENSE.zig"):
            (source / name).write_bytes(b"test payload")
    pdata = root / "pdata"
    docs = root / "mnt" / "us" / "documents"
    docs.mkdir(parents=True)
    pdata.mkdir()
    for path in source.glob("*.sh"):
        script = path.read_text().replace("/pdata", str(pdata)).replace("/mnt/us/documents", str(docs))
        script = script.replace("/tmp/ks-share-", str(root / "ks-share-"))
        # The offline WSL host stores its standard commands in the Nix profile.
        script = script.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin", 'export PATH="$PATH"')
        path.write_text(script)
    mock = root / "mock.c"
    mock.write_text(MOCK)
    expect([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", str(mock), "-o", str(source / "peer-demo-kindle-ui")])

    shutil.copy(source / "peer-demo-kindle-ui", source / "peer-demo-kindle")
    environment={**os.environ, "KINDLE_TEST_UI_LOG": str(root / "ui.log"),
                 "KINDLE_TEST_STATE": str(pdata / "peer-transfer-demo")}

    def hook(name, success=True):
        return expect(["sh", str(source / name)], success, env=environment)

    app = pdata / ".peer-transfer-demo"
    private = pdata / "peer-transfer-demo" / "runtime"
    library = docs / "Mercury.sh"
    old_library=docs / "近传.sh"
    app.symlink_to(docs, target_is_directory=True)
    hook("install.sh", False)
    app.unlink()
    library.write_text("unrelated user launcher\n")
    hook("install.sh", False)
    assert library.read_text() == "unrelated user launcher\n"
    library.unlink()
    hook("install.sh")
    # Upgrade from the two-package Mercury release with its button running.
    legacy = pdata / ".ks-share"
    legacy.mkdir()
    (legacy / ".owner").write_text("ks-share/kindlehf\n")
    legacy_entry = docs / "近传悬浮.sh"
    legacy_entry.write_text(f"#!/bin/sh\n# Name: Mercury 悬浮\n# DontUseFBInk\nexec {legacy}/launch.sh\n")
    old_button = legacy / "ks-share"
    shutil.copy(source / "peer-demo-kindle-ui", old_button)
    (app / "ks-share").unlink()
    old_log = root / "old-button.log"
    old_pid = root / f"ks-share-{legacy.stat().st_ino}.pid"
    proc = subprocess.Popen([str(old_button)], env={**environment, "KINDLE_TEST_UI_LOG":str(old_log)})
    try:
        wait_text(old_log, "opened")
        old_pid.write_text(f"{proc.pid}\n")
        hook("install.sh")
        assert proc.wait(timeout=5) == 0
        assert old_button.exists() and not legacy_entry.exists()
        assert (app / "ks-share").stat().st_mode & 0o777 == 0o755
        assert len(list(docs.glob("*.sh"))) == 1 and library.exists()
        hook("verify.sh")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
    old_pid.unlink()
    legacy_entry.write_text("unrelated user launcher\n")
    hook("install.sh")
    assert legacy_entry.read_text() == "unrelated user launcher\n"
    legacy_entry.unlink()
    before = set(pdata.glob(".peer-transfer-demo.previous.*"))
    assert len(before) == 1 and not (next(iter(before)) / "ks-share").exists()
    # Model a previous package and its original library entry.
    for name in ("ks-share", "mercury-kfx", "mercury.png", "mercury-jxr", "LICENSE.jxrlib", "LICENSE.musl", "LICENSE.zig"):
        (app / name).unlink()
    (app / "peer-kindle-ble-helper").write_bytes(b"previous executable")
    old_library.write_text(library.read_text().replace("# Name: Mercury","# Name: 近传"))
    library.unlink()
    hook("install.sh")
    backup=list(set(pdata.glob(".peer-transfer-demo.previous.*")) - before)
    assert len(backup)==1 and (backup[0]/"peer-kindle-ble-helper").read_bytes()==b"previous executable"
    assert not old_library.exists()
    hook("install.sh")
    hook("verify.sh")
    assert "# Name: Mercury\n# DontUseFBInk" in library.read_text()
    assert private.stat().st_mode & 0o777 == 0o700
    (private / "pins").write_text("example state")
    book = docs / "PeerDemo" / "saved.pdf"
    book.parent.mkdir()
    book.touch()
    process = subprocess.Popen(["sh", str(source / "launch.sh")], env=environment)
    log = root / "ui.log"
    try:
        wait_text(log, "opened")
        wait_text(log, "service-start")
        service_record=pdata / "peer-transfer-demo" / "service.pid"
        first_service=service_record.read_text()
        hook("launch.sh")
        wait_text(log, "raised")
        assert log.read_text().count("opened") == 1
        hook("install.sh")
        assert process.poll() is None and service_record.read_text()==first_service
        process.terminate()
        assert process.wait(timeout=5)==0
        assert service_record.read_text()==first_service
        assert "service-stop" not in log.read_text()
        process=subprocess.Popen(["sh",str(source/"launch.sh")],env=environment)
        for _ in range(100):
            if log.read_text().count("opened")==2: break
            time.sleep(0.02)
        assert log.read_text().count("opened")==2
        assert log.read_text().count("service-start")==1
        # A changed executable package stops only its verified UI and service,
        # while retaining the prior version and existing state.
        (source / "peer-kindle-ble-helper").write_bytes(b"updated helper")
        hook("install.sh")
        assert process.wait(timeout=5)==0
        wait_text(log,"service-stop")
        assert not service_record.exists()
        assert len(list(pdata.glob(".peer-transfer-demo.previous.*")))==3
        assert (private / "pins").read_text()=="example state"
        process=subprocess.Popen(["sh",str(source/"launch.sh")],env=environment)
        for _ in range(100):
            if log.read_text().count("opened")==3: break
            time.sleep(0.02)
        assert log.read_text().count("opened")==3
        assert log.read_text().count("service-start")==2
        hook("uninstall.sh")
        wait_text(log,"service-stop")
        assert not service_record.exists()
        wait_text(log, "closed")
        assert process.wait(timeout=5) == 0
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
    assert not app.exists() and not library.exists() and old_button.exists()
    assert (private / "pins").read_text() == "example state" and book.exists()
    hook("install.sh")
    hook("verify.sh")
    unrelated = app / "user-file"
    unrelated.touch()
    hook("uninstall.sh", False)
    assert unrelated.exists() and (app / "peer-demo-kindle").exists()
    unrelated.unlink()
    hook("uninstall.sh")
    if stage is not None: print("Reproducible KPM archive passed.")
    print("Single KPM, running standalone overlay migration, stock shortcut ownership, legacy upgrade, independent service, repeated UI launch, shutdown, uninstall and reinstall passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path, nargs="?")
    options=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="peer-demo-kpm-") as directory:
        test(options.stage.resolve() if options.stage else None, Path(directory))
