"""Exercise the shipped supervisor against a simulated Scribe, without a radio."""
import fcntl
import os
from contextlib import suppress
from pathlib import Path
import select
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


class KindleGroupTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        script = (Path(__file__).parents[1] / "src/group.sh").read_text()
        for prefix in ("/sys/", "/etc/", "/var/run/"):
            script = script.replace(prefix, str(self.root) + prefix)
        script = script.replace("remaining=180", "remaining=12").replace("remaining=60", "remaining=8")
        script = script.replace('"$remaining" -le 164', '"$remaining" -le 8')
        self.script = self.file("group.sh", script)
        self.file("sys/module/wlan_drv_gen4m/srcversion", "533BB7E5866E52F63B9ACCB")
        self.file("sys/module/wmt_chrdev_wifi/srcversion", "ED7CC50C45AD8ACC036F7E3")
        self.file("etc/version.txt", "com.lab126.eink.pisco.os")
        self.file("etc/prettyversion.txt", "Kindle 5.20.3")
        self.file("sys/class/net/wlan0/ifindex", "18")
        self.file("sys/class/net/wlan0/phy80211/index", "2")
        self.file("uplink", "5200")
        self.file("group-frequency", "5200")
        self.file("sys/class/net/wlan0/carrier", "1")
        (self.root / "var/run").mkdir(parents=True)
        self.stub("iw", """
if [ "$1" = event ]; then echo "$$" > "$MOCK/event-pid"; exec sleep 30; fi
if [ "$#" = 1 ]; then echo 'Interface wlan0'; exit; fi
if [ "$*" = 'phy phy2 info' ]; then
    printf '%s\n' '* 2437 MHz [6] (20.0 dBm)' '* 5200 MHz [40] (20.0 dBm)' \
      '* 5260 MHz [52] (no IR, radar detection)' '* 5745 MHz [149] (0.0 dBm) (no IR)' \
      '* 5825 MHz [165] (0.0 dBm) (no IR)' '* 5180 MHz [36] (passive scan)' '* 2484 MHz [14] (disabled)'
    exit
fi
if [ "$3" = scan ]; then echo "$*" >> "$MOCK/scans"; exit; fi
if [ "$2" = wlan0 ] && [ -e "$MOCK/offline" ]; then
    if [ -e "$MOCK/unknown" ]; then exit 1; fi
    echo 'Not connected.'; exit
fi
echo 'Connected to 02:00:00:00:00:01'
echo ' SSID: test'
if [ "$2" = wlan0 ]; then echo " freq: $(cat "$MOCK/uplink")"
else echo " freq: $(cat "$MOCK/group-frequency")"; fi
""")
        self.stub("iwpriv", """
echo "$*" >> "$MOCK/radio"
p="$MOCK/sys/class/net/p2p0"
if [ "$3" = 1 ]; then
    mkdir -p "$p/statistics" "$p/phy80211"; echo 2 > "$p/phy80211/index"; echo 22 > "$p/ifindex"; echo 0 > "$p/statistics/rx_bytes"
else rm "$p/ifindex" "$p/statistics/rx_bytes" "$p/phy80211/index"; rmdir "$p/statistics" "$p/phy80211" "$p"; fi
""")
        self.stub("ip", """
echo "$*" >> "$MOCK/ip.log"
case "$*" in
  '-4 route get 192.168.49.1 from 192.168.49.25')
    test -e "$MOCK/route" && echo "192.168.49.1 dev p2p0 src 192.168.49.25";;
  '-4 route get '*) test ! -e "$MOCK/offline" || exit 2; echo "$4 via 10.0.0.1 dev wlan0";;
  '-4 route show table all match '*)
    if [ -e "$MOCK/overlap" ]; then echo '192.168.49.0/24 dev wlan0'; fi;;
  '-4 route show default') if [ ! -e "$MOCK/offline" ]; then echo 'default via 10.0.0.1 dev wlan0'; fi;;
  '-4 addr show dev wlan0') if [ ! -e "$MOCK/offline" ]; then echo ' inet 10.0.0.2/24'; fi;;
  '-4 addr show dev p2p0') if [ -e "$MOCK/address" ]; then echo ' inet 192.168.49.25/32'; fi;;
  'addr add '*) touch "$MOCK/address";;
  'addr del '*) rm "$MOCK/address";;
  'route add '*) touch "$MOCK/route";;
  'route del '*) rm "$MOCK/route";;
esac
""")
        self.stub("wpa_supplicant", """exec python3 -c 'import os,signal,socket,stat,sys,time
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600
assert stat.S_IMODE(os.stat(os.path.dirname(sys.argv[1])).st_mode) == 0o700
root = os.environ["MOCK"]
if os.path.exists(root + "/ignore-supplicant-term"):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    with open(root + "/supplicant-pid", "w") as pid:
        pid.write(str(os.getpid()))
s=socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(root+"/var/run/peer-connection-kindle-group/ctrl/p2p0")
time.sleep(30)' "$6" """)
        self.stub("usleep", "sleep 0.05")
        self.stub("wpa_cli", """
case "$5" in
  set_network) echo "$8" > "$MOCK/search"; echo OK;;
  reassociate) echo OK;;
  status)
    if [ -e "$MOCK/fail-association" ] || { [ -e "$MOCK/discover" ] && [ ! -e "$MOCK/search" ]; }; then echo wpa_state=SCANNING
    else printf 'wpa_state=COMPLETED\\nssid=DIRECT-fixture\\n'; fi;;
esac
""")
        self.stub("udhcpc", """
if [ -e "$MOCK/dhcp-timeout" ]; then exec sleep 30; fi
ip=192.168.49.25 interface=p2p0 /bin/sh "$GROUP_DIR/dhcp.sh" bound
""")
        self.stub("daemon", 'echo "$*" > "$MOCK/started"; exec sleep 30')

    def file(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def stub(self, name, body):
        self.file("bin/" + name, "#!/bin/sh\nset -eu\n" + body + "\n").chmod(0o700)

    def run_group(self, mhz, heartbeat):
        return self.launch(str(self.root / "bin/daemon"), mhz, heartbeat)

    def launch(self, mode, mhz, heartbeat, *, start_new_session=False):
        # Standalone BusyBox shells can run built-in applets (including ip)
        # instead of the test doubles at the front of PATH.
        shell = ["bash"]
        busybox = os.environ.get("PEER_TEST_BUSYBOX")
        if busybox and mode == "--preflight":
            shell = [busybox, "ash"]
            for applet in ("flock", "stat"):
                target = self.root / "bin" / applet
                if not target.exists() and subprocess.run(
                    [busybox, applet, "--help"], capture_output=True
                ).returncode == 0:
                    target.symlink_to(busybox)
        return subprocess.Popen(
            [*shell, self.script, mode, "192.168.49.1", mhz, heartbeat, "57"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=start_new_session,
            env=dict(os.environ, MOCK=str(self.root), PATH=f"{self.root}/bin:{os.environ['PATH']}"),
        )

    def offline(self):
        self.file("offline", "")
        self.file("sys/class/net/wlan0/carrier", "0")

    def test_standalone_uses_only_group_address_and_route(self):
        self.offline()
        for channel in ("auto", "5200"):
            with self.subTest(channel=channel), self.launch("--lease-only", channel, "standalone") as proc:
                self.lease_ready(proc, 5200)
                proc.stdin.write("close\n")
                proc.stdin.flush()
                self.assertEqual(proc.wait(timeout=8), 0, proc.stderr.read())
            self.assert_clean_lease()
            self.assertFalse((self.root / "scans").exists())
            (self.root / "radio").unlink()
            (self.root / "ip.log").unlink()

    def test_standalone_rejects_connected_unknown_and_overlapping_routes(self):
        for case in ("connected", "unknown", "overlap", "restricted"):
            if case != "connected":
                self.offline()
            mark = self.file(case, "")
            channel = "5260" if case == "restricted" else "5200"
            with self.subTest(case=case), self.launch("--preflight", channel, "standalone") as proc:
                proc.communicate(timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse((self.root / "radio").exists())
            mark.unlink()

    def test_initial_association_mid_lease_releases_only_secondary(self):
        self.offline()
        with self.launch("--lease-only", "5200", "standalone") as proc:
            self.lease_ready(proc, 5200)
            (self.root / "offline").unlink()
            self.file("sys/class/net/wlan0/carrier", "1")
            self.assertNotEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), "lost\n")
        self.assert_clean_lease()

    def test_rejects_cross_channel_before_enabling_role(self):
        with self.run_group("2437", "local") as proc:
            _, err = proc.communicate(timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("requires a heartbeat", err)
        self.assertFalse((self.root / "radio").exists())

    def test_restricted_and_absent_channels_do_not_touch_radio(self):
        for mhz in ("2484", "5180", "5260", "5765"):
            with self.subTest(mhz=mhz), self.launch("--preflight", mhz, "heartbeat") as proc:
                _, err = proc.communicate(timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("unavailable or restricted", err)
                self.assertFalse((self.root / "radio").exists())

    def test_non_dfs_no_ir_channel_allows_preflight_and_station_lease(self):
        with self.launch("--preflight", "5745", "heartbeat") as proc:
            _, err = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, err)
        self.assertFalse((self.root / "radio").exists())

        self.file("group-frequency", "5745")
        with self.launch("--lease-only", "5745", "heartbeat") as proc:
            self.lease_ready(proc, 5745)
            proc.stdin.write("close\n")
            proc.stdin.flush()
            self.assertEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), "lost\n")
        self.assert_clean_lease()

    def test_same_channel_handoff_and_cleanup_on_ssh_eof(self):
        self.exercise_handoff("same")
        self.assertFalse((self.root / "scans").exists())

    def test_cross_band_worker_uses_only_selected_frequency(self):
        self.file("group-frequency", "2437")
        self.exercise_handoff("2437")
        self.assertEqual(set((self.root / "scans").read_text().splitlines()),
                         {"dev p2p0 scan freq 2437 passive"})

    def test_auto_prefers_uplink_without_broadening(self):
        self.exercise_handoff("auto")
        self.assertFalse((self.root / "search").exists())
        self.assertFalse((self.root / "scans").exists())

    def test_auto_finds_owner_on_another_eligible_channel(self):
        self.file("discover", "")
        self.file("group-frequency", "2437")
        self.exercise_handoff("auto")
        self.assertEqual((self.root / "search").read_text().split(), ["2437", "5200", "5745", "5825"])
        self.assertEqual(set((self.root / "scans").read_text().splitlines()),
                         {"dev p2p0 scan freq 2437 passive"})

    def test_progressing_group_traffic_suppresses_extra_scans(self):
        self.file("group-frequency", "2437")
        self.stub("cat", """
case "${1-}" in
  */statistics/rx_bytes)
    n=$(REAL_CAT "$1"); n=$((n+1)); echo "$n" > "$1"; echo "$n";;
  *) exec REAL_CAT "$@";;
esac
""".replace("REAL_CAT", '"' + shutil.which("cat") + '"'))
        self.exercise_handoff("2437")
        self.assertEqual((self.root / "scans").read_text().splitlines(),
                         ["dev p2p0 scan freq 2437 passive"])

    def exercise_handoff(self, mhz):
        with self.run_group(mhz, "heartbeat") as proc:
            try:
                proc.stdin.write("DIRECT-fixture\ntest-password\n")
                for _ in range(40):
                    if proc.poll() is not None:
                        self.fail(proc.stderr.read())
                    proc.stdin.write("beat\n")
                    proc.stdin.flush()
                    reply = proc.stdout.readline()
                    if not reply:
                        self.fail(proc.stderr.read())
                    self.assertEqual(reply, "beat\n")
                    if (self.root / "started").exists():
                        break
                    time.sleep(0.25)
                self.assertEqual((self.root / "started").read_text().strip(),
                                 "--profile kindle --interface 192.168.49.25")
            finally:
                with suppress(BrokenPipeError):
                    proc.stdin.close()
                proc.wait(timeout=8)
            self.assertNotEqual(proc.returncode, 0)
        self.assertEqual((self.root / "radio").read_text().splitlines(),
                         ["wlan0 set_p2p_mode 1 0", "wlan0 set_p2p_mode 0 0"])
        log = (self.root / "ip.log").read_text()
        for action in ("add", "del"):
            self.assertIn(f"route {action} 192.168.49.1/32 dev p2p0 src 192.168.49.25", log)
            self.assertIn(f"addr {action} 192.168.49.25/32 dev p2p0", log)
        self.assertFalse((self.root / "var/run/peer-connection-kindle-group").exists())

    def test_stalled_ssh_stops_even_with_unchanged_station(self):
        with self.run_group("same", "heartbeat") as proc:
            proc.stdin.write("DIRECT-fixture\ntest-password\nbeat\n")
            proc.stdin.flush()
            self.assertEqual(proc.stdout.readline(), "beat\n")
            self.assertNotEqual(proc.wait(timeout=8), 0)
        self.assertFalse((self.root / "var/run/peer-connection-kindle-group").exists())
        self.assertEqual((self.root / "radio").read_text().splitlines()[-1],
                         "wlan0 set_p2p_mode 0 0")

    def lease_ready(self, proc, frequency):
        proc.stdin.write("DIRECT-fixture\n" + "f" * 64 + "\nbeat\n")
        proc.stdin.flush()
        self.assertTrue(select.select([proc.stdout], [], [], 6)[0])
        self.assertEqual(proc.stdout.readline().split(), ["ready", "57", "18", "22",
                                                         "192.168.49.25", str(frequency)])
        self.assertFalse((self.root / "started").exists())
        self.assertFalse((self.root / "var/run/peer-connection-kindle-group/conf").exists())

    def assert_clean_lease(self):
        self.assertFalse((self.root / "sys/class/net/p2p0").exists())
        self.assertFalse((self.root / "var/run/peer-connection-kindle-group").exists())
        self.assertFalse((self.root / "address").exists())
        self.assertFalse((self.root / "route").exists())
        commands = (self.root / "ip.log").read_text().splitlines()
        for line in commands:
            if " add " in line or " del " in line:
                self.assertIn("/32 dev p2p0", line)
            self.assertNotIn("replace", line)

    def test_recovery_locks_directory_before_inspecting_lease(self):
        directory = self.root / "var/run/peer-connection-kindle-group"
        directory.mkdir(mode=0o700)
        (directory / "lease").write_text("partial")
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.launch("--preflight", "same", "local") as proc:
                _, err = proc.communicate(timeout=4)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("group recovery in progress", err)
            self.assertEqual((directory / "lease").read_text(), "partial")
        finally:
            os.close(fd)

    def test_recover_initial_and_creating_windows_with_reused_pid(self):
        directory = self.root / "var/run/peer-connection-kindle-group"
        directory.mkdir(mode=0o700)
        (directory / "lease.tmp").write_text("partial")
        with self.launch("--preflight", "same", "local") as proc:
            self.assertEqual(proc.wait(timeout=4), 0, proc.stderr.read())
        self.assertFalse(directory.exists())

        directory.mkdir(mode=0o700)
        (directory / "lease").write_text(f"{os.getpid()} 18 2 192.168.49.1 0 - 1 creating\n")
        self.file("sys/class/net/p2p0/ifindex", "22")
        self.file("sys/class/net/p2p0/phy80211/index", "3")
        self.file("sys/class/net/p2p0/statistics/rx_bytes", "0")
        with self.launch("--preflight", "same", "local") as proc:
            self.assertNotEqual(proc.wait(timeout=4), 0)
        self.assertFalse((self.root / "radio").exists())
        self.file("sys/class/net/p2p0/phy80211/index", "2")
        with self.launch("--preflight", "same", "local") as proc:
            self.assertEqual(proc.wait(timeout=4), 0, proc.stderr.read())
        self.assert_clean_lease()

    def test_crash_recovery_respects_active_and_foreign_interfaces(self):
        with self.launch("--lease-only", "same", "local", start_new_session=True) as proc:
            try:
                self.lease_ready(proc, 5200)
                with self.launch("--preflight", "same", "local") as check:
                    self.assertNotEqual(check.wait(timeout=4), 0)
                self.assertIsNone(proc.poll())
            finally:
                proc.kill()
                proc.wait(timeout=3)
        self.file("sys/class/net/p2p0/ifindex", "23")
        with self.launch("--preflight", "same", "local") as check:
            self.assertNotEqual(check.wait(timeout=4), 0)
        self.assertTrue((self.root / "address").exists())
        self.file("sys/class/net/p2p0/ifindex", "22")
        with self.launch("--preflight", "same", "local") as check:
            self.assertEqual(check.wait(timeout=6), 0, check.stderr.read())
        self.assert_clean_lease()

    def test_lease_only_same_channel_does_not_start_a_daemon(self):
        with self.launch("--lease-only", "same", "local") as proc:
            try:
                self.lease_ready(proc, 5200)
                proc.stdin.write("close\n")
                proc.stdin.flush()
                self.assertEqual(proc.wait(timeout=8), 0)
                self.assertEqual(proc.stdout.read(), "lost\n")
            finally:
                proc.stdin.close()
        self.assert_clean_lease()
        self.assertFalse((self.root / "scans").exists())

    def test_lease_close_reaps_fifo_writer_and_term_resistant_supplicant(self):
        self.file("ignore-supplicant-term", "")
        with self.launch("--lease-only", "same", "local", start_new_session=True) as proc:
            try:
                self.lease_ready(proc, 5200)
                children = [Path("/proc") / (self.root / name).read_text().strip()
                            for name in ("event-pid", "supplicant-pid")]
                self.assertTrue(all(child.exists() for child in children))
                proc.stdin.write("close\n")
                proc.stdin.flush()
                self.assertEqual(proc.wait(timeout=3), 0)
                self.assertTrue(all(not child.exists() for child in children))
                self.assertEqual(proc.stdout.read(), "lost\n")
            except BaseException:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                raise
        self.assert_clean_lease()

    def test_cross_channel_lease_cleans_up_on_parent_pipe_eof(self):
        self.file("group-frequency", "2437")
        with self.launch("--lease-only", "2437", "heartbeat") as proc:
            self.lease_ready(proc, 2437)
            time.sleep(0.2)
            proc.stdin.close()
            self.assertNotEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), "lost\n")
        self.assert_clean_lease()
        self.assertIn("dev p2p0 scan freq 2437 passive", (self.root / "scans").read_text())

    def test_lease_watch_exits_safely_when_original_wlan_changes(self):
        with self.launch("--lease-only", "same", "local") as proc:
            self.lease_ready(proc, 5200)
            self.file("uplink", "5220")
            self.assertNotEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), "lost\n")
            self.assertIn("original WLAN changed", proc.stderr.read())
        self.assert_clean_lease()
        self.assertEqual((self.root / "uplink").read_text(), "5220")

    def test_association_failure_and_dhcp_timeout_release_only_owned_resources(self):
        for fault, reason in [("fail-association", "group unavailable"),
                              ("dhcp-timeout", "group DHCP unavailable")]:
            with self.subTest(fault=fault), self.launch("--lease-only", "same", "local") as proc:
                signal = self.file(fault, "")
                proc.stdin.write("DIRECT-fixture\ntest-password\nbeat\n")
                proc.stdin.flush()
                self.assertNotEqual(proc.wait(timeout=8), 0)
                self.assertEqual(proc.stdout.read(), "")
                self.assertIn(reason, proc.stderr.read())
                self.assert_clean_lease()
                signal.unlink()

    def test_lease_rejects_a_foreign_group_and_existing_route(self):
        for fault in ["overlap", "sys/class/net/p2p0/ifindex"]:
            with self.subTest(fault=fault), self.launch("--lease-only", "same", "local") as proc:
                marker = self.file(fault, "45")
                _, failure = proc.communicate(timeout=6)
                self.assertNotEqual(proc.returncode, 0)
                self.assertRegex(failure, "existing local route|already in use")
                self.assertFalse((self.root / "radio").exists())
                self.assertEqual(marker.read_text(), "45")
                marker.unlink()
                if fault.startswith("sys/"):
                    marker.parent.rmdir()


if __name__ == "__main__":
    unittest.main()
