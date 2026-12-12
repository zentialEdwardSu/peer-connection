"""Exercise the shipped supervisor against a simulated Scribe, without a radio."""
import os
from contextlib import suppress
from pathlib import Path
import shutil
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
if [ "$1" = event ]; then exec sleep 30; fi
if [ "$#" = 1 ]; then echo 'Interface wlan0'; exit; fi
if [ "$*" = 'phy phy2 info' ]; then
    printf '%s\n' '* 2437 MHz [6] (20.0 dBm)' '* 5200 MHz [40] (20.0 dBm)' \
      '* 5260 MHz [52] (radar detection)' '* 5765 MHz [153] (no IR)' '* 2484 MHz [14] (disabled)'
    exit
fi
if [ "$3" = scan ]; then echo "$*" >> "$MOCK/scans"; exit; fi
echo 'Connected to 02:00:00:00:00:01'
echo ' SSID: test'
if [ "$2" = wlan0 ]; then echo " freq: $(cat "$MOCK/uplink")"
else echo " freq: $(cat "$MOCK/group-frequency")"; fi
""")
        self.stub("iwpriv", """
echo "$*" >> "$MOCK/radio"
p="$MOCK/sys/class/net/p2p0"
if [ "$3" = 1 ]; then
    mkdir -p "$p/statistics"; echo 22 > "$p/ifindex"; echo 0 > "$p/statistics/rx_bytes"
else rm "$p/ifindex" "$p/statistics/rx_bytes"; rmdir "$p/statistics" "$p"; fi
""")
        self.stub("ip", """
echo "$*" >> "$MOCK/ip.log"
case "$*" in
  '-4 route get '*) echo "$4 via 10.0.0.1 dev wlan0";;
  '-4 route show default') echo 'default via 10.0.0.1 dev wlan0';;
  '-4 addr show dev wlan0') echo ' inet 10.0.0.2/24';;
esac
""")
        self.stub("wpa_supplicant", """exec python3 -c 'import os,socket,time
s=socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(os.environ["MOCK"]+"/var/run/peer-connection-kindle-group/ctrl/p2p0")
time.sleep(30)'""")
        self.stub("usleep", "sleep 0.05")
        self.stub("wpa_cli", """
case "$5" in
  set_network) echo "$8" > "$MOCK/search"; echo OK;;
  reassociate) echo OK;;
  status)
    if [ -e "$MOCK/discover" ] && [ ! -e "$MOCK/search" ]; then echo wpa_state=SCANNING
    else printf 'wpa_state=COMPLETED\\nssid=DIRECT-fixture\\n'; fi;;
esac
""")
        self.stub("udhcpc", """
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
        shell = [shutil.which("busybox"), "sh"] if shutil.which("busybox") else ["bash"]
        return subprocess.Popen(
            [*shell, self.script, self.root / "bin/daemon", "192.168.49.1", mhz, heartbeat],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=dict(os.environ, MOCK=str(self.root), PATH=f"{self.root}/bin:{os.environ['PATH']}"),
        )

    def test_rejects_cross_channel_before_enabling_role(self):
        with self.run_group("2437", "local") as proc:
            _, err = proc.communicate(timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("requires a heartbeat", err)
        self.assertFalse((self.root / "radio").exists())

    def test_restricted_and_absent_channels_do_not_touch_radio(self):
        for mhz in ("2484", "5260", "5765", "5745"):
            with self.subTest(mhz=mhz), self.run_group(mhz, "heartbeat") as proc:
                _, err = proc.communicate(timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("unavailable or restricted", err)
                self.assertFalse((self.root / "radio").exists())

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
        self.assertEqual((self.root / "search").read_text().split(), ["2437", "5200"])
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


if __name__ == "__main__":
    unittest.main()
