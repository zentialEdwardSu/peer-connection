"""Run the Kindle group daemon with a heartbeat on its original SSH connection."""
import argparse
import getpass
import ipaddress
from pathlib import Path
import queue
import subprocess
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ssh_host", help="known SSH host or user@address on the original WLAN")
    parser.add_argument("group_owner", type=ipaddress.IPv4Address)
    parser.add_argument("--group-mhz", type=int, help="require a specific group frequency (default: discover automatically)")
    parser.add_argument("--handoff", type=Path, help="private two-line group.wifi from the owner")
    args = parser.parse_args()
    if args.handoff:
        credentials = args.handoff.read_bytes().splitlines()
    else:
        credentials = [input("Group SSID: ").encode(), getpass.getpass("Group password: ").encode()]
    if len(credentials) != 2 or any(not line or len(line) > limit for line, limit in zip(credentials, (32, 63))):
        parser.error("expected a two-line group handoff")
    frequency = "auto" if args.group_mhz is None else str(args.group_mhz)
    command = f"/pdata/.peer-connection-package/peer-connectiond kindle-group {args.group_owner} {frequency} --heartbeat"
    with subprocess.Popen(
        ["ssh", "-T", "-o", "StrictHostKeyChecking=yes", "--", args.ssh_host, command],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
    ) as ssh:
        replies = queue.Queue()

        def receive():
            for line in ssh.stdout:
                if line.rstrip() == b"beat":
                    replies.put(True)
            replies.put(False)

        threading.Thread(target=receive, daemon=True).start()
        try:
            ssh.stdin.write(b"\n".join(credentials) + b"\n")
            del credentials
            first = True
            while True:
                ssh.stdin.write(b"beat\n")
                if not replies.get(timeout=90 if first else 3):
                    return ssh.wait(timeout=5)
                if first:
                    print("Original SSH heartbeat active. Ctrl-C releases the group.", flush=True)
                    first = False
                time.sleep(1)
        except queue.Empty:
            raise SystemExit("Original SSH heartbeat timed out. Group run stopped.")
        except KeyboardInterrupt:
            return 0
        except BrokenPipeError:
            return 1
        finally:
            ssh.stdin.close()
            try:
                ssh.wait(timeout=8)
            except subprocess.TimeoutExpired:
                ssh.kill()


if __name__ == "__main__":
    raise SystemExit(main())
