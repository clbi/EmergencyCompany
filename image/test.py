#!/usr/bin/env python3
"""Boots the USB image in QEMU, installs it as a host on an empty disk and
checks that the installed machine starts the host agent and shows a
pairing code. Run with `make image-test` after `make image`.

With EC_TEST_ROLL=dirigent a conductor is installed instead. The test then
waits for the GUI's address and saves a screenshot of the kiosk (#17) as
out/kiosk.ppm.

Works without KVM but then takes a long time.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGE = os.path.join(ROOT, "out", "emergencycompany.raw")
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"
TIMEOUT = int(os.environ.get("EC_TEST_TIMEOUT", "1800"))
ROLE = os.environ.get("EC_TEST_ROLL", "vard")


class Console:
    def __init__(self, args, log):
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        os.set_blocking(self.p.stdout.fileno(), False)
        self.buf = ""
        self.log = log

    def expect(self, pattern, timeout=TIMEOUT):
        deadline = time.time() + timeout
        rx = re.compile(pattern, re.S)
        while time.time() < deadline:
            m = rx.search(self.buf)
            if m:
                self.buf = self.buf[m.end():]
                return m
            if self.p.poll() is not None:
                raise SystemExit(f"QEMU exited while we waited for {pattern!r}")
            chunk = self.p.stdout.read(65536)
            if chunk:
                text = chunk.decode("utf-8", "replace")
                self.log.write(text)
                self.log.flush()
                self.buf += text
            else:
                time.sleep(0.2)
        raise SystemExit(f"timeout: waited for {pattern!r}")

    def send(self, line):
        time.sleep(0.5)
        self.p.stdin.write((line + "\r").encode())
        self.p.stdin.flush()

    def stop(self):
        self.p.kill()
        self.p.wait()


def qemu(vars_file, drives, monitor="none"):
    accel = ["-accel", "kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else ["-accel", "tcg"]
    return [
        "qemu-system-x86_64", *accel, "-m", "4096", "-smp", "2", "-machine", "q35",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"if=pflash,format=raw,file={vars_file}",
        "-nic", "user,model=virtio-net-pci",
        "-display", "none", "-serial", "stdio", "-monitor", monitor,
        *drives,
    ]


def main():
    if not os.path.exists(IMAGE):
        sys.exit(f"{IMAGE} is missing, run `make image` first")
    tmp = tempfile.mkdtemp(prefix="ec-image-test-")
    vars_file = os.path.join(tmp, "vars.fd")
    shutil.copy(OVMF_VARS, vars_file)
    target = os.path.join(tmp, "target.raw")
    with open(target, "wb") as f:
        f.truncate(8 * 1024**3)
    log = open(os.path.join(tmp, "console.log"), "w")
    print(f"Konsollogg: {log.name}", flush=True)

    usb = [
        "-device", "qemu-xhci",
        "-drive", f"if=none,id=usb,format=raw,snapshot=on,file={IMAGE}",
        "-device", "usb-storage,drive=usb,removable=on",
    ]
    disk = ["-drive", f"if=virtio,format=raw,file={target}"]

    print("1. Booting from the USB stick", flush=True)
    c = Console(qemu(vars_file, usb + disk), log)
    try:
        c.expect(r"Which role should this machine have\?.*?Choose: ", )
        c.send("1" if ROLE == "dirigent" else "2")
        c.expect(r"Which disk.*?1\) /dev/vda.*?Choose: ")
        c.send("1")
        c.expect(r"Hostname \[[a-z0-9-]+\]: ")
        c.send("")
        c.expect(r"IP address\?.*?Choose: ")
        c.send("2")  # DHCP
        c.expect(r"Type YES to install: ")
        c.send("YES")
        print("2. Installerar", flush=True)
        c.expect(r"The installation is complete")
    finally:
        c.stop()

    print("3. Booting the installed machine", flush=True)
    # A new machine has no boot entries in NVRAM; the firmware must find the disk itself.
    shutil.copy(OVMF_VARS, vars_file)
    if ROLE == "dirigent":
        mon = os.path.join(tmp, "monitor.sock")
        c = Console(qemu(vars_file, disk, f"unix:{mon},server=on,wait=off"), log)
        try:
            c.expect(r"Code to sign in:\s+\d{4} \d{4}")
            print("OK: the conductor started and shows address and code", flush=True)
            # The kiosk needs a while without KVM.
            time.sleep(int(os.environ.get("EC_TEST_KIOSK_WAIT", "240")))
            shot = os.path.join(ROOT, "out", "kiosk.ppm")
            import socket
            s = socket.socket(socket.AF_UNIX)
            s.connect(mon)
            s.sendall(f"screendump {shot}\n".encode())
            time.sleep(3)
            s.close()
            print(f"Screenshot: {shot}", flush=True)
        finally:
            c.stop()
        shutil.rmtree(tmp, ignore_errors=True)
        return
    c = Console(qemu(vars_file, disk), log)
    try:
        m = c.expect(r"Enter this code in the conductor's web interface:\s+(\d{3} \d{3})")
        print(f"OK: the host started and shows the pairing code {m.group(1)}", flush=True)
    finally:
        c.stop()
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
