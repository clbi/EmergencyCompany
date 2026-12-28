#!/usr/bin/env python3
"""Installs Ubuntu over the network on an empty virtual computer (ADR 0048).

Runs our real services (DHCP, the network installation and client management)
on a bridge, the way they run on the router host, and boots a QEMU computer with
an empty disk from the network with UEFI:

    PXE -> iPXE over TFTP -> Ubuntu's kernel over HTTP -> the live system over SMB
    -> the answer file -> installation -> reboot from disk -> install.sh

The test is done when the computer has checked in with client management as
PC-0001. Needs root, qemu-system-x86, ovmf, ipxe, samba, dnsmasq-base, 7zip,
openssl and Go, and about 25 GB of disk.

    sudo -E python3 image/e2e/ubuntu_netboot.py ubuntu-26.04.1-desktop-amd64.iso

The ISO can also be a directory where it is already unpacked. The logs are in
EC_E2E_DIR (/tmp/ec-ubuntu).
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
W = os.environ.get("EC_E2E_DIR", "/tmp/ec-ubuntu")
KVM = os.access("/dev/kvm", os.W_OK)
MINUTES = 45 if KVM else 300
BRIDGE, TAP = "ec-ubu", "ec-ubu0"
ROUTER, DEPLOY, CLIENTS = "10.20.0.1", "10.20.0.16", "10.20.0.18"
HOST = "klient.exempel.se"
MAC = "52:54:00:20:00:51"
NAT = ["POSTROUTING", "-s", "10.20.0.0/24", "!", "-o", BRIDGE, "-j", "MASQUERADE"]
FORWARD = [["FORWARD", "-i", BRIDGE, "-j", "ACCEPT"], ["FORWARD", "-o", BRIDGE, "-j", "ACCEPT"]]

procs = []


def sh(*args, check=True, **kw):
    return subprocess.run(args, check=check, text=True, **kw)


def quiet(*args):
    return subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def log(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def start(name, args, env=None):
    f = open(f"{W}/{name}.log", "w")
    p = subprocess.Popen(args, stdout=f, stderr=subprocess.STDOUT, env={**os.environ, **(env or {})})
    procs.append((name, p))
    return p


def service(name, config, files=None):
    """Starts one of our services with its configuration, as the host agent does."""
    conf, data = f"{W}/{name}/etc", f"{W}/{name}/data"
    os.makedirs(conf)
    os.makedirs(data)
    for f, content in {"config.json": json.dumps(config), **(files or {})}.items():
        with open(f"{conf}/{f}", "w") as fh:
            fh.write(content)
    start(name, [f"{W}/ec-svc", name], {"EC_CONFIG_DIR": conf, "EC_DATA_DIR": data})


def read(path):
    with open(path) as f:
        return f.read()


def certificates():
    d = f"{W}/pki"
    os.makedirs(d)
    ssl = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
    sh(*ssl, "-subj", "/CN=Exempel CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
       "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt", stderr=subprocess.DEVNULL)
    sh(*ssl, "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}", "-addext", "basicConstraints=critical,CA:FALSE",
       "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key", "-keyout", f"{d}/tls.key", "-out", f"{d}/tls.crt", stderr=subprocess.DEVNULL)
    return {f: read(f"{d}/{f}") for f in ("ca.crt", "tls.crt", "tls.key")}


def screenshot(name):
    """Saves the computer's screen as name.png."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(f"{W}/monitor.sock")
            s.recv(4096)
            s.sendall(f"screendump {W}/{name}.png -f png\n".encode())
            time.sleep(1)
    except OSError as e:
        log(f"no screenshot: {e}")


def cleanup():
    for _, p in reversed(procs):
        if p.poll() is None:
            p.terminate()
    for _, p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    quiet("ip", "link", "del", TAP)
    quiet("ip", "link", "del", BRIDGE)
    quiet("iptables", "-t", "nat", "-D", *NAT)
    for r in FORWARD:
        quiet("iptables", "-D", *r)


def main():
    if len(sys.argv) != 2 or os.geteuid() != 0:
        sys.exit(__doc__)
    cleanup()
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)

    log("building the services and the client agent")
    env = {**os.environ, "CGO_ENABLED": "0"}
    sh("go", "build", "-o", f"{W}/ec-svc", "./cmd/ec-svc", cwd=ROOT, env=env)
    sh("go", "build", "-o", f"{W}/klienter/ec-klient-linux-amd64", "./cmd/ec-klient", cwd=ROOT, env=env)

    media = os.path.abspath(sys.argv[1])
    if not os.path.isdir(media):
        log("unpacking the ISO")
        sh("7z", "x", "-y", f"-o{W}/ubuntu", media, stdout=subprocess.DEVNULL)
        media = f"{W}/ubuntu"

    sh("ip", "link", "add", BRIDGE, "type", "bridge")
    for ip in (ROUTER, DEPLOY, CLIENTS):
        sh("ip", "addr", "add", f"{ip}/24", "dev", BRIDGE)
    sh("ip", "tuntap", "add", TAP, "mode", "tap")
    sh("ip", "link", "set", TAP, "master", BRIDGE, "up")
    sh("ip", "link", "set", BRIDGE, "up")
    quiet("sysctl", "-qw", "net.ipv4.ip_forward=1")
    quiet("iptables", "-t", "nat", "-A", *NAT)
    for r in FORWARD:
        quiet("iptables", "-I", *r)

    pki = certificates()
    start("dns", ["dnsmasq", "--keep-in-foreground", "--log-facility=-", "--conf-file=/dev/null", "--bind-interfaces",
                  f"--listen-address={ROUTER}", f"--address=/{HOST}/{CLIENTS}"])
    service("dhcp", {"interface": BRIDGE, "serverIP": ROUTER, "subnet": "10.20.0.0/24", "rangeStart": "10.20.0.100",
                     "rangeEnd": "10.20.0.120", "router": ROUTER, "dns": [ROUTER], "domain": "exempel.se",
                     "netBoot": {"server": DEPLOY, "ipxeScript": f"http://{DEPLOY}/boot.ipxe"}})
    service("windeploy", {"ip": DEPLOY, "ipxeDir": "/usr/lib/ipxe", "ubuntuDir": media, "unattend": {},
                          "ubuntu": {"clientsURL": f"https://{HOST}", "companyCA": pki["ca.crt"]}},
            {"share-password": "Dela_losen-1", "ubuntu-password": "Admin-losen-1"})
    service("klient", {"url": f"https://{HOST}", "ip": CLIENTS, "token": "token-1", "unixDir": f"{W}/klienter",
                       "policy": {"updates": {"automatic": True, "hour": 3}}},
            {"tls.crt": pki["tls.crt"], "tls.key": pki["tls.key"], "foretags-ca.crt": pki["ca.crt"], "admin-ca.crt": pki["ca.crt"]})

    sh("qemu-img", "create", "-q", "-f", "qcow2", f"{W}/disk.qcow2", "40G")
    shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", f"{W}/vars.fd")
    # The empty disk is first, as on a computer that boots from the network once
    # and from its disk after that.
    start("qemu", ["qemu-system-x86_64", "-machine", "q35", "-m", "6144", "-smp", "4", "-display", "none",
                   *(["-accel", "kvm", "-cpu", "host"] if KVM else ["-accel", "tcg,thread=multi", "-cpu", "max"]),
                   "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                   "-drive", f"if=pflash,format=raw,file={W}/vars.fd",
                   "-drive", f"file={W}/disk.qcow2,if=none,id=disk,discard=unmap,cache=unsafe",
                   "-device", "virtio-blk-pci,drive=disk,bootindex=1",
                   "-netdev", f"tap,id=lan,ifname={TAP},script=no,downscript=no",
                   "-device", f"virtio-net-pci,netdev=lan,mac={MAC},bootindex=2",
                   "-device", "virtio-rng-pci", "-vga", "std",
                   "-serial", f"file:{W}/serial.log", "-monitor", f"unix:{W}/monitor.sock,server,nowait"])

    seen = {}
    marks = [("iPXE fetched", "windeploy", "iPXE fetched over TFTP"),
             ("the iPXE script fetched", "windeploy", "computer booting via the network"),
             ("Ubuntu's installer has the answer file", "windeploy", "answer file for Ubuntu handed out")]
    begin = shot = time.time()
    while time.time() - begin < MINUTES * 60:
        for what, name, text in marks:
            if what not in seen and text in read(f"{W}/{name}.log"):
                seen[what] = True
                log(what)
        for name, p in procs:
            if p.poll() is not None:
                sys.exit(f"{name} stopped:\n" + read(f"{W}/{name}.log")[-3000:])
        store = f"{W}/klient/data/klienter.json"
        if os.path.exists(store) and "PC-0001" in read(store):
            log(f"PC-0001 has checked in with client management after {int(time.time() - begin) // 60} min")
            print(read(store))
            return
        if time.time() - shot > 120:
            shot = time.time()
            screenshot(f"screen-{int(shot - begin) // 60:03d}")
        time.sleep(5)
    sys.exit(f"the computer had not checked in after {MINUTES} minutes; got as far as: {', '.join(seen) or 'nothing'}")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))  # so that cleanup runs
    try:
        main()
    finally:
        cleanup()
