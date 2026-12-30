#!/usr/bin/env python3
"""Installs Ubuntu over the network on an empty virtual computer (ADR 0048).

Runs our real services (DHCP, the network installation, the directory and client
management) on a bridge, the way they run on the router host, and boots a QEMU computer with
an empty disk from the network with UEFI:

    PXE -> iPXE over TFTP -> Ubuntu's kernel over HTTP -> the live system over SMB
    -> the answer file -> installation -> reboot from disk -> install.sh

Then it checks what the users notice (ADR 0049 and 0050): Anna, who only exists in
the directory, signs in on the screen and can use sudo as a member of admins, and
the programs chosen on the Computers page are installed. A package of our own,
which client management installs like any other, runs the checks on the computer
and tells the result over HTTP. Needs root, qemu-system-x86, ovmf, ipxe, samba, dnsmasq-base, 7zip,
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
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
W = os.environ.get("EC_E2E_DIR", "/tmp/ec-ubuntu")
KVM = os.access("/dev/kvm", os.W_OK)
MINUTES = 60 if KVM else 400
BRIDGE, TAP = "ec-ubu", "ec-ubu0"
ROUTER, DEPLOY, CLIENTS = "10.20.0.1", "10.20.0.16", "10.20.0.18"
HOST, LDAP = "clients.exempel.se", "ldap.exempel.se"
MAC = "52:54:00:20:00:51"
NAT = ["POSTROUTING", "-s", "10.20.0.0/24", "!", "-o", BRIDGE, "-j", "MASQUERADE"]
FORWARD = [["FORWARD", "-i", BRIDGE, "-j", "ACCEPT"], ["FORWARD", "-o", BRIDGE, "-j", "ACCEPT"]]

# The keys are typed on the computer's Swedish keyboard, so only letters and digits.
PASSWORD = "Annaslosenord1"
APPS = ["apt:keepassxc", "snap:hello-world", "snap:kubectl"]  # kubectl is a classic snap
# The password Dator-losen-1 for the computers' account in the directory.
COMPUTERS_HASH = "$argon2id$v=19$m=1024,t=1,p=1$owRXvgHXizVUJgCieGBV0Q$OPDykDF1L0Vxl7f1Srjzyf4z5w6KjW7fRghPpMVtxHE"
CHECKS = 8099  # where the computer tells how the checks went

CHECK = f"""#!/bin/sh
say() {{ wget -q -O /dev/null --post-data="$2" "http://{ROUTER}:{CHECKS}/$1"; }}
as_anna() {{ echo "$1" | runuser -u anna -- sudo -k -S -p '' id -un 2>&1 | tail -n 1; }}
cd /
# The hardening changes the sign-in too, so the checks wait for all of it.
until id anna && [ -f /etc/sudoers.d/61-ec-directory ] && grep -q pam_mkhomedir /etc/pam.d/common-session &&
  grep -q pam_faillock /etc/pam.d/common-auth; do sleep 2; done >/dev/null 2>&1
say user "$(id anna)"
say sudo "$(as_anna {PASSWORD})"
say wrong "$(as_anna Fellosenord1)"
systemctl restart gdm
sleep 20
say screen ready
until loginctl list-sessions --no-legend | grep -w anna | grep -q seat0; do sleep 2; done
sleep 20
say desktop "$(stat -c '%U %a' /home/anna) $(pgrep -u anna -x gnome-shell >/dev/null && echo gnome-shell)"
"""

procs = []
told = {}  # what the checks on the computer said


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
    sh(*ssl, "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST},DNS:{LDAP}", "-addext", "basicConstraints=critical,CA:FALSE",
       "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key", "-keyout", f"{d}/tls.key", "-out", f"{d}/tls.crt", stderr=subprocess.DEVNULL)
    return {f: read(f"{d}/{f}") for f in ("ca.crt", "tls.crt", "tls.key")}


def monitor(*commands):
    """Gives QEMU commands."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(f"{W}/monitor.sock")
            s.recv(4096)
            for c in commands:
                s.sendall(f"{c}\n".encode())
                time.sleep(0.2)
            time.sleep(1)
    except OSError as e:
        log(f"QEMU does not answer: {e}")


def screenshot(name):
    """Saves the computer's screen as name.png."""
    monitor(f"screendump {W}/{name}.png -f png")


def type_line(text):
    monitor(*(f"sendkey {'shift-' if c.isupper() else ''}{c.lower()}" for c in text), "sendkey ret")


def sign_in(attempt):
    """Signs in as Anna on the sign-in screen, like a user does."""
    screenshot(f"signin-{attempt}-0")
    monitor("sendkey esc")
    time.sleep(3)
    type_line("anna")
    time.sleep(5)
    screenshot(f"signin-{attempt}-1")
    type_line(PASSWORD)
    time.sleep(15)
    screenshot(f"signin-{attempt}-2")


class Checks(BaseHTTPRequestHandler):
    def do_POST(self):
        text = self.rfile.read(int(self.headers["Content-Length"])).decode()
        told[self.path.strip("/")] = text
        log(f"the computer says {self.path.strip('/')}: {text}")
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_):
        pass


def check_package():
    """Builds the package that runs the checks on the computer."""
    d = f"{W}/ec-check"
    for path, mode, content in [
            ("DEBIAN/control", 0o644, "Package: ec-check\nVersion: 1\nArchitecture: all\nMaintainer: EmergencyCompany <noreply@example.com>\n"
                                      "Description: checks for the test\n"),
            ("DEBIAN/postinst", 0o755, "#!/bin/sh\nsystemctl daemon-reload\nsystemctl enable --now --no-block ec-check.service\n"),
            ("usr/sbin/ec-check", 0o755, CHECK),
            ("usr/lib/systemd/system/ec-check.service", 0o644, "[Service]\nExecStart=/usr/sbin/ec-check\n[Install]\nWantedBy=multi-user.target\n")]:
        os.makedirs(os.path.dirname(f"{d}/{path}"), exist_ok=True)
        with open(f"{d}/{path}", "w") as f:
            f.write(content)
        os.chmod(f"{d}/{path}", mode)
    os.makedirs(f"{W}/clientmgmt/data/paket")
    sh("dpkg-deb", "--root-owner-group", "--build", d, f"{W}/clientmgmt/data/paket/ec-check.deb", stdout=subprocess.DEVNULL)


def put(name, ip, port, path, body):
    """Calls a service's API the way the conductor does."""
    d = f"{W}/pki"
    sh("curl", "-fsS", "--noproxy", name, "--retry", "10", "--retry-connrefused", "--retry-delay", "1", "--resolve", f"{name}:{port}:{ip}",
       "--cacert", f"{d}/ca.crt", "--cert", f"{d}/tls.crt", "--key", f"{d}/tls.key", "-X", "PUT", "-H", "Content-Type: application/json",
       "-d", json.dumps(body), f"https://{name}:{port}{path}", stdout=subprocess.DEVNULL)


def result():
    """What is still missing, or nothing when everything works."""
    missing = []
    store = f"{W}/clientmgmt/data/klienter.json"
    clients = json.loads(read(store))["clients"] if os.path.exists(store) else None
    if not clients or clients[0]["hostname"] != "PC-0001":
        return ["the first check-in"]
    installed = {a["id"] for a in (clients[0].get("report") or {}).get("apps") or [] if a["installed"]}
    missing += [f"the program {a}" for a in APPS if a not in installed]
    for name, what, ok in [("user", "Anna's groups", lambda t: "admins" in t), ("sudo", "sudo with the password in the directory", lambda t: t == "root"),
                           ("wrong", "refusing a wrong password", lambda t: t != "root"),
                           ("desktop", "signing in on the screen", lambda t: t == "anna 750 gnome-shell")]:
        if name not in told or not ok(told[name]):
            missing.append(what)
    return missing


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
                  f"--listen-address={ROUTER}", f"--address=/{HOST}/{CLIENTS}", f"--address=/{LDAP}/{ROUTER}"])
    service("dhcp", {"interface": BRIDGE, "serverIP": ROUTER, "subnet": "10.20.0.0/24", "rangeStart": "10.20.0.100",
                     "rangeEnd": "10.20.0.120", "router": ROUTER, "dns": [ROUTER], "domain": "exempel.se",
                     "netBoot": {"server": DEPLOY, "ipxeScript": f"http://{DEPLOY}/boot.ipxe"}})
    service("windeploy", {"ip": DEPLOY, "ipxeDir": "/usr/lib/ipxe", "ubuntuDir": media, "unattend": {},
                          "ubuntu": {"clientsURL": f"https://{HOST}", "companyCA": pki["ca.crt"]}},
            {"share-password": "Dela_losen-1", "ubuntu-password": "Admin-losen-1"})
    service("clientmgmt", {"url": f"https://{HOST}", "ip": CLIENTS, "token": "token-1", "unixDir": f"{W}/klienter",
                       "policy": {"updates": {"automatic": True, "hour": 3}, "checkinMinutes": 1, "ubuntuApps": APPS,
                                  "packages": [{"name": "ec-check.deb", "platform": "linux", "detectFile": "/usr/sbin/ec-check"}]}},
            {"tls.crt": pki["tls.crt"], "tls.key": pki["tls.key"], "foretags-ca.crt": pki["ca.crt"], "admin-ca.crt": pki["ca.crt"]})
    service("ldap", {"domain": "exempel.se", "listen": "-", "listenTLS": f"{ROUTER}:636", "adminListen": f"{ROUTER}:7389",
                     "serviceAccounts": [{"name": "computers", "passwordHash": COMPUTERS_HASH, "signInOnly": True}]},
            {f: pki[f] for f in ("tls.crt", "tls.key", "ca.crt")})
    put(LDAP, ROUTER, 7389, "/v1/users/anna", {"givenName": "Anna", "surname": "Andersson"})
    put(LDAP, ROUTER, 7389, "/v1/users/anna/password", {"password": PASSWORD})
    put(LDAP, ROUTER, 7389, "/v1/groups/admins", {"members": ["anna"]})
    put(HOST, CLIENTS, 7444, "/v1/miljo", {"directory": {
        "url": f"ldaps://{LDAP}", "baseDN": "dc=exempel,dc=se", "bindDN": "cn=computers,ou=services,dc=exempel,dc=se",
        "bindPassword": "Dator-losen-1", "ca": pki["ca.crt"], "adminGroup": "admins"}})
    check_package()
    threading.Thread(target=HTTPServer((ROUTER, CHECKS), Checks).serve_forever, daemon=True).start()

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
    signed, attempts, missing = 0.0, 0, []
    while time.time() - begin < MINUTES * 60:
        for what, name, text in marks:
            if what not in seen and text in read(f"{W}/{name}.log"):
                seen[what] = True
                log(what)
        for name, p in procs:
            if p.poll() is not None:
                sys.exit(f"{name} stopped:\n" + read(f"{W}/{name}.log")[-3000:])
        if (now := result()) != missing:
            missing = now
            log(f"after {int(time.time() - begin) // 60} min, still waiting for: {', '.join(missing) or 'nothing'}")
        if not missing:
            screenshot("done")
            return
        if "screen" in told and "desktop" not in told and attempts < 5 and time.time() - signed > 90:
            attempts, signed = attempts + 1, time.time()
            log("signing in as Anna on the screen")
            sign_in(attempts)
        if time.time() - shot > 120:
            shot = time.time()
            screenshot(f"screen-{int(shot - begin) // 60:03d}")
        time.sleep(5)
    store = f"{W}/clientmgmt/data/klienter.json"
    print(read(store) if os.path.exists(store) else "no computer has checked in")
    sys.exit(f"after {MINUTES} minutes this is missing: {', '.join(missing)}; got as far as: {', '.join(seen) or 'nothing'}")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))  # so that cleanup runs
    try:
        main()
    finally:
        cleanup()
