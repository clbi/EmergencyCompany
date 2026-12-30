#!/usr/bin/env python3
"""The whole rebuild from the USB stick, from start to finish, in QEMU.

Boots the real USB image (out/emergencycompany.raw) twice and
installs a conductor and a host, just as a technician does on site.
Then the whole plan runs via the conductor's API, and the result is checked from
a client in the new network and from "the internet":

    ec-wan (bridge, 198.51.100.1 = "the internet provider": DHCP, DNS, NAT out)
       |              \\
       |               ec-inet  198.51.100.200 (Anna at a café)
       | WAN (DHCP)
    vard1  host in QEMU, becomes the router: LAN 10.20.0.2 (+ .1 and service addresses)
       | LAN
    ec-lan (bridge = the company's switch)
       |              |                 |
    dirigent        ec-adm            ec-cli
    10.20.0.3       10.20.0.4         DHCP
    (QEMU)          (technician's     (Anna's computer)
                     browser)

The checks:

  * installation from the USB stick of both roles, boot from disk;
  * the machines are installed in the wrong network, 10.21.0.0/24, and moved to
    10.20.0.0/24 on the Network page when half the plan is done (ADR 0036): the new
    settings come back out by themselves when nobody confirms them, and are kept when
    the technician does. Everything after that is checked in the new network;
  * pairing with the code from the host's screen and sign-in to the conductor with
    the code from the conductor's screen;
  * the whole plan completes (network, directory, PKI, sign-in, vault, RADIUS, VPN,
    chat, socd and everything added later);
  * the client gets an address via DHCP, looks up names, reaches the internet and signs in
    to LDAP;
  * in the browser: the chat with password, then passkey, then passkey only;
    VPN device from the self-service; shared passwords from the vault; logs in socd;
  * Wi-Fi sign-in with EAP-TTLS against RADIUS (right and wrong password);
  * the firewall stops traffic from the internet, and the VPN lets it in;
  * the environment is built from a company.yaml (ADR 0022): the plan does not ask about
    what the file says, the user and the DNS record in the file exist, and a new
    reconciliation afterwards changes nothing and finds no deviations;
  * two of the company's own apps (ADR 0026) are deployed via the Apps page's API, from
    ghcr.io and another registry: HTTPS with the company's CA, a secret, data that is
    kept when the app is updated, one app that reaches the other, and removal;
  * the ready-made apps ProWiki and TootitHR are added with their databases, and Anna
    signs in to both with her company account as their administrator.

Needs root, KVM (works without, but takes hours), qemu-system-x86, OVMF,
dnsmasq, iptables, busybox, ldap-utils, eapoltest, wireguard-tools,
libnss3-tools and Node with Playwright (Chromium). Run from the repo root after
`sudo make image`:

    sudo -E python3 image/e2e/e2e.py

Logs, console output and screenshots end up in $EC_E2E_DIR
(default /tmp/ec-e2e). With --keep the machines and the network are left in place.

With --same-machine the conductor and host are installed on one and the same
machine (ADR 0023): vard1 with the role "Conductor and host on the same
machine", the GUI on 10.20.0.2 and no pairing code to read.
"""
import base64
import codecs
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
IMAGE = os.environ.get("EC_E2E_IMAGE", os.path.join(ROOT, "out", "emergencycompany.raw"))
W = os.environ.get("EC_E2E_DIR", "/tmp/ec-e2e")
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"
KVM = os.access("/dev/kvm", os.W_OK)
SLOW = 1 if KVM else 10  # time limits without KVM

DOMAIN = "exempel.se"
SAME = "--same-machine" in sys.argv or "--samma-maskin" in sys.argv
VARD_LAN = "10.20.0.2"
DIRIGENT = VARD_LAN if SAME else "10.20.0.3"
ROUTER = "10.20.0.1"
WAF = "10.20.0.24"  # the web application firewall
ADM = "10.20.0.4"
ISP = "198.51.100.1"
CAFE = "198.51.100.200"
GUI = f"http://{DIRIGENT}:8080"
SUBNET = "10.20.0.0/24"


def wrong(addr):
    """The address in the network the machines are installed in by mistake."""
    return addr.replace("10.20.", "10.21.")


MAC_DIR = "52:54:00:20:00:03"
MAC_VARD_LAN = "52:54:00:20:00:02"
MAC_VARD_WAN = "52:54:00:51:00:02"

NETNS = ["ec-adm", "ec-cli", "ec-inet"]
LINKS = ["ec-lan", "ec-wan", "ec-dir0", "ec-vlan0", "ec-vwan0", "ec-adm0", "ec-cli0", "ec-inet0"]
IPT = [  # (table, rule) added and removed
    ("nat", f"POSTROUTING -s 198.51.100.0/24 ! -o ec-wan -j MASQUERADE"),
    ("filter", "FORWARD -i ec-wan -j ACCEPT"),
    ("filter", "FORWARD -o ec-wan -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
]

# Answers to the plan's questions. Questions not listed here get their suggestion, or
# "No" for options (otherwise the first choice), so that the test handles new steps
# without changes.
ANSWERS = {
    "company.name": "Exempel AB",
    "company.domain": DOMAIN,
    "network.subnet": wrong(SUBNET),
    "m365.choice": "No",
    # The Windows installation is tested separately; here only that the plan copes without it.
    "windows.download": "Skip, no Windows computers are installed now",
    # Tested in image/e2e/ubuntu_netboot.py.
    "ubuntu.download": "Skip, no Ubuntu computers are installed over the network",
    "wifi.ssid": "Exempel",
}

# The company description the environment is built from. The plan should not ask about
# what is here.
COMPANY = f"""version: 2
company:
  name: Exempel AB
  domain: {DOMAIN}
network:
  subnet: {wrong(SUBNET)}
groups:
  - name: admins
  - name: ekonomi
    description: Ekonomiavdelningen
users:
  - username: anna.svensson
    givenName: Anna
    surname: Svensson
    email: anna.svensson@{DOMAIN}
    groups: [ekonomi, admins]
dns:
  records:
    - name: intranat
      type: A
      value: 10.20.0.50
"""
# The company's own apps: a web app that does not run as root, with a secret and data, and
# a cache without a web address that it reaches by name. The cache is Valkey, which speaks
# Redis's protocol: public.ecr.aws limits how much is downloaded without an account and
# stopped the test, and ghcr.io is needed for the other apps anyway.
APPS = {
    "cache": {"image": "ghcr.io/valkey-io/valkey:8.1-alpine", "data": "/data"},
    "demo": {"image": "ghcr.io/stefanprodan/podinfo:7.1.0", "port": 9898, "data": "/data", "owner": 100,
             "env": {"PODINFO_CACHE_SERVER": "tcp://cache:6379"}, "secrets": {"PODINFO_UI_MESSAGE": "demo.message"}},
}
# The ready-made apps, with the name each gets.
READY_MADE = {"prowiki": "wiki", "tootithr": "hr"}
ANNA_MAIL = f"anna.svensson@{DOMAIN}"
APP_SECRET = "hemligt-meddelande-4711"

IN_FILE = ["company.name", "company.domain", "network.subnet"]

GUI_CODE = ""  # the code on the conductor's screen
ANSWERED = {}  # the answers given, per question
procs = []
vms = {}
boots = {}  # starts each installed machine from its disk
failures = []


# ---------------------------------------------------------------- helpers

def step(msg):
    print(f"\n== {time.strftime('%H:%M:%S')} {msg}", flush=True)


def info(msg):
    print(f"   {msg}", flush=True)


def fail(msg):
    raise SystemExit(f"\nFAIL: {msg}")


def sh(cmd, check=True, timeout=600, **kw):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout, **kw)
    if check and r.returncode != 0:
        fail(f"{cmd}\n{r.stdout}{r.stderr}")
    return r.stdout.strip()


def ns(name, cmd, **kw):
    return sh(f"ip netns exec {name} {cmd}", **kw)


def bg(cmd, log):
    f = open(f"{W}/{log}", "w")
    p = subprocess.Popen(cmd, shell=True, stdout=f, stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def check(ok, what):
    """Registers a check. The test continues so that all failures show."""
    info(f"{'OK  ' if ok else 'FAIL'} {what}")
    if not ok:
        failures.append(what)
    return ok


def wait_for(fn, what, timeout):
    end = time.time() + timeout * SLOW
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(2)
    fail(f"timeout: {what}")


# ---------------------------------------------------------------- QEMU

class VM:
    """A QEMU machine with the serial port on stdin/stdout. A thread reads
    the output all the time so that the machine is never blocked by a full pipe."""

    def __init__(self, name, mem, cpus, nics, drives, vars_file):
        self.name = name
        accel = ["-accel", "kvm", "-cpu", "host"] if KVM else ["-accel", "tcg"]
        args = ["qemu-system-x86_64", *accel, "-m", str(mem), "-smp", str(cpus), "-machine", "q35",
                "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
                "-drive", f"if=pflash,format=raw,file={vars_file}",
                "-display", "none", "-serial", "stdio", "-monitor", f"unix:{W}/{name}.monitor,server=on,wait=off", "-device", "virtio-rng-pci"]
        for i, (tap, mac) in enumerate(nics):
            args += ["-netdev", f"tap,id=n{i},ifname={tap},script=no,downscript=no",
                     "-device", f"virtio-net-pci,netdev=n{i},mac={mac},romfile="]  # no network boot
        args += drives
        self.log = open(f"{W}/konsol-{name}.log", "a")
        self.log.write(f"\n\n===== {time.strftime('%H:%M:%S')} {' '.join(args)}\n")
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.buf = ""
        self.all = ""
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        # Incrementally, so that characters like å and ä are not split between two reads.
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        while True:
            chunk = self.p.stdout.read1(65536)
            if not chunk:
                return
            text = dec.decode(chunk)
            self.log.write(text)
            self.log.flush()
            with self.lock:
                self.buf += text
                self.all = (self.all + text)[-200000:]

    def monitor(self, *commands):
        """Gives commands to QEMU, for the keyboard and the screen."""
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(f"{W}/{self.name}.monitor")
            for c in commands:
                s.sendall((c + "\n").encode())
                time.sleep(2)

    def expect(self, pattern, timeout=600):
        end = time.time() + timeout * SLOW
        rx = re.compile(pattern, re.S)
        while time.time() < end:
            with self.lock:
                m = rx.search(self.buf)
                if m:
                    self.buf = self.buf[m.end():]
                    return m
            if self.p.poll() is not None:
                fail(f"{self.name}: QEMU exited while we waited for {pattern!r}")
            time.sleep(0.2)
        fail(f"{self.name}: timeout, waited for {pattern!r}. See {self.log.name}")

    def send(self, line):
        time.sleep(0.3)
        self.p.stdin.write((line + "\r").encode())
        self.p.stdin.flush()

    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()


def install(name, role, nics, disk_size, mem, address, gateway="", dns="", lan_mac=None):
    """Boots from the USB stick and answers the installer's questions."""
    disk = f"{W}/{name}.raw"
    with open(disk, "wb") as f:
        f.truncate(disk_size * 1024**3)
    vars_file = f"{W}/{name}-vars.fd"
    shutil.copy(OVMF_VARS, vars_file)
    usb = ["-device", "qemu-xhci",
           "-drive", f"if=none,id=usb,format=raw,snapshot=on,file={IMAGE}",
           "-device", "usb-storage,drive=usb,removable=on,bootindex=1"]
    vm = VM(name, mem, 2, nics, usb + ["-drive", f"if=none,id=disk,format=raw,file={disk}", "-device", "virtio-blk-pci,drive=disk,bootindex=2"], vars_file)
    try:
        # A release looks for a newer one first, if there is one.
        role_question = r"Which role should this machine have\?.*?Choose: "
        if "Answer Y or N" in vm.expect(role_question + r"|Answer Y or N.*?: ", timeout=900).group(0):
            vm.send("N")
            vm.expect(role_question)
        vm.send({"dirigent": "1", "vard": "2", "samma": "3"}[role])
        vm.expect(r"Which disk.*?1\) /dev/vda.*?Choose: ")
        vm.send("1")
        vm.expect(r"Hostname \[[a-z0-9-]+\]: ")
        vm.send(name)
        if role != "vard":
            vm.expect(r"Which keyboard layout.*?Choose: ")
            vm.send("1")  # Swedish
        if role != "samma":  # the router's LAN address is always static
            vm.expect(r"IP address\?.*?Choose: ")
            vm.send("1")  # static: the network has no DHCP yet
        vm.expect(r"Address with prefix.*?: ")
        vm.send(address)
        vm.expect(r"Gateway.*?: ")
        vm.send(gateway)
        vm.expect(r"DNS server.*?: ")
        vm.send(dns)
        if lan_mac:
            m = vm.expect(r"Which network card goes to the company.s new network \(LAN\)\?(.*?)Choose: ")
            opts = re.findall(r"(\d+)\) (\S+)\s+([0-9a-f:]{17})", m.group(1))
            choice = [n for n, _, mac in opts if mac == lan_mac]
            if not choice:
                fail(f"{name}: did not find the LAN card {lan_mac} among {opts}")
            vm.send(choice[0])
        vm.expect(r"Type YES to install: ")
        vm.send("YES")
        vm.expect(r"The installation is complete", timeout=1200)
    finally:
        vm.stop()
    info(f"{name}: installed as {role}")
    # A new machine has no boot entries in NVRAM; the firmware must find the disk itself.
    shutil.copy(OVMF_VARS, vars_file)
    return lambda: VM(name, mem, {"dirigent": 2, "vard": 3, "samma": 4}[role], nics,
                      ["-drive", f"if=virtio,format=raw,file={disk}"], vars_file)


# ---------------------------------------------------------------- the network

def cleanup():
    for vm in vms.values():
        vm.stop()
    for p in procs:
        p.terminate()
    for n in NETNS:
        sh(f"ip netns del {n}", check=False)
        shutil.rmtree(f"/etc/netns/{n}", ignore_errors=True)
    for link in LINKS:
        sh(f"ip link del {link}", check=False)
    for table, rule in IPT:
        sh(f"iptables -t {table} -D {rule}", check=False)


def network():
    step("building the network: the company's switch, the internet provider and three namespaces")
    sh("modprobe tun", check=False)
    for br in ["ec-lan", "ec-wan"]:
        sh(f"ip link add {br} type bridge && ip link set {br} up")
    sh(f"ip addr add {ISP}/24 dev ec-wan")
    for tap, br in [("ec-dir0", "ec-lan"), ("ec-vlan0", "ec-lan"), ("ec-vwan0", "ec-wan")]:
        sh(f"ip tuntap add dev {tap} mode tap && ip link set {tap} master {br} up")
    # Docker's br_netfilter would otherwise send bridged traffic through
    # the FORWARD chain, where Docker has the policy DROP.
    sh("sysctl -qw net.bridge.bridge-nf-call-iptables=0", check=False)
    sh("sysctl -qw net.ipv4.ip_forward=1")
    for table, rule in IPT:
        sh(f"iptables -t {table} -I {rule}")
    for n, br, addr, gw in [("ec-adm", "ec-lan", f"{ADM}/24", None), ("ec-cli", "ec-lan", None, None),
                            ("ec-inet", "ec-wan", f"{CAFE}/24", ISP)]:
        sh(f"ip netns add {n} && ip -n {n} link set lo up")
        sh(f"ip link add {n}0 type veth peer name eth0 netns {n}")
        sh(f"ip link set {n}0 master {br} up && ip -n {n} link set eth0 up")
        if addr:
            sh(f"ip -n {n} addr add {addr} dev eth0")
        if n == "ec-adm":
            sh(f"ip -n {n} addr add {wrong(ADM)}/24 dev eth0")
        if gw:
            sh(f"ip -n {n} route add default via {gw}")
        os.makedirs(f"/etc/netns/{n}", exist_ok=True)
        open(f"/etc/netns/{n}/resolv.conf", "w").write(f"nameserver {ISP}\n" if n == "ec-inet" else "")

    # The internet provider: DHCP and DNS on WAN, and a web server "on the internet".
    upstream = "/run/systemd/resolve/resolv.conf" if os.path.exists("/run/systemd/resolve/resolv.conf") else "/etc/resolv.conf"
    bg(f"dnsmasq --no-daemon --conf-file=/dev/null --interface=ec-wan --bind-interfaces --except-interface=lo "
       f"--dhcp-range=198.51.100.50,198.51.100.99,12h --dhcp-option=option:router,{ISP} "
       f"--dhcp-leasefile={W}/dnsmasq.leases --resolv-file={upstream} "
       f"--address=/www.internet.test/{ISP} --log-dhcp", "dnsmasq.log")
    os.makedirs(f"{W}/www", exist_ok=True)
    open(f"{W}/www/index.html", "w").write("Hello from the internet\n")
    bg(f"busybox httpd -f -p {ISP}:80 -h {W}/www", "www.log")


# ---------------------------------------------------------------- dirigentens API

def curl(*args, netns="ec-adm", timeout=30):
    r = subprocess.run(["ip", "netns", "exec", netns, "curl", "-s", "-m", str(timeout), *args],
                       text=True, capture_output=True)
    return r.returncode, r.stdout


def api(method, path, body=None):
    args = ["-b", f"{W}/cookies.txt", "-X", method, "-w", "\n%{http_code}"]
    if body is not None:
        args += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    rc, out = curl(*args, GUI + path)
    out, _, code = out.rpartition("\n")
    if rc != 0 or not code.startswith("2"):
        fail(f"{method} {path}: curl {rc}, HTTP {code}: {out[:500]}")
    return json.loads(out) if out.strip() else None


def answer_for(q, code):
    qid = q["id"]
    if qid == "host.code":
        if code is None:
            fail("the plan asked for the pairing code, but a conductor and host on the same machine should pair by themselves")
        return code
    if qid in ANSWERS:
        return ANSWERS[qid]
    if q.get("default"):
        return q["default"]
    choices = q.get("choices") or []
    if "No" in choices:
        return "No"
    if choices:
        return choices[0]
    fail(f"unknown question without a suggestion: {qid}: {q.get('prompt')}")


def network_menu():
    """The menu on the machine's own screen (ADR 0036), for the screenshots."""
    step("the network menu on the machine's screen: Ctrl+Alt+F2")
    for name, vm in vms.items():
        vm.monitor("sendkey ctrl-alt-f2", f"screendump {W}/bilder/network-menu-{name}.png -f png",
                   "sendkey ctrl-alt-f7" if name == "dirigent" or SAME else "sendkey alt-f1")
        check(os.path.exists(f"{W}/bilder/network-menu-{name}.png"), f"{name}: a picture of the menu")


def screen(vm, name):
    """A picture of the machine's screen, saved for the artifacts: (width, height, RGB bytes)."""
    path = f"{W}/bilder/{name}"
    vm.monitor(f"screendump {path}.png -f png", f"screendump {path}.ppm")
    with open(path + ".ppm", "rb") as f:
        head, size, _, data = f.read().split(b"\n", 3)
    os.remove(path + ".ppm")
    if head != b"P6":
        fail(f"{name}: not a picture: {head!r}")
    w, h = map(int, size.split())
    return w, h, data


def differ(a, b, width=230):
    """The share of the pixels that differ in the left part of two pictures, 0 to 1.
    The GUI's menu is there, while the rest of the page may scroll or change."""
    if a[:2] != b[:2]:
        return 1.0
    w, h = a[:2]
    return sum(a[2][i:i + 3] != b[2][i:i + 3] for y in range(h) for i in range(3 * y * w, 3 * (y * w + width), 3)) / (width * h)


def kiosk():
    """The way back to the conductor on its own screen (ADR 0040), with the image's
    own browser: opens the intranet from the Plan page, and leaves it with Alt+Home
    and with the button."""
    step("back to the conductor on its own screen")
    vm = vms["vard1" if SAME else "dirigent"]
    names = []
    failed = False
    # The button is last on the page, so Shift+Tab from the top goes to it.
    for way, keys in (("Alt+Home", ["alt-home"]), ("the button", ["shift-tab", "ret"])):
        name = "kiosk-" + keys[0]
        # Find the text before the link, leave the search with the text selected, and
        # go to the link after it.
        vm.monitor("sendkey ctrl-f", *(f"sendkey {'spc' if c == ' ' else c}" for c in "on the intranet shows"),
                   "sendkey esc")
        gui = screen(vm, name + "-link")
        vm.monitor("sendkey tab", "sendkey ret")
        time.sleep(8)
        page = screen(vm, name)
        vm.monitor(*(f"sendkey {k}" for k in keys))
        time.sleep(3)
        back = screen(vm, name + "-back")
        names += [name + "-link", name, name + "-back"]
        w, h, data = page
        lime = sum(data[3 * (y * w + x):3 * (y * w + x) + 3] == b"\xc4\xf2\x5a" for y in range(h - 70, h) for x in range(320))
        there, home = differ(gui, page), differ(gui, back)
        info(f"{way}: the page differs from the GUI's menu in {there:.0%} of the pixels, and {home:.0%} after going back; {lime} pixels of the button")
        check(there > 0.3, "the link opens the intranet in full screen")
        check(lime > 200, "the page has the button back to the conductor")
        check(home < 0.1, f"{way} leads back to the conductor")
        failed = failed or there <= 0.3 or lime <= 200 or home >= 0.1
    if failed:
        for name in names:
            with open(f"{W}/bilder/{name}.png", "rb") as f:
                print(f"{name}.png: {base64.b64encode(f.read()).decode()}", flush=True)


def move_network():
    """Moves the machines and the plan to the right network, as a technician who
    typed the wrong one in the installation."""
    global GUI
    old_gui, new_gui = GUI, f"http://{DIRIGENT}:8080"
    step(f"changing the network settings: from {wrong(SUBNET)} to {SUBNET}")
    v = api("GET", "/api/network/settings")
    check(v["subnet"] == wrong(SUBNET) and not v["warnings"], f"the settings before: {v['subnet']}, warnings {v['warnings']}")
    machines = {}
    for m in v["machines"]:
        n = m["network"]
        n["address"] = n["address"].replace("10.21.", "10.20.")
        n["gateway"] = n["gateway"].replace("10.21.", "10.20.")
        n["dns"] = [d.replace("10.21.", "10.20.") for d in n["dns"] or []]
        machines[m["id"]] = n
    check(len(machines) == (1 if SAME else 2), f"the machines on the Network page: {', '.join(machines)}")
    body = {"machines": machines, "subnet": SUBNET}

    def answers(gui):
        return curl(gui + "/login", timeout=3)[0] == 0

    def sign_in():
        rc, out = curl("-c", f"{W}/cookies.txt", "-o", "/dev/null", "-w", "%{http_code}", "-d", f"code={GUI_CODE}", GUI + "/login")
        return rc == 0 and out in ("200", "302", "303")

    api("POST", "/api/network/settings", body)
    wait_for(lambda: answers(new_gui), "the conductor answers on the new address", 60)
    check(not answers(old_gui), "the conductor has left the old address")
    # Nobody confirms: the conductor and the host go back by themselves.
    wait_for(lambda: answers(old_gui), "the old settings come back when nobody confirms", 420)
    wait_for(lambda: not api("GET", "/api/network/settings").get("pending"), "the change is over", 60)
    # The host waits a minute longer than the conductor.
    wait_for(lambda: all(not m.get("error") for m in api("GET", "/api/network/settings")["machines"]), "the host is back too", 120)

    api("POST", "/api/network/settings", body)
    wait_for(lambda: answers(new_gui), "the conductor answers on the new address again", 60)
    GUI = new_gui
    check(sign_in(), "sign-in on the new address")
    api("POST", "/api/network/settings/confirm", {})
    v = api("GET", "/api/network/settings")
    check(v["resultOK"] and v["subnet"] == SUBNET and not v.get("pending"), f"the new settings are kept: {v.get('result')}")
    ANSWERS["network.subnet"] = SUBNET


def conductor_log():
    """Prints the end of the conductor's log, from whichever address it has."""
    for host in (DIRIGENT, wrong(DIRIGENT)):
        gui = f"http://{host}:8080"
        curl("-c", f"{W}/cookies.txt", "-o", "/dev/null", "-d", f"code={GUI_CODE}", gui + "/login", timeout=5)
        rc, out = curl("-b", f"{W}/cookies.txt", gui + "/api/datorer/dirigent/logg", timeout=20)
        if rc == 0:
            print(f"\n----- the conductor's log -----\n{out[-12000:]}", flush=True)
            return


def run_plan(code, moved=False):
    step("running the plan via the conductor's API")
    answered = set()
    started = time.time()
    last = ""
    while time.time() - started < 3600 * SLOW:
        steps = api("GET", "/api/steps")
        for s in steps:
            if s["state"] == "failed":
                dump_steps(steps)
                service_logs(s["id"])
                fail(f"the step {s['id']} failed: {s.get('error')}")
            q = s.get("question")
            if q and q["id"] == "windows.join" and not moved:
                # The IP network can be changed until the Windows domain exists.
                # By now the router, the DNS and the directory are running.
                if any(x["state"] == "running" or (x.get("question") and x is not s) for x in steps):
                    continue
                move_network()
                moved = True
                break
            if q and q["id"] not in answered:
                v = answer_for(q, code)
                api("POST", "/api/answers", {"questionId": q["id"], "value": v})
                answered.add(q["id"])
                ANSWERED[q["id"]] = v
                info(f"{q['id']} = {'******' if q.get('secret') else v}")
        done = sum(s["state"] == "done" for s in steps)
        status = f"{done}/{len(steps)} done, running: " + ", ".join(s["id"] for s in steps if s["state"] == "running")
        if status != last:
            info(f"[{int(time.time() - started):4}s] {status}")
            last = status
        if done == len(steps):
            check(moved, "the network settings were changed along the way")
            dump_steps(steps)
            info(f"the plan finished in {int(time.time() - started)} s")
            return steps
        time.sleep(3)
    dump_steps(api("GET", "/api/steps"))
    service_logs()
    fail("the plan did not finish")


# Workloads that belong to a step with another name.
STEP_WORKLOADS = {"chat": ["chat"], "router": ["firewall"], "socd": ["socd"],
                  "clientmgmt": ["clientmgmt"], "windeploy": ["deploy"], "fileserver": ["fileserver"],
                  "apps": ["app-cache", "app-demo", "app-wiki", "app-wiki-db", "app-hr", "app-hr-db", "appproxy"],
                  "waf": ["waf", "socd", "dns"]}


def service_logs(step_id=None):
    """Saves the logs of all services via the Computers page, and prints the
    end of the log for the services belonging to the step that failed."""
    try:
        comp = api("GET", "/api/datorer")
    except SystemExit as e:
        info(f"could not read /api/datorer: {e}")
        return
    os.makedirs(f"{W}/tjanster", exist_ok=True)
    show = set(STEP_WORKLOADS.get(step_id, [step_id])) if step_id else set()
    there = {w["name"] for h in comp.get("hosts") or [] for w in h.get("workloads") or []}
    if step_id in STEP_WORKLOADS and show - there:
        # Otherwise it looks as if the names do not work, when the container is not there.
        info(f"not on any host: {', '.join(sorted(show - there))}")
    for h in comp.get("hosts") or []:
        for w in h.get("workloads") or []:
            name = w["name"]
            rc, out = curl("-b", f"{W}/cookies.txt", f"{GUI}/api/datorer/vardar/{h['name']}/tjanster/{name}/logg?rader=400")
            try:
                text = json.loads(out).get("text") or json.loads(out).get("error", "")
            except ValueError:
                text = out
            open(f"{W}/tjanster/{h['name']}-{name}.log", "w").write(text)
            if name in show or w.get("state") != "running":
                lines = text.strip().splitlines()[-40:]
                print(f"\n----- {h['name']}/{name} ({w.get('state')}, {w.get('restarts', 0)} omstarter) -----\n" + "\n".join(lines), flush=True)


def dump_steps(steps):
    json.dump(steps, open(f"{W}/steg.json", "w"), ensure_ascii=False, indent=2)
    for s in steps:
        info(f"{s['state']:10} {s['title']}: {(s.get('error') or s.get('message') or '')[:160]}")


# ---------------------------------------------------------------- testet

def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    if not os.path.exists(IMAGE):
        sys.exit(f"{IMAGE} is missing, run `sudo make image` first")
    if not KVM:
        print("Warning: no KVM, this takes a very long time", flush=True)
    for v in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]:
        os.environ.pop(v, None)
    cleanup()
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(f"{W}/bilder")
    network()
    t0 = time.time()

    if SAME:
        code, gui_code = install_same()
    else:
        code, gui_code = install_two()

    global GUI, GUI_CODE
    GUI, GUI_CODE = f"http://{wrong(DIRIGENT)}:8080", gui_code
    step("the technician signs in to the conductor's GUI")
    wait_for(lambda: curl(GUI + "/")[0] == 0, "the conductor's GUI answers", 300)
    rc, out = curl("-c", f"{W}/cookies.txt", "-o", "/dev/null", "-w", "%{http_code}", "-d", f"code={gui_code}", GUI + "/login")
    check(out in ("200", "302", "303"), f"sign-in with the code from the screen (HTTP {out})")
    api("GET", "/api/steps")

    network_menu()
    from_file()
    try:
        run_plan(code)
    except SystemExit:
        conductor_log()
        raise
    kiosk()
    info(f"from the USB stick to a finished environment: {int(time.time() - t0)} s")
    check_file()
    u = api("PUT", "/api/katalog/users/anna.svensson", {"givenName": "Anna", "surname": "Svensson", "mail": ANNA_MAIL, "newPassword": True})
    pw = u["password"]
    info("anna.svensson has got a password via the GUI")

    internet_test()
    security_updates()
    client(pw)
    own_apps()
    waf()
    change_proposal()
    network_map()
    secrets = browser(pw)
    wifi(pw, secrets.get("wifi-radius", ""))
    internet()
    remove_apps()
    finish(t0)


def install_two():
    """Installs a conductor and a host and reads the pairing code on the
    host's screen."""
    step("installing from the USB stick: conductor and host")
    t0 = time.time()
    boot = {}

    def inst(name, *a, **kw):
        try:
            boot[name] = install(name, *a, **kw)
        except SystemExit as e:
            print(e, flush=True)
    th = [threading.Thread(target=inst, args=("dirigent", "dirigent", [("ec-dir0", MAC_DIR)], 8, 3072, f"{wrong(DIRIGENT)}/24"),
                           kwargs={"gateway": wrong(ROUTER), "dns": wrong(ROUTER)}),
          threading.Thread(target=inst, args=("vard1", "vard", [("ec-vwan0", MAC_VARD_WAN), ("ec-vlan0", MAC_VARD_LAN)],
                                              24, 7168, f"{wrong(VARD_LAN)}/24"), kwargs={"lan_mac": MAC_VARD_LAN})]
    for t in th:
        t.start()
    for t in th:
        t.join()
    if set(boot) != {"dirigent", "vard1"}:
        fail("the installation failed, see the console logs")
    info(f"installationerna tog {int(time.time() - t0)} s")

    step("booting the installed machines from disk")
    vms["vard1"] = boot["vard1"]()
    vms["dirigent"] = boot["dirigent"]()
    m = vms["vard1"].expect(r"Enter this code in the conductor's web interface:\s+(\d{3}) (\d{3})", timeout=600)
    code = m.group(1) + m.group(2)
    info(f"the host shows the pairing code {m.group(1)} {m.group(2)}")
    m = vms["dirigent"].expect(r"Code to sign in:\s+(\d{4}) (\d{4})", timeout=600)
    gui_code = m.group(1) + m.group(2)
    info(f"the conductor shows the sign-in code {m.group(1)} {m.group(2)}")
    return code, gui_code


def install_same():
    """Installs the conductor and host on the same machine (ADR 0023). No
    pairing code is shown; the conductor pairs with the host by itself."""
    step("installing from the USB stick: conductor and host on the same machine")
    t0 = time.time()
    boot = install("vard1", "samma", [("ec-vwan0", MAC_VARD_WAN), ("ec-vlan0", MAC_VARD_LAN)],
                   24, 9216, f"{wrong(VARD_LAN)}/24", lan_mac=MAC_VARD_LAN)
    info(f"the installation took {int(time.time() - t0)} s")

    step("booting the installed machine from disk")
    boots["vard1"] = boot
    vms["vard1"] = boot()
    m = vms["vard1"].expect(r"Code to sign in:\s+(\d{4}) (\d{4})", timeout=600)
    gui_code = m.group(1) + m.group(2)
    info(f"the conductor shows the sign-in code {m.group(1)} {m.group(2)}")
    return None, gui_code


def from_file():
    step("company.yaml is read in before the plan runs")
    open(f"{W}/company.yaml", "w").write(COMPANY)
    rc, out = curl("-b", f"{W}/cookies.txt", "-X", "POST", "-H", "Content-Type: application/yaml",
                   "--data-binary", f"@{W}/company.yaml", "-w", "\n%{http_code}", GUI + "/api/miljo/fil")
    out, _, code = out.rpartition("\n")
    if rc != 0 or code != "200":
        fail(f"POST /api/miljo/fil: curl {rc}, HTTP {code}: {out[:500]}")
    info(f"read in as {json.loads(out)['commit'][:12]}")


def check_file():
    step("the environment matches company.yaml")
    asked = [q for q in IN_FILE if q in ANSWERED]
    check(not asked, f"the plan did not ask about what the file says ({', '.join(asked) or 'nothing asked'})")
    users = {u["uid"]: u for u in api("GET", "/api/katalog/users") or []}
    anna = users.get("anna.svensson") or {}
    check(anna.get("givenName") == "Anna", f"the user in the file is in the directory: {anna.get('uid', 'missing')}")
    groups = {g["cn"]: g for g in api("GET", "/api/katalog/groups") or []}
    check("anna.svensson" in (groups.get("ekonomi") or {}).get("members", []), "the group in the file exists, with anna.svensson")
    out = ns("ec-adm", f"busybox nslookup intranat.{DOMAIN} {ROUTER}", check=False)
    ips = re.findall(r"Address:\s+([0-9.]+)", out)
    check("10.20.0.50" in ips, f"the DNS record in the file: intranat.{DOMAIN} -> {', '.join(ips) or '?'}")

    # A new reconciliation afterwards should not change anything.
    before = settled_and_quiet()["main"]
    api("POST", "/api/miljo/avstam")
    time.sleep(5)
    a = api("GET", "/api/miljo/avstamningar")
    check(a["main"] == before == a["avstamd"], f"a new reconciliation changes nothing (main {a['main'][:12]}, reconciled {a['avstamd'][:12]})")
    if a["main"] != before:
        for c in (api("GET", "/api/miljo/historik") or [])[:5]:
            info(f"commit: {json.dumps(c, ensure_ascii=False)[:300]}")
    steps = api("GET", "/api/steps")
    check(all(s["state"] == "done" for s in steps), "all steps are still done after the reconciliation")
    no_deviations()
    check(api("GET", "/api/network/settings")["subnet"] == SUBNET, f"the environment is in {SUBNET}")


def settled():
    """The state of the reconciliations when what is on main has been carried out."""
    a = api("GET", "/api/miljo/avstamningar")
    running = [x for x in a.get("lista") or [] if x.get("tillstand") == "running"]
    return a if a.get("main") and a["main"] == a.get("avstamd") and not running else None


def wait_settled(what, timeout):
    """Waits for settled. Says why if the reconciliation fails or takes too long."""
    end = time.time() + timeout * SLOW
    while time.time() < end:
        if settled():
            return
        a = api("GET", "/api/miljo/avstamningar")
        newest = (a.get("lista") or [{}])[0]
        if newest.get("tillstand") in ("failed", "rejected") and newest.get("commit") == a.get("main"):
            break
        time.sleep(2)
    a = api("GET", "/api/miljo/avstamningar")
    info(f"main {a.get('main')}, reconciled {a.get('avstamd')}")
    for x in (a.get("lista") or [])[:3]:
        info(f"reconciliation {x.get('commit')} ({x.get('rubrik')}): {x.get('tillstand')} {x.get('steg')} {x.get('fel', '')}")
    conductor_log()
    for s in api("GET", "/api/steps"):
        if s["state"] != "done":
            info(f"{s['state']:10} {s['title']}: {s.get('error') or s.get('message') or ''}")
            service_logs(s["id"])
    fail(f"{what}: the reconciliation did not finish")


def settled_and_quiet(quiet=10):
    """settled, with main unchanged for a while. The conductor commits what the
    plan changed shortly after a step is done, so right after the plan the last
    commit may still be on its way."""
    end = time.time() + 600 * SLOW
    last, since = None, 0
    while time.time() < end:
        a = settled()
        main = a["main"] if a else None
        if main != last:
            last, since = main, time.time()
        elif a and time.time() - since >= quiet:
            return a
        time.sleep(1)
    fail("timeout: the reconciliation finishes")


def no_deviations():
    api("POST", "/api/miljo/avvikelser/kontrollera")
    d = api("GET", "/api/miljo/avvikelser")
    check(not d.get("lista"), f"no deviations from the file: {[x['titel'] for x in d.get('lista') or []]}")
    check(not d.get("fel"), f"the checks could run: {d.get('fel')}")


def demo(*args, netns="ec-cli"):
    """Asks the app demo as Anna's computer does, trusting only the company's CA."""
    rc, out = curl("--cacert", f"{W}/ca.crt", *args[:-1], f"https://demo.{DOMAIN}{args[-1]}", netns=netns)
    return out if rc == 0 else f"curl {rc}: {out}"


def network_map():
    step("the Network page: every part has its address and is reached")
    m = api("GET", "/api/network/map")
    r = m.get("router") or {}
    check(r.get("state") == "ok" and r.get("lan") == ROUTER and r.get("wan"), f"the router on the map: {r}")
    check(not m.get("warning"), f"the map has no warning: {m.get('warning')}")
    c = m["conductor"]
    check(c["state"] == "ok" and "finds the company's names" in c.get("detail", ""), f"the conductor's own machine finds the company's names: {c}")
    # Whether the internet is reached depends on the world outside the test.
    info(f"internet on the map: {m['internet']}")
    services = [s for h in m["hosts"] for s in h["services"]]
    for x in m["hosts"] + services:
        check(x["state"] == "ok", f"{x['name']} {x.get('addr', '')} is {x['state']}: {x.get('detail', '')}")
    got = {s["workload"] for s in services}
    want = {"dns", "dhcp", "ntp", "ldap", "idp", "waf", "vault", "vpn", "pki", "socd", "app-demo"}
    check(want <= got, f"the map shows {', '.join(sorted(got))}")


def own_apps():
    step("the company's own apps: deployed from ghcr.io")
    api("PUT", "/api/apps/secrets/demo.message", {"value": APP_SECRET})
    for name, app in APPS.items():
        api("PUT", f"/api/apps/app/{name}", app)
    for template, name in READY_MADE.items():
        api("POST", f"/api/apps/templates/{template}", {"name": name, "admin": ANNA_MAIL})
    wait_settled("the apps are deployed", 1200)
    v = api("GET", "/api/apps")
    states = {a["name"]: a["state"] for a in v["apps"]}
    ok = check(v["step"]["state"] == "done" and set(states.values()) == {"running"} and
               len(states) == len(APPS) + 2 * len(READY_MADE),
               f"the apps run: {states}, the step is {v['step']['state']} {v['step'].get('error', '')}")
    check(APP_SECRET not in json.dumps(v), "the Apps page does not show the secret")
    if not ok:
        service_logs("apps")
        return
    curl("-sf", f"{GUI}/foretags-ca.crt", "-o", f"{W}/ca.crt", netns="ec-cli")
    out = demo("/")
    check(f'"{APP_SECRET}"' in out, f"https://demo.{DOMAIN} answers, with the secret as a variable: {out[:160]!r}")
    out = demo("-X", "POST", "-d", "kept data", "/store")
    m = re.search(r'"hash":\s*"(\w+)"', out)
    check(bool(m), f"the app, which does not run as root, can write its data: {out[:120]!r}")
    demo("-X", "POST", "-d", "from the cache", "/cache/greeting")
    out = demo("/cache/greeting")
    check(out == "from the cache", f"the app reaches the other app by name: {out[:120]!r}")

    for name in APPS:
        api("POST", f"/api/apps/app/{name}/update")
    if m:
        end = time.time() + 60 * SLOW
        while (out := demo(f"/store/{m.group(1)}")) != "kept data" and time.time() < end:
            time.sleep(2)
        check(out == "kept data", f"the data is still there after Update now: {out[:120]!r}")


def waf():
    step("the web application firewall in front of the web services and the apps")
    v = api("GET", "/api/apps").get("waf") or {}
    check(v.get("active") and v["step"]["state"] == "done", f"it is in use: the step is {(v.get('step') or {}).get('state')}")
    for name in ["id", "chat", "vault", "cccp", "intranet", "demo"]:
        out = ns("ec-cli", f"busybox nslookup {name}.{DOMAIN}", check=False)
        ips = re.findall(r"Address:\s+([0-9.]+)", out)
        check(bool(ips) and ips[-1] == WAF, f"DNS: {name} -> {ips[-1] if ips else '?'}")
    code = ("-o", "/dev/null", "-w", "%{http_code}")
    attack = "/?q=%27%20OR%201%3D1%20UNION%20SELECT%20password%20FROM%20users--"
    out = demo(*code, "/")
    check(out == "200", f"an ordinary request to the app passes: {out}")
    out = demo(*code, attack)
    check(out == "403", f"an attack on the app is stopped: {out}")
    rc, out = curl("--cacert", f"{W}/ca.crt", *code, f"https://id.{DOMAIN}{attack}", netns="ec-cli")
    check(out == "403", f"an attack on the sign-in service is stopped: {out}")
    out = demo("--resolve", f"demo.{DOMAIN}:443:{VARD_LAN}", *code, "/")
    check(out == "403", f"the app refuses a request past the firewall: {out}")
    rc, out = curl("--cacert", f"{W}/ca.crt", "--resolve", f"id.{DOMAIN}:443:10.20.0.10", *code, f"https://id.{DOMAIN}/", netns="ec-cli", timeout=5)
    check(rc != 0 and out == "000", f"the sign-in service cannot be reached past the firewall: curl {rc}, {out}")

    api("PUT", "/api/apps/waf/demo", {"mode": "off"})
    wait_settled("the app's protection is turned off", 600)
    out = demo(*code, attack)
    check(out != "403", f"without protection the app gets the request: {out}")
    api("PUT", "/api/apps/waf/demo", {"mode": ""})
    wait_settled("the app's protection is back", 600)
    out = demo(*code, attack)
    check(out == "403", f"the attack is stopped again: {out}")


def change_proposal():
    step("a change proposal is merged, and the conductor answers git (ADR 0045)")
    url = f"https://git.{DOMAIN}:8443/company.git/info/refs?service=git-upload-pack"
    rc, out = curl("--cacert", f"{W}/ca.crt", "-o", "/dev/null", "-w", "%{http_code}", url, netns="ec-cli")
    check(out == "401", f"git answers with the company's certificate and asks for a key: curl {rc}, HTTP {out}")
    now = api("GET", "/api/miljo")
    text = now["fil"]
    changed = re.sub(r"(?m)^( *)- name: intranat$",
                     r"\1- name: proposal\n\1  type: A\n\1  value: 10.20.0.51\n\g<0>", text)
    check(changed != text, "company.yaml has the DNS records")
    p = api("POST", "/api/miljo/proposals", {"title": "Add proposal to the DNS", "description": "From the test.",
                                             "base": now["head"], "file": changed})
    review = p.get("review") or {}
    check(review.get("ok") and len(review.get("changes") or []) == 1, f"the proposal is reviewed: {review}")
    p = api("POST", f"/api/miljo/proposals/{p['number']}/merge", {"head": p["head"]})
    check(p["state"] == "merged", f"the proposal is merged: {p['state']}")
    wait_settled("the proposal", 600)
    out = ns("ec-cli", f"busybox nslookup proposal.{DOMAIN}", check=False)
    check("10.20.0.51" in out, f"the new name is in the DNS: {out[-120:]!r}")


def remove_apps():
    step("the company's own apps are removed")
    for app in api("GET", "/api/apps")["apps"]:
        api("DELETE", f"/api/apps/app/{app['name']}")
    wait_settled("the apps are removed", 600)
    left = [w["name"] for h in api("GET", "/api/datorer").get("hosts") or [] for w in h.get("workloads") or []
            if w["name"].startswith("app")]
    check(not left, f"no app is left on the host: {left}")
    out = ns("ec-adm", f"busybox nslookup demo.{DOMAIN} {ROUTER}", check=False)
    check(VARD_LAN not in out and WAF not in out, f"demo.{DOMAIN} is gone from the DNS")
    no_deviations()


def internet_test():
    step("the Internet page: test from the host's WAN card and through the router")
    r = api("POST", "/api/internet", {})
    for c in r["checks"]:
        info(f"{c['title']}: {c['state']} {c.get('detail', '')}")
    # The rest depends on the internet outside the test.
    got = {c["id"]: c["state"] for c in r["checks"]}
    for c in ["cable", "address", "gateway"]:
        check(got.get(c) == "ok", f"the internet test: {c} is {got.get(c)}")
    check("router" in got and "company-dns" in got, "the internet test includes the router and the company's DNS")


def security_updates():
    step("the Updates page: every machine installs its security updates")
    api("PUT", "/api/updates/schedule", {"every": "6h", "at": "04:15"})
    api("POST", "/api/updates/look")
    wait_for(lambda: not api("GET", "/api/updates")["looking"], "the security updates are done", 2400)
    v = api("GET", "/api/updates")
    machines = {h["name"]: h.get("security") for h in v["hosts"]}
    if v.get("self"):
        machines["dirigent"] = v["self"]
    for name, s in machines.items():
        check(s and s.get("lastUpgrade") and not s.get("upgradeError"), f"security updates on {name}: {s}")
    check(any("/" in c["name"] for c in v["components"]), f"the page shows the images that were checked: {v['components']}")


def client(pw, chat="chat"):
    step("Anna's computer: DHCP, DNS, internet and LDAP")
    script = f"{W}/udhcpc.sh"
    open(script, "w").write("""#!/bin/sh
case "$1" in bound|renew)
  ip addr flush dev "$interface"
  ip addr add "$ip/$mask" dev "$interface"
  ip route add default via "$router"
  { echo "search $domain"; for d in $dns; do echo "nameserver $d"; done; } > /etc/resolv.conf
  echo "got $ip/$mask gateway $router dns $dns domain $domain";;
esac
""")
    os.chmod(script, 0o755)
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 10 -s {script}", check=False)
    got = [line for line in out.splitlines() if line.startswith("got")]
    check(bool(got) and f"gateway {ROUTER}" in got[0] and DOMAIN in got[0], f"DHCP: {got[0] if got else out[-300:]}")
    for name, want in [(f"ldap.{DOMAIN}", ROUTER), (f"{chat}.{DOMAIN}", "10.20.0."), ("www.internet.test", ISP)]:
        out = ns("ec-cli", f"busybox nslookup {name}", check=False)
        addrs = re.findall(r"Address:\s+([0-9.]+)", out)
        check(bool(addrs) and addrs[-1].startswith(want), f"DNS: {name} -> {addrs[-1] if addrs else '?'}")
    out = ns("ec-cli", "busybox wget -T 10 -qO- http://www.internet.test/", check=False)
    check("Hello from the internet" in out, "internet through the firewall")
    dn = f"uid=anna.svensson,ou=people,{','.join('dc=' + p for p in DOMAIN.split('.'))}"
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "ldapwhoami", "-x", "-H", f"ldap://ldap.{DOMAIN}", "-D", dn, "-w", pw],
                       capture_output=True, text=True)
    check(r.returncode == 0, f"LDAP-inloggning: {(r.stdout + r.stderr).strip()[:120]}")
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "ldapwhoami", "-x", "-H", f"ldap://ldap.{DOMAIN}", "-D", dn, "-w", "wrong"],
                       capture_output=True, text=True)
    check(r.returncode != 0, "LDAP refuses a wrong password")


def browser(pw):
    step("Anna's browser: chat with passkey, VPN device, the vault and socd")
    home = f"{W}/klient-hem"
    os.makedirs(f"{home}/.pki/nssdb", exist_ok=True)
    rc, _ = curl("-sf", f"{GUI}/foretags-ca.crt", "-o", f"{W}/ca.crt", netns="ec-cli")
    if not check(rc == 0, "the company's CA fetched from the conductor"):
        return {}
    sh(f"certutil -d sql:{home}/.pki/nssdb -N --empty-password")
    sh(f"certutil -d sql:{home}/.pki/nssdb -A -n company -t C,, -i {W}/ca.crt")
    out_file = f"{W}/webblasare.json"
    env = ["env", "-i", f"PATH={os.environ['PATH']}", f"HOME={home}", f"NODE_PATH={sh('npm root -g', check=False)}",
           f"PLAYWRIGHT_BROWSERS_PATH={os.environ.get('PLAYWRIGHT_BROWSERS_PATH', '')}"]
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", *env, "node", os.path.join(os.path.dirname(os.path.abspath(__file__)), "webblasare.js"),
                        DOMAIN, "anna.svensson", pw, f"{W}/bilder", f"{W}/wg-anna.conf", out_file], text=True, timeout=900)
    res = json.load(open(out_file)) if os.path.exists(out_file) else {}
    for c in res.get("checks", []):
        check(c["ok"], c["what"])
    check(r.returncode == 0 and res.get("done"), "the browser part passed")
    return json.load(open(out_file + ".hemlig")) if os.path.exists(out_file + ".hemlig") else {}


def wifi(pw, secret):
    step("Wi-Fi: the access point asks RADIUS (EAP-TTLS/PAP)")
    if not check(bool(secret), "the RADIUS secret fetched from the vault"):
        return
    for who, p, want in [("anna.svensson", pw, "SUCCESS"), ("anna.svensson", "wrong-password", "FAILURE")]:
        open(f"{W}/eap.conf", "w").write(f"""network={{
    key_mgmt=WPA-EAP
    eap=TTLS
    identity="{who}"
    anonymous_identity="anonymous"
    password="{p}"
    phase2="auth=PAP"
    ca_cert="{W}/ca.crt"
    domain_suffix_match="radius.{DOMAIN}"
}}
""")
        out = ns("ec-cli", f"eapol_test -c {W}/eap.conf -a {ROUTER} -p 1812 -s '{secret}' -t 15", check=False)
        got = out.strip().splitlines()[-1] if out.strip() else ""
        check(got == want, f"Wi-Fi with {'the right' if p == pw else 'a wrong'} password: {got}")


def internet():
    step("internet: the firewall and the VPN")
    # The address the host got from the internet provider, which the conductor suggested
    # for the VPN. The lease file can have several entries for the same card (USB boot
    # and installed machine).
    wan = ANSWERED.get("vpn.address", "")
    leases = re.findall(rf"\S+ {MAC_VARD_WAN} ([0-9.]+) ", open(f"{W}/dnsmasq.leases").read())
    if not check(wan in leases, f"the host's WAN address {wan or '?'} comes from the internet provider ({', '.join(leases)})"):
        return
    sh(f"ip -n ec-inet route add 10.20.0.0/24 via {wan}")
    for what, cmd in [("the conductor's GUI", f"curl -s -m 5 {GUI}/"),
                      ("LDAP on the host", f"ldapwhoami -x -H ldap://{wan} -o nettimeout=5"),
                      ("the company's own app", f"curl -sk -m 5 https://{wan}/"),
                      ("the host agent's API", f"curl -sk -m 5 https://{wan}:7443/")]:
        r = subprocess.run(f"ip netns exec ec-inet {cmd}", shell=True, capture_output=True, text=True)
        check(r.returncode != 0, f"from the internet, {what} is blocked")
    sh(f"ip -n ec-inet route del 10.20.0.0/24 via {wan}")

    if not check(os.path.exists(f"{W}/wg-anna.conf"), "the VPN configuration exists"):
        return
    conf = open(f"{W}/wg-anna.conf").read()
    endpoint = re.search(r"Endpoint\s*=\s*(\S+)", conf)
    check(bool(endpoint) and endpoint.group(1).startswith(wan + ":"), f"the VPN address is the host's WAN address: {endpoint.group(1) if endpoint else '?'}")
    addr = [line.split("=", 1)[1].strip() for line in conf.splitlines() if line.startswith("Address")][0]
    open(f"{W}/wg-anna.wg", "w").write("\n".join(line for line in conf.splitlines() if not line.startswith(("Address", "DNS"))) + "\n")
    os.chmod(f"{W}/wg-anna.wg", 0o600)
    ns("ec-inet", "ip link add wg0 type wireguard")
    ns("ec-inet", f"wg setconf wg0 {W}/wg-anna.wg")
    ns("ec-inet", f"ip addr add {addr} dev wg0")
    ns("ec-inet", "ip link set wg0 up")
    ns("ec-inet", "ip route add 10.20.0.0/24 dev wg0")
    out = ns("ec-inet", f"busybox nslookup chat.{DOMAIN} {ROUTER}", check=False)
    ips = re.findall(r"Address:\s+([0-9.]+)", out)
    check(bool(ips) and ips[-1].startswith("10.20.0."), f"the company's DNS through the VPN: chat.{DOMAIN} -> {ips[-1] if ips else '?'}")
    if ips:
        rc, out = curl("--cacert", f"{W}/ca.crt", "--resolve", f"chat.{DOMAIN}:443:{ips[-1]}",
                       f"https://chat.{DOMAIN}/healthz", netns="ec-inet", timeout=20)
        check(rc == 0 and out.strip() == "ok", f"the chat through the VPN: {out[:80]}")
    out = demo("--resolve", f"demo.{DOMAIN}:443:{WAF}", "/", netns="ec-inet")
    check(APP_SECRET in out, f"the company's own app through the VPN: {out[:80]!r}")


def finish(t0):
    step("resultat")
    info(f"total time {int(time.time() - t0)} s, logs and screenshots in {W}")
    if failures:
        print(f"\n{len(failures)} checks failed:", flush=True)
        for f in failures:
            print(f"  - {f}", flush=True)
        sys.exit(1)
    print("\nEverything works: the company is rebuilt from the USB stick.", flush=True)


def console_tails():
    """Prints the end of the console logs, because the CI log is often all you see."""
    for f in sorted(os.listdir(W)) if os.path.isdir(W) else []:
        if f.startswith("konsol-") and f.endswith(".log"):
            text = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", open(f"{W}/{f}", errors="replace").read()).replace("\r", "")
            lines = [line for line in text.splitlines() if line.strip()]
            print(f"\n----- end of {f} -----\n" + "\n".join(lines[-60:]), flush=True)


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        if e.code not in (0, None):
            console_tails()
        raise
    finally:
        for name, vm in vms.items():
            if vm.p.poll() is None:
                open(f"{W}/konsol-{name}-slut.txt", "w").write(vm.all[-20000:])
        if "--keep" not in sys.argv and "--behall" not in sys.argv:
            cleanup()
