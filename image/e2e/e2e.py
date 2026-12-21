#!/usr/bin/env python3
"""Hela återställningen från USB-minnet, från början till slut, i QEMU.

Startar den riktiga USB-imagen (out/emergencycompany.raw) två gånger och
installerar en dirigent och en värd, precis som en tekniker gör på plats.
Sedan körs hela planen via dirigentens API, och resultatet kontrolleras från
en klient i det nya nätet och från "internet":

    ec-wan (brygga, 198.51.100.1 = "internetleverantören": DHCP, DNS, NAT ut)
       |              \\
       |               ec-inet  198.51.100.200 (Anna på ett café)
       | WAN (DHCP)
    vard1  värd i QEMU, blir router: LAN 10.20.0.2 (+ .1 och tjänsteadresser)
       | LAN
    ec-lan (brygga = företagets switch)
       |              |                 |
    dirigent        ec-adm            ec-cli
    10.20.0.3       10.20.0.4         DHCP
    (QEMU)          (teknikerns       (Annas dator)
                     webbläsare)

Kontrollerna:

  * installation från USB-minnet av båda rollerna, start från disk;
  * parning med koden från värdens skärm och inloggning i dirigenten med
    koden från dirigentens skärm;
  * hela planen blir klar (nät, katalog, PKI, inloggning, valv, RADIUS, VPN,
    chatt, socd och allt som läggs till senare);
  * klienten får adress via DHCP, slår upp namn, når internet och loggar in
    mot LDAP;
  * i webbläsaren: chatten med lösenord, sedan passkey, sedan bara passkey;
    VPN-enhet från självbetjäningen; delade lösenord ur valvet; loggar i socd;
  * Wi-Fi-inloggning med EAP-TTLS mot RADIUS (rätt och fel lösenord);
  * brandväggen stoppar trafik från internet, och VPN:et släpper in;
  * miljön byggs från en foretaget.yaml (ADR 0022): planen frågar inte om
    det som står i filen, användaren och DNS-posten i filen finns, och en ny
    avstämning efteråt ändrar ingenting och hittar inga avvikelser.

Kräver root, KVM (fungerar utan men tar timmar), qemu-system-x86, OVMF,
dnsmasq, iptables, busybox, ldap-utils, eapoltest, wireguard-tools,
libnss3-tools och Node med Playwright (Chromium). Kör från repots rot efter
`sudo make image`:

    sudo -E python3 image/e2e/e2e.py

Loggar, konsolutskrifter och skärmbilder hamnar i $EC_E2E_DIR
(standard /tmp/ec-e2e). Med --behall lämnas maskinerna och nätet kvar.

Med --samma-maskin installeras dirigent och värd på en och samma maskin
(ADR 0023): vard1 med rollen "Dirigent och värd på samma maskin", GUI:t på
10.20.0.2 och ingen parningskod att läsa av.
"""
import codecs
import json
import os
import re
import shutil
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
SLOW = 1 if KVM else 10  # tidsgränser utan KVM

DOMAIN = "exempel.se"
SAMMA = "--samma-maskin" in sys.argv
VARD_LAN = "10.20.0.2"
DIRIGENT = VARD_LAN if SAMMA else "10.20.0.3"
ROUTER = "10.20.0.1"
ADM = "10.20.0.4"
ISP = "198.51.100.1"
CAFE = "198.51.100.200"
GUI = f"http://{DIRIGENT}:8080"

MAC_DIR = "52:54:00:20:00:03"
MAC_VARD_LAN = "52:54:00:20:00:02"
MAC_VARD_WAN = "52:54:00:51:00:02"

NETNS = ["ec-adm", "ec-cli", "ec-inet"]
LINKS = ["ec-lan", "ec-wan", "ec-dir0", "ec-vlan0", "ec-vwan0", "ec-adm0", "ec-cli0", "ec-inet0"]
IPT = [  # (tabell, regel) som läggs till och tas bort
    ("nat", f"POSTROUTING -s 198.51.100.0/24 ! -o ec-wan -j MASQUERADE"),
    ("filter", "FORWARD -i ec-wan -j ACCEPT"),
    ("filter", "FORWARD -o ec-wan -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
]

# Svar på planens frågor. Frågor som inte finns här får sitt förslag, eller
# "No" för tillval (annars första valet), så att testet klarar nya steg
# utan att ändras.
ANSWERS = {
    "foretag.namn": "Exempel AB",
    "foretag.doman": DOMAIN,
    "natverk.subnat": "10.20.0.0/24",
    "m365.val": "No",
    # Windows-installationen testas för sig; här bara att planen klarar sig utan.
    "windows.hamta": "No, I will provide the ISO myself",
    "windows.media": "skip",
    "wifi.ssid": "Exempel",
}

# Företagsbeskrivningen som miljön byggs från. Planen ska inte fråga om det
# som står här.
FORETAGET = f"""version: 1
foretag:
  namn: Exempel AB
  doman: {DOMAIN}
natverk:
  subnat: 10.20.0.0/24
grupper:
  - namn: ekonomi
    beskrivning: Ekonomiavdelningen
anvandare:
  - anvandarnamn: anna.svensson
    fornamn: Anna
    efternamn: Svensson
    grupper: [ekonomi]
dns:
  poster:
    - namn: intranat
      typ: A
      varde: 10.20.0.50
"""
I_FILEN = ["foretag.namn", "foretag.doman", "natverk.subnat"]

ANSWERED = {}  # svaren som gavs, per fråga
procs = []
vms = {}
failures = []


# ---------------------------------------------------------------- hjälp

def step(msg):
    print(f"\n== {time.strftime('%H:%M:%S')} {msg}", flush=True)


def info(msg):
    print(f"   {msg}", flush=True)


def fail(msg):
    raise SystemExit(f"\nFEL: {msg}")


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
    """Registrerar en kontroll. Testet fortsätter så att alla fel syns."""
    info(f"{'OK  ' if ok else 'FEL '} {what}")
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
    fail(f"tidsgräns: {what}")


# ---------------------------------------------------------------- QEMU

class VM:
    """En QEMU-maskin med serieporten på stdin/stdout. En tråd läser
    utskriften hela tiden så att maskinen aldrig blockeras av en full pipe."""

    def __init__(self, name, mem, cpus, nics, drives, vars_file):
        self.name = name
        accel = ["-accel", "kvm", "-cpu", "host"] if KVM else ["-accel", "tcg"]
        args = ["qemu-system-x86_64", *accel, "-m", str(mem), "-smp", str(cpus), "-machine", "q35",
                "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
                "-drive", f"if=pflash,format=raw,file={vars_file}",
                "-display", "none", "-serial", "stdio", "-monitor", "none", "-device", "virtio-rng-pci"]
        for i, (tap, mac) in enumerate(nics):
            args += ["-netdev", f"tap,id=n{i},ifname={tap},script=no,downscript=no",
                     "-device", f"virtio-net-pci,netdev=n{i},mac={mac},romfile="]  # ingen nätverksboot
        args += drives
        self.log = open(f"{W}/konsol-{name}.log", "a")
        self.log.write(f"\n\n===== {time.strftime('%H:%M:%S')} {' '.join(args)}\n")
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.buf = ""
        self.all = ""
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        # Inkrementellt, så att tecken som å och ä inte delas mellan två läsningar.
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
                fail(f"{self.name}: QEMU avslutades medan vi väntade på {pattern!r}")
            time.sleep(0.2)
        fail(f"{self.name}: tidsgräns, väntade på {pattern!r}. Se {self.log.name}")

    def send(self, line):
        time.sleep(0.3)
        self.p.stdin.write((line + "\r").encode())
        self.p.stdin.flush()

    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()


def install(name, role, nics, disk_size, mem, address, gateway="", dns="", lan_mac=None):
    """Startar från USB-minnet och svarar på installationsprogrammets frågor."""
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
        vm.expect(r"Vilken roll ska maskinen ha\?.*?Välj: ", timeout=900)
        vm.send({"dirigent": "1", "vard": "2", "samma": "3"}[role])
        vm.expect(r"Vilken disk.*?1\) /dev/vda.*?Välj: ")
        vm.send("1")
        vm.expect(r"Värdnamn \[[a-z0-9-]+\]: ")
        vm.send(name)
        vm.expect(r"IP-adress\?.*?Välj: ")
        vm.send("1")  # statisk: nätet har ännu ingen DHCP
        vm.expect(r"Adress med prefix.*?: ")
        vm.send(address)
        vm.expect(r"Gateway.*?: ")
        vm.send(gateway)
        vm.expect(r"DNS-server.*?: ")
        vm.send(dns)
        if lan_mac:
            m = vm.expect(r"Vilket nätverkskort går till företagets nya nät \(LAN\)\?(.*?)Välj: ")
            opts = re.findall(r"(\d+)\) (\S+)\s+([0-9a-f:]{17})", m.group(1))
            choice = [n for n, _, mac in opts if mac == lan_mac]
            if not choice:
                fail(f"{name}: hittade inte LAN-kortet {lan_mac} bland {opts}")
            vm.send(choice[0])
        vm.expect(r"Skriv JA för att installera: ")
        vm.send("JA")
        vm.expect(r"Installationen är klar", timeout=1200)
    finally:
        vm.stop()
    info(f"{name}: installerad som {role}")
    # En ny maskin har inga startposter i NVRAM; firmware ska hitta disken själv.
    shutil.copy(OVMF_VARS, vars_file)
    return lambda: VM(name, mem, {"dirigent": 2, "vard": 3, "samma": 4}[role], nics,
                      ["-drive", f"if=virtio,format=raw,file={disk}"], vars_file)


# ---------------------------------------------------------------- nätet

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
    step("bygger nätet: företagets switch, internetleverantören och tre namnrymder")
    sh("modprobe tun", check=False)
    for br in ["ec-lan", "ec-wan"]:
        sh(f"ip link add {br} type bridge && ip link set {br} up")
    sh(f"ip addr add {ISP}/24 dev ec-wan")
    for tap, br in [("ec-dir0", "ec-lan"), ("ec-vlan0", "ec-lan"), ("ec-vwan0", "ec-wan")]:
        sh(f"ip tuntap add dev {tap} mode tap && ip link set {tap} master {br} up")
    # Dockers br_netfilter skulle annars skicka bryggad trafik genom
    # FORWARD-kedjan, där Docker har policyn DROP.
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
        if gw:
            sh(f"ip -n {n} route add default via {gw}")
        os.makedirs(f"/etc/netns/{n}", exist_ok=True)
        open(f"/etc/netns/{n}/resolv.conf", "w").write(f"nameserver {ISP}\n" if n == "ec-inet" else "")

    # Internetleverantören: DHCP och DNS på WAN, och en webbserver "på internet".
    upstream = "/run/systemd/resolve/resolv.conf" if os.path.exists("/run/systemd/resolve/resolv.conf") else "/etc/resolv.conf"
    bg(f"dnsmasq --no-daemon --conf-file=/dev/null --interface=ec-wan --bind-interfaces --except-interface=lo "
       f"--dhcp-range=198.51.100.50,198.51.100.99,12h --dhcp-option=option:router,{ISP} "
       f"--dhcp-leasefile={W}/dnsmasq.leases --resolv-file={upstream} "
       f"--address=/www.internet.test/{ISP} --log-dhcp", "dnsmasq.log")
    os.makedirs(f"{W}/www", exist_ok=True)
    open(f"{W}/www/index.html", "w").write("Hej från internet\n")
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
    if qid == "vard.kod":
        if code is None:
            fail("planen frågade efter parningskoden, men dirigent och värd på samma maskin ska paras ihop av sig själva")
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
    fail(f"okänd fråga utan förslag: {qid}: {q.get('prompt')}")


def run_plan(code):
    step("kör planen via dirigentens API")
    answered = set()
    started = time.time()
    last = ""
    while time.time() - started < 3600 * SLOW:
        steps = api("GET", "/api/steps")
        for s in steps:
            if s["state"] == "failed":
                dump_steps(steps)
                service_logs(s["id"])
                fail(f"steget {s['id']} misslyckades: {s.get('error')}")
            q = s.get("question")
            if q and q["id"] not in answered:
                v = answer_for(q, code)
                api("POST", "/api/answers", {"questionId": q["id"], "value": v})
                answered.add(q["id"])
                ANSWERED[q["id"]] = v
                info(f"{q['id']} = {'******' if q.get('secret') else v}")
        done = sum(s["state"] == "done" for s in steps)
        status = f"{done}/{len(steps)} klara, pågår: " + ", ".join(s["id"] for s in steps if s["state"] == "running")
        if status != last:
            info(f"[{int(time.time() - started):4}s] {status}")
            last = status
        if done == len(steps):
            dump_steps(steps)
            info(f"planen klar på {int(time.time() - started)} s")
            return steps
        time.sleep(3)
    dump_steps(api("GET", "/api/steps"))
    service_logs()
    fail("planen blev inte klar")


# Arbetslaster som hör till ett steg med ett annat namn.
STEP_WORKLOADS = {"chatt": ["mattermost", "mattermost-db"], "router": ["brandvagg"], "socd": ["socd"],
                  "klienthantering": ["klient"], "windeploy": ["deploy"], "filserver": ["filer"]}


def service_logs(step_id=None):
    """Sparar loggarna för alla tjänster via sidan Datorer, och skriver ut
    slutet av loggen för tjänsterna som hör till steget som misslyckades."""
    try:
        comp = api("GET", "/api/datorer")
    except SystemExit as e:
        info(f"kunde inte läsa /api/datorer: {e}")
        return
    os.makedirs(f"{W}/tjanster", exist_ok=True)
    show = set(STEP_WORKLOADS.get(step_id, [step_id])) if step_id else set()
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
        sys.exit("kör som root")
    if not os.path.exists(IMAGE):
        sys.exit(f"{IMAGE} saknas, kör `sudo make image` först")
    if not KVM:
        print("Varning: ingen KVM, det här tar mycket lång tid", flush=True)
    for v in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]:
        os.environ.pop(v, None)
    cleanup()
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(f"{W}/bilder")
    network()
    t0 = time.time()

    if SAMMA:
        code, gui_code = install_samma()
    else:
        code, gui_code = install_tva()

    step("teknikern loggar in i dirigentens GUI")
    wait_for(lambda: curl(GUI + "/")[0] == 0, "dirigentens GUI svarar", 300)
    rc, out = curl("-c", f"{W}/cookies.txt", "-o", "/dev/null", "-w", "%{http_code}", "-d", f"code={gui_code}", GUI + "/login")
    check(out in ("200", "302", "303"), f"inloggning med koden från skärmen (HTTP {out})")
    api("GET", "/api/steps")

    from_file()
    run_plan(code)
    info(f"från USB-minnet till färdig miljö: {int(time.time() - t0)} s")
    check_file()
    u = api("PUT", "/api/katalog/users/anna.svensson", {"givenName": "Anna", "surname": "Svensson", "newPassword": True})
    pw = u["password"]
    info("anna.svensson har fått ett lösenord via GUI:t")

    client(pw)
    secrets = browser(pw)
    wifi(pw, secrets.get("wifi-radius", ""))
    internet()
    finish(t0)


def install_tva():
    """Installerar en dirigent och en värd och läser av parningskoden på
    värdens skärm."""
    step("installerar från USB-minnet: dirigent och värd")
    t0 = time.time()
    boot = {}

    def inst(name, *a, **kw):
        try:
            boot[name] = install(name, *a, **kw)
        except SystemExit as e:
            print(e, flush=True)
    th = [threading.Thread(target=inst, args=("dirigent", "dirigent", [("ec-dir0", MAC_DIR)], 8, 3072, f"{DIRIGENT}/24"),
                           kwargs={"gateway": ROUTER, "dns": ROUTER}),
          threading.Thread(target=inst, args=("vard1", "vard", [("ec-vwan0", MAC_VARD_WAN), ("ec-vlan0", MAC_VARD_LAN)],
                                              24, 7168, f"{VARD_LAN}/24"), kwargs={"lan_mac": MAC_VARD_LAN})]
    for t in th:
        t.start()
    for t in th:
        t.join()
    if set(boot) != {"dirigent", "vard1"}:
        fail("installationen misslyckades, se konsolloggarna")
    info(f"installationerna tog {int(time.time() - t0)} s")

    step("startar de installerade maskinerna från disk")
    vms["vard1"] = boot["vard1"]()
    vms["dirigent"] = boot["dirigent"]()
    m = vms["vard1"].expect(r"Ange den här koden i dirigentens webbgränssnitt:\s+(\d{3}) (\d{3})", timeout=600)
    code = m.group(1) + m.group(2)
    info(f"värden visar parningskoden {m.group(1)} {m.group(2)}")
    m = vms["dirigent"].expect(r"Code to sign in:\s+(\d{4}) (\d{4})", timeout=600)
    gui_code = m.group(1) + m.group(2)
    info(f"dirigenten visar inloggningskoden {m.group(1)} {m.group(2)}")
    return code, gui_code


def install_samma():
    """Installerar dirigent och värd på samma maskin (ADR 0023). Ingen
    parningskod visas; dirigenten parar ihop sig med värden själv."""
    step("installerar från USB-minnet: dirigent och värd på samma maskin")
    t0 = time.time()
    boot = install("vard1", "samma", [("ec-vwan0", MAC_VARD_WAN), ("ec-vlan0", MAC_VARD_LAN)],
                   24, 9216, f"{VARD_LAN}/24", lan_mac=MAC_VARD_LAN)
    info(f"installationen tog {int(time.time() - t0)} s")

    step("startar den installerade maskinen från disk")
    vms["vard1"] = boot()
    m = vms["vard1"].expect(r"Kod för att logga in:\s+(\d{4}) (\d{4})", timeout=600)
    gui_code = m.group(1) + m.group(2)
    info(f"dirigenten visar inloggningskoden {m.group(1)} {m.group(2)}")
    return None, gui_code


def from_file():
    step("foretaget.yaml läses in innan planen körs")
    open(f"{W}/foretaget.yaml", "w").write(FORETAGET)
    rc, out = curl("-b", f"{W}/cookies.txt", "-X", "POST", "-H", "Content-Type: application/yaml",
                   "--data-binary", f"@{W}/foretaget.yaml", "-w", "\n%{http_code}", GUI + "/api/miljo/fil")
    out, _, code = out.rpartition("\n")
    if rc != 0 or code != "200":
        fail(f"POST /api/miljo/fil: curl {rc}, HTTP {code}: {out[:500]}")
    info(f"inläst som {json.loads(out)['commit'][:12]}")


def check_file():
    step("miljön stämmer med foretaget.yaml")
    asked = [q for q in I_FILEN if q in ANSWERED]
    check(not asked, f"planen frågade inte om det som står i filen ({', '.join(asked) or 'inget frågat'})")
    users = {u["uid"]: u for u in api("GET", "/api/katalog/users") or []}
    anna = users.get("anna.svensson") or {}
    check(anna.get("givenName") == "Anna", f"användaren i filen finns i katalogen: {anna.get('uid', 'saknas')}")
    groups = {g["cn"]: g for g in api("GET", "/api/katalog/groups") or []}
    check("anna.svensson" in (groups.get("ekonomi") or {}).get("members", []), "gruppen i filen finns, med anna.svensson")
    out = ns("ec-adm", f"busybox nslookup intranat.{DOMAIN} {ROUTER}", check=False)
    ips = re.findall(r"Address:\s+([0-9.]+)", out)
    check("10.20.0.50" in ips, f"DNS-posten i filen: intranat.{DOMAIN} -> {', '.join(ips) or '?'}")

    # En ny avstämning efteråt ska inte ändra något.
    def settled():
        a = api("GET", "/api/miljo/avstamningar")
        running = [x for x in a.get("lista") or [] if x.get("tillstand") == "running"]
        return a if a.get("main") and a["main"] == a.get("avstamd") and not running else None
    a = wait_for(settled, "avstämningen blir klar", 600)
    before = a["main"]
    api("POST", "/api/miljo/avstam")
    time.sleep(5)
    a = api("GET", "/api/miljo/avstamningar")
    check(a["main"] == before == a["avstamd"], f"en ny avstämning ändrar inget (main {a['main'][:12]}, avstämd {a['avstamd'][:12]})")
    steps = api("GET", "/api/steps")
    check(all(s["state"] == "done" for s in steps), "alla steg är fortfarande klara efter avstämningen")
    api("POST", "/api/miljo/avvikelser/kontrollera")
    d = api("GET", "/api/miljo/avvikelser")
    check(not d.get("lista"), f"inga avvikelser från filen: {[x['titel'] for x in d.get('lista') or []]}")
    check(not d.get("fel"), f"kontrollerna gick att köra: {d.get('fel')}")


def client(pw):
    step("Annas dator: DHCP, DNS, internet och LDAP")
    script = f"{W}/udhcpc.sh"
    open(script, "w").write("""#!/bin/sh
case "$1" in bound|renew)
  ip addr flush dev "$interface"
  ip addr add "$ip/$mask" dev "$interface"
  ip route add default via "$router"
  { echo "search $domain"; for d in $dns; do echo "nameserver $d"; done; } > /etc/resolv.conf
  echo "fick $ip/$mask gateway $router dns $dns domän $domain";;
esac
""")
    os.chmod(script, 0o755)
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 10 -s {script}", check=False)
    got = [line for line in out.splitlines() if line.startswith("fick")]
    check(bool(got) and f"gateway {ROUTER}" in got[0] and DOMAIN in got[0], f"DHCP: {got[0] if got else out[-300:]}")
    for name, want in [(f"ldap.{DOMAIN}", ROUTER), (f"chatt.{DOMAIN}", "10.20.0."), ("www.internet.test", ISP)]:
        out = ns("ec-cli", f"busybox nslookup {name}", check=False)
        addrs = re.findall(r"Address:\s+([0-9.]+)", out)
        check(bool(addrs) and addrs[-1].startswith(want), f"DNS: {name} -> {addrs[-1] if addrs else '?'}")
    out = ns("ec-cli", "busybox wget -T 10 -qO- http://www.internet.test/", check=False)
    check("Hej från internet" in out, "internet genom brandväggen")
    dn = f"uid=anna.svensson,ou=people,{','.join('dc=' + p for p in DOMAIN.split('.'))}"
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "ldapwhoami", "-x", "-H", f"ldap://ldap.{DOMAIN}", "-D", dn, "-w", pw],
                       capture_output=True, text=True)
    check(r.returncode == 0, f"LDAP-inloggning: {(r.stdout + r.stderr).strip()[:120]}")
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "ldapwhoami", "-x", "-H", f"ldap://ldap.{DOMAIN}", "-D", dn, "-w", "fel"],
                       capture_output=True, text=True)
    check(r.returncode != 0, "LDAP nekar fel lösenord")


def browser(pw):
    step("Annas webbläsare: chatt med passkey, VPN-enhet, valvet och socd")
    home = f"{W}/klient-hem"
    os.makedirs(f"{home}/.pki/nssdb", exist_ok=True)
    rc, _ = curl("-sf", f"{GUI}/foretags-ca.crt", "-o", f"{W}/ca.crt", netns="ec-cli")
    if not check(rc == 0, "företagets CA hämtad från dirigenten"):
        return {}
    sh(f"certutil -d sql:{home}/.pki/nssdb -N --empty-password")
    sh(f"certutil -d sql:{home}/.pki/nssdb -A -n foretaget -t C,, -i {W}/ca.crt")
    out_file = f"{W}/webblasare.json"
    env = ["env", "-i", f"PATH={os.environ['PATH']}", f"HOME={home}", f"NODE_PATH={sh('npm root -g', check=False)}",
           f"PLAYWRIGHT_BROWSERS_PATH={os.environ.get('PLAYWRIGHT_BROWSERS_PATH', '')}"]
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", *env, "node", os.path.join(os.path.dirname(os.path.abspath(__file__)), "webblasare.js"),
                        DOMAIN, "anna.svensson", pw, f"{W}/bilder", f"{W}/wg-anna.conf", out_file], text=True, timeout=900)
    res = json.load(open(out_file)) if os.path.exists(out_file) else {}
    for c in res.get("checks", []):
        check(c["ok"], c["what"])
    check(r.returncode == 0 and res.get("done"), "webbläsardelen gick igenom")
    return json.load(open(out_file + ".hemlig")) if os.path.exists(out_file + ".hemlig") else {}


def wifi(pw, secret):
    step("Wi-Fi: accesspunkten frågar RADIUS (EAP-TTLS/PAP)")
    if not check(bool(secret), "RADIUS-hemligheten hämtad ur valvet"):
        return
    for who, p, want in [("anna.svensson", pw, "SUCCESS"), ("anna.svensson", "fel-losenord", "FAILURE")]:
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
        check(got == want, f"Wi-Fi med {'rätt' if p == pw else 'fel'} lösenord: {got}")


def internet():
    step("internet: brandväggen och VPN")
    # Adressen värden fick av internetleverantören, som dirigenten föreslog
    # för VPN:et. Lease-filen kan ha flera poster för samma kort (USB-start
    # och installerad maskin).
    wan = ANSWERED.get("vpn.adress", "")
    leases = re.findall(rf"\S+ {MAC_VARD_WAN} ([0-9.]+) ", open(f"{W}/dnsmasq.leases").read())
    if not check(wan in leases, f"värdens WAN-adress {wan or '?'} kommer från internetleverantören ({', '.join(leases)})"):
        return
    sh(f"ip -n ec-inet route add 10.20.0.0/24 via {wan}")
    for what, cmd in [("dirigentens GUI", f"curl -s -m 5 {GUI}/"),
                      ("LDAP på värden", f"ldapwhoami -x -H ldap://{wan} -o nettimeout=5"),
                      ("värdagentens API", f"curl -sk -m 5 https://{wan}:7443/")]:
        r = subprocess.run(f"ip netns exec ec-inet {cmd}", shell=True, capture_output=True, text=True)
        check(r.returncode != 0, f"från internet stoppas {what}")
    sh(f"ip -n ec-inet route del 10.20.0.0/24 via {wan}")

    if not check(os.path.exists(f"{W}/wg-anna.conf"), "VPN-konfigurationen finns"):
        return
    conf = open(f"{W}/wg-anna.conf").read()
    endpoint = re.search(r"Endpoint\s*=\s*(\S+)", conf)
    check(bool(endpoint) and endpoint.group(1).startswith(wan + ":"), f"VPN-adressen är värdens WAN-adress: {endpoint.group(1) if endpoint else '?'}")
    addr = [line.split("=", 1)[1].strip() for line in conf.splitlines() if line.startswith("Address")][0]
    open(f"{W}/wg-anna.wg", "w").write("\n".join(line for line in conf.splitlines() if not line.startswith(("Address", "DNS"))) + "\n")
    os.chmod(f"{W}/wg-anna.wg", 0o600)
    ns("ec-inet", "ip link add wg0 type wireguard")
    ns("ec-inet", f"wg setconf wg0 {W}/wg-anna.wg")
    ns("ec-inet", f"ip addr add {addr} dev wg0")
    ns("ec-inet", "ip link set wg0 up")
    ns("ec-inet", "ip route add 10.20.0.0/24 dev wg0")
    out = ns("ec-inet", f"busybox nslookup chatt.{DOMAIN} {ROUTER}", check=False)
    ips = re.findall(r"Address:\s+([0-9.]+)", out)
    check(bool(ips) and ips[-1].startswith("10.20.0."), f"företagets DNS genom VPN: chatt.{DOMAIN} -> {ips[-1] if ips else '?'}")
    if ips:
        rc, out = curl("--cacert", f"{W}/ca.crt", "--resolve", f"chatt.{DOMAIN}:443:{ips[-1]}",
                       f"https://chatt.{DOMAIN}/api/v4/system/ping", netns="ec-inet", timeout=20)
        check(rc == 0 and '"OK"' in out, f"chatten genom VPN: {out[:80]}")


def finish(t0):
    step("resultat")
    info(f"total tid {int(time.time() - t0)} s, loggar och skärmbilder i {W}")
    if failures:
        print(f"\n{len(failures)} kontroller misslyckades:", flush=True)
        for f in failures:
            print(f"  - {f}", flush=True)
        sys.exit(1)
    print("\nAllt fungerar: företaget är återställt från USB-minnet.", flush=True)


def console_tails():
    """Skriver slutet av konsolloggarna, eftersom CI-loggen ofta är det enda man ser."""
    for f in sorted(os.listdir(W)) if os.path.isdir(W) else []:
        if f.startswith("konsol-") and f.endswith(".log"):
            text = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", open(f"{W}/{f}", errors="replace").read()).replace("\r", "")
            lines = [line for line in text.splitlines() if line.strip()]
            print(f"\n----- slutet av {f} -----\n" + "\n".join(lines[-60:]), flush=True)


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
        if "--behall" not in sys.argv:
            cleanup()
