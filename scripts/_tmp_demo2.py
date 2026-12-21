#!/usr/bin/env python3
"""Demo av fas 2 i nätverksnamnrymder, utan virtuella maskiner.

Bygger ett litet nät:

    ec-inet (198.51.100.1, "internet" med DNS och webbserver)
       |  wan0
    ec-rtr  värden: värdagent med Podman, br0 = 10.20.0.2/24
       |  br0 (switch)
    ec-dir  dirigent 10.20.0.3/24       ec-cli  klient utan adress

och kör sedan hela planen via dirigentens API: företag, nät, parning,
brandvägg, DNS, NTP, LDAP och DHCP. Till sist får klienten adress via DHCP,
slår upp namn, når internet genom brandväggen och loggar in mot LDAP.

Kräver root, iproute2, podman, busybox och ldap-utils. Kör från repots rot:

    sudo python3 scripts/demo-fas2.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

W = "/tmp/ec-demo-fas2"
NS = ["ec-inet", "ec-rtr", "ec-dir", "ec-cli"]
CONTAINERS = ["brandvagg", "dns", "ntp", "ldap", "dhcp"]
procs = []


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True, **kw)
    if check and r.returncode != 0:
        sys.exit(f"FEL: {cmd}\n{r.stdout}{r.stderr}")
    return r.stdout.strip()


def ns(name, cmd, **kw):
    return sh(f"ip netns exec {name} {cmd}", **kw)


def bg(name, cmd, log):
    f = open(f"{W}/{log}", "w")
    p = subprocess.Popen(f"exec ip netns exec {name} {cmd}", shell=True, stdout=f, stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def cgroup_mounts():
    cmds = []
    for line in open("/proc/self/mountinfo"):
        f = line.split()
        mnt, fstype = f[4], f[f.index("-") + 1]
        if mnt == "/sys/fs/cgroup" and fstype == "tmpfs":
            cmds.append("mount -t tmpfs tmpfs /sys/fs/cgroup")
        elif mnt.startswith("/sys/fs/cgroup") and fstype in ("cgroup", "cgroup2"):
            opts = ",".join(o for o in f[f.index("-") + 3].split(",") if o not in ("rw", "ro"))
            if mnt != "/sys/fs/cgroup":
                cmds.append(f"mkdir -p {mnt}")
            cmds.append(f"mount -t {fstype} -o {opts or 'defaults'} {fstype} {mnt}")
    return " && ".join(cmds) + " &&" if cmds else ""


def cleanup():
    for p in procs:
        p.terminate()
    for c in CONTAINERS:
        sh(f"podman rm -f ec-{c}", check=False)
    for n in NS:
        sh(f"ip netns del {n}", check=False)
    for n in ["ec-rtr", "ec-cli"]:
        shutil.rmtree(f"/etc/netns/{n}", ignore_errors=True)


def step(msg):
    print(f"\n== {msg}", flush=True)


def api(method, path, body=None):
    data = f"-d '{json.dumps(body)}' -H 'Content-Type: application/json'" if body is not None else ""
    out = ns("ec-dir", f"curl -s -b {W}/cookies.txt -X {method} {data} http://10.20.0.3:8080{path}")
    return json.loads(out) if out else None


def wait_question(qid, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        for s in api("GET", "/api/steps"):
            q = s.get("question")
            if q and q["id"] == qid:
                return q
            if s["state"] == "misslyckat":
                sys.exit(f"steget {s['id']} misslyckades: {s.get('error')}")
        time.sleep(1)
    sys.exit(f"frågan {qid} kom aldrig")


def answer(qid, value):
    wait_question(qid)
    r = subprocess.run(["ip", "netns", "exec", "ec-dir", "curl", "-s", "-b", f"{W}/cookies.txt", "-w", "%{http_code}", "-X", "POST",
                        "-H", "Content-Type: application/json", "-d", json.dumps({"questionId": qid, "value": value}),
                        "http://10.20.0.3:8080/api/answers"], text=True, capture_output=True)
    if not r.stdout.endswith("204"):
        sys.exit(f"svaret på {qid} godtogs inte: {r.stdout}")
    print(f"   {qid} = {value}")


def setup():
    """Bygger, startar nätet, värden och dirigenten och loggar in. Ger värdens parningskod."""
    if os.geteuid() != 0:
        sys.exit("kör som root")
    # Demonätet är slutet: en proxy från omgivningen skulle bara skicka
    # curl och Podman fel väg.
    for v in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]:
        os.environ.pop(v, None)
    cleanup()
    os.makedirs(W, exist_ok=True)
    for d in ["dir", "vard"]:
        shutil.rmtree(f"{W}/{d}", ignore_errors=True)

    step("bygger")
    env = dict(os.environ, CGO_ENABLED="0")
    for c in ["dirigent", "vardagent", "ec-svc"]:
        subprocess.run(["go", "build", "-o", f"{W}/bin/{c}", f"./cmd/{c}"], check=True, env=env)
    rootfs = f"{W}/rootfs"
    shutil.rmtree(rootfs, ignore_errors=True)
    for d in ["etc/ec", "etc/ssl/certs", "data", "proc", "sys", "dev", "tmp", "run"]:
        os.makedirs(f"{rootfs}/{d}")
    shutil.copy(f"{W}/bin/ec-svc", f"{rootfs}/ec-svc")
    if os.path.exists("bin/socd"):  # make socd
        shutil.copy("bin/socd", f"{rootfs}/socd")
    open(f"{rootfs}/etc/passwd", "w").write("root:x:0:0::/:/ec-svc\n")
    open(f"{rootfs}/etc/group", "w").write("root:x:0:\n")

    step("bygger nätet")
    for n in NS:
        sh(f"ip netns add {n}")
        sh(f"ip -n {n} link set lo up")
    sh("ip link add wan0 netns ec-rtr type veth peer name up0 netns ec-inet")
    sh("ip -n ec-rtr link add br0 type bridge")
    sh("ip link add p-dir netns ec-rtr type veth peer name eth0 netns ec-dir")
    sh("ip link add p-cli netns ec-rtr type veth peer name eth0 netns ec-cli")
    for p in ["p-dir", "p-cli"]:
        sh(f"ip -n ec-rtr link set {p} master br0 up")
    sh("ip -n ec-inet addr add 198.51.100.1/24 dev up0 && ip -n ec-inet link set up0 up")
    sh("ip -n ec-rtr addr add 198.51.100.2/24 dev wan0 && ip -n ec-rtr link set wan0 up")
    sh("ip -n ec-rtr route add default via 198.51.100.1")
    sh("ip -n ec-rtr addr add 10.20.0.2/24 dev br0 && ip -n ec-rtr link set br0 up")
    sh("ip -n ec-dir addr add 10.20.0.3/24 dev eth0 && ip -n ec-dir link set eth0 up")
    sh("ip -n ec-cli link set eth0 up")
    # Internetleverantörens DNS som värden fått, som systemd-resolved skulle ha det.
    os.makedirs("/etc/netns/ec-rtr", exist_ok=True)
    open("/etc/netns/ec-rtr/resolv.conf", "w").write("nameserver 198.51.100.1\n")

    step("startar 'internet': DNS för internet.test och en webbserver")
    os.makedirs(f"{W}/inet/cfg", exist_ok=True)
    json.dump({"listen": "198.51.100.1:53", "zones": [{"name": "internet.test", "records": [
        {"name": "www", "type": "A", "value": "198.51.100.1"}]}]}, open(f"{W}/inet/cfg/config.json", "w"))
    bg("ec-inet", f"env EC_CONFIG_DIR={W}/inet/cfg EC_DATA_DIR={W}/inet {W}/bin/ec-svc dns", "inet-dns.log")
    os.makedirs(f"{W}/inet/www", exist_ok=True)
    open(f"{W}/inet/www/index.html", "w").write("Hej från internet\n")
    bg("ec-inet", f"busybox httpd -f -p 198.51.100.1:80 -h {W}/inet/www", "inet-www.log")

    step("startar värdagent och dirigent")
    # `ip netns exec` monterar om /sys, så cgroup-hierarkierna som Podman
    # behöver monteras igen inne i namnrymden.
    bg("ec-rtr", f"sh -c '{cgroup_mounts()} exec env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy {W}/bin/vardagent -state-dir {W}/vard -service-rootfs {rootfs}'", "vardagent.log")
    bg("ec-dir", f"{W}/bin/dirigent -listen 10.20.0.3:8080 -state-dir {W}/dir", "dirigent.log")
    code = None
    for _ in range(30):
        time.sleep(1)
        m = re.search(r"(\d{3}) (\d{3})", open(f"{W}/vardagent.log").read())
        if m:
            code = m.group(1) + m.group(2)
            break
    if not code:
        sys.exit("värden visade ingen parningskod")
    print(f"   värdens parningskod: {code}")

    step("loggar in i dirigentens GUI med koden från skärmen")
    gui_code = None
    for _ in range(30):
        m = re.search(r"Kod för att logga in:\s+(\d{4}) (\d{4})", open(f"{W}/dirigent.log").read())
        if m:
            gui_code = m.group(1) + m.group(2)
            break
        time.sleep(1)
    if not gui_code:
        sys.exit("dirigenten visade ingen inloggningskod")
    ns("ec-dir", f"curl -s -c {W}/cookies.txt -d code={gui_code} http://10.20.0.3:8080/login")
    print(f"   kod {gui_code[:4]} {gui_code[4:]}, inloggad")
    return code


def answer_network(code):
    step("kör planen via dirigentens API")
    answer("start.val", "Börja från blankt papper")
    answer("foretag.namn", "Exempel AB")
    answer("foretag.doman", "exempel.se")
    answer("vard.kod", code)
    q = wait_question("natverk.subnat")
    print(f"   förslag för nätet från installationens adresser: {q.get('default')}")
    answer("natverk.subnat", q["default"])
    q = wait_question("natverk.lan")
    print(f"   val för LAN: {q['choices']}, förslag {q.get('default')}")
    answer("natverk.lan", q["default"])
    q = wait_question("natverk.wan")
    answer("natverk.wan", q["default"])


def wait_plan(timeout=300):
    end = time.time() + timeout
    while time.time() < end:
        steps = api("GET", "/api/steps")
        failed = [s for s in steps if s["state"] == "misslyckat"]
        if failed:
            sys.exit(f"steget {failed[0]['id']} misslyckades: {failed[0].get('error')}")
        if all(s["state"] == "klart" for s in steps if s["id"] in ("start","foretag","vard","natverk","router","dns","ntp","dhcp","ldap","pki","idp","socd","filserver","radius","chatt")):
            break
        time.sleep(2)
    else:
        for s in steps: print(s["id"], s["state"], (s.get("question") or {}).get("id"), s.get("message","")[:150])
        sys.exit("planen blev inte klar")
    for s in steps:
        print(f"   {s['state']:6}  {s['title']}: {s.get('message', '')}")


def add_user():
    step("lägger till en användare via GUI:ts API")
    u = api("PUT", "/api/katalog/users/anna.svensson", {"givenName": "Anna", "surname": "Svensson", "newPassword": True})
    print(f"   anna.svensson fick lösenordet {u['password']}")
    return u


def client_dhcp():
    step("klienten: DHCP")
    script = f"{W}/udhcpc.sh"
    open(script, "w").write("""#!/bin/sh
case "$1" in bound|renew)
  ip addr flush dev "$interface"
  ip addr add "$ip/$mask" dev "$interface"
  ip route add default via "$router"
  { echo "search $domain"; for d in $dns; do echo "nameserver $d"; done; } > /etc/resolv.conf
  echo "fick $ip/$mask, gateway $router, DNS $dns, NTP $ntpsrv, domän $domain";;
esac
""")
    os.chmod(script, 0o755)
    os.makedirs("/etc/netns/ec-cli", exist_ok=True)
    open("/etc/netns/ec-cli/resolv.conf", "w").write("")
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 5 -O ntpsrv -s {script}")
    print("   " + [line for line in out.splitlines() if line.startswith("fick")][0])


def main():
    code = setup()
    answer_network(code)
    wait_plan()
    u = add_user()
    client_dhcp()

    step("klienten: DNS")
    for name in ["ldap.exempel.se", "www.internet.test"]:
        out = ns("ec-cli", f"busybox nslookup {name}")
        print(f"   {name} -> {re.findall(r'Address: ([0-9.]+)', out)[-1]}")

    step("klienten: internet genom brandväggen")
    print("   " + ns("ec-cli", "busybox wget -qO- http://www.internet.test/"))

    step("klienten: inloggning mot LDAP")
    dn = "uid=anna.svensson,ou=people,dc=exempel,dc=se"
    ns("ec-cli", f"ldapwhoami -x -H ldap://ldap.exempel.se -D {dn} -w '{u['password']}'")
    out = ns("ec-cli", f"ldapsearch -LLL -x -H ldap://ldap.exempel.se -D {dn} -w '{u['password']}' -b {dn} cn mail")
    print("   inloggad som anna.svensson, katalogen svarar: " + " | ".join(out.splitlines()[1:]))
    r = ns("ec-cli", "ldapwhoami -x -H ldap://ldap.exempel.se -D uid=anna.svensson,ou=people,dc=exempel,dc=se -w fel-losenord 2>&1", check=False)
    print("   fel lösenord: " + r.splitlines()[0])

    step("internet: försöker nå företagets nät och värdens tjänster")
    sh("ip -n ec-inet route add 10.20.0.0/24 via 198.51.100.2")
    for what, cmd in [("dirigentens GUI 10.20.0.3:8080", "busybox wget -T 3 -qO- http://10.20.0.3:8080/"),
                      ("LDAP på värden 198.51.100.2:389", "ldapwhoami -x -H ldap://198.51.100.2 -o nettimeout=3"),
                      ("värdagentens API 198.51.100.2:7443", "curl -sk -m 3 https://198.51.100.2:7443/")]:
        r = subprocess.run(f"ip netns exec ec-inet {cmd}", shell=True, capture_output=True, text=True)
        print(f"   {what}: {'STOPPAD' if r.returncode != 0 else 'NÅDDES (fel!)'}")
        if r.returncode == 0:
            sys.exit("brandväggen släppte igenom trafik från internet")
    print("\nDemo klar. Loggar i " + W)


if __name__ == "__main__":
    try:
        main()
    finally:
        if "--behall" not in sys.argv:
            cleanup()
