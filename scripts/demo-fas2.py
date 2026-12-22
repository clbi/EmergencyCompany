#!/usr/bin/env python3
"""Demo of phase 2 in network namespaces, without virtual machines.

Builds a small network:

    ec-inet (198.51.100.1, "the internet" with DNS and a web server)
       |  wan0
    ec-rtr  the host: host agent with Podman, br0 = 10.20.0.2/24
       |  br0 (switch)
    ec-dir  conductor 10.20.0.3/24      ec-cli  client without an address

and then runs the whole plan via the conductor's API: company, network, pairing,
firewall, DNS, NTP, LDAP and DHCP. Finally the client gets an address via DHCP,
looks up names, reaches the internet through the firewall and signs in to LDAP.

Needs root, iproute2, podman, busybox and ldap-utils. Run from the repo root:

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
# The zones in the internet's DNS.
ZONES = [{"name": "internet.test", "records": [{"name": "www", "type": "A", "value": "198.51.100.1"}]}]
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
            if s["state"] == "failed":
                sys.exit(f"the step {s['id']} failed: {s.get('error')}")
        time.sleep(1)
    sys.exit(f"the question {qid} never came")


def answer(qid, value):
    wait_question(qid)
    r = subprocess.run(["ip", "netns", "exec", "ec-dir", "curl", "-s", "-b", f"{W}/cookies.txt", "-w", "%{http_code}", "-X", "POST",
                        "-H", "Content-Type: application/json", "-d", json.dumps({"questionId": qid, "value": value}),
                        "http://10.20.0.3:8080/api/answers"], text=True, capture_output=True)
    if not r.stdout.endswith("204"):
        sys.exit(f"the answer to {qid} was not accepted: {r.stdout}")
    print(f"   {qid} = {value}")


def setup():
    """Builds and starts the network, the host and the conductor and signs in. Returns the host's pairing code."""
    if os.geteuid() != 0:
        sys.exit("run as root")
    # The demo network is closed: a proxy from the surroundings would only send
    # curl and Podman the wrong way.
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
    if os.path.exists("bin/cccp-server"):  # make cccp
        shutil.copy("bin/cccp-server", f"{rootfs}/cccp-server")
    open(f"{rootfs}/etc/passwd", "w").write("root:x:0:0::/:/ec-svc\n")
    open(f"{rootfs}/etc/group", "w").write("root:x:0:\n")

    step("building the network")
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
    # The internet provider's DNS that the host got, as systemd-resolved would have it.
    os.makedirs("/etc/netns/ec-rtr", exist_ok=True)
    open("/etc/netns/ec-rtr/resolv.conf", "w").write("nameserver 198.51.100.1\n")

    step("starting 'the internet': DNS for internet.test and a web server")
    os.makedirs(f"{W}/inet/cfg", exist_ok=True)
    json.dump({"listen": "198.51.100.1:53", "zones": ZONES}, open(f"{W}/inet/cfg/config.json", "w"))
    bg("ec-inet", f"env EC_CONFIG_DIR={W}/inet/cfg EC_DATA_DIR={W}/inet {W}/bin/ec-svc dns", "inet-dns.log")
    os.makedirs(f"{W}/inet/www", exist_ok=True)
    open(f"{W}/inet/www/index.html", "w").write("Hello from the internet\n")
    bg("ec-inet", f"busybox httpd -f -p 198.51.100.1:80 -h {W}/inet/www", "inet-www.log")

    step("starting the host agent and the conductor")
    # `ip netns exec` remounts /sys, so the cgroup hierarchies Podman
    # needs are mounted again inside the namespace.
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
        sys.exit("the host showed no pairing code")
    print(f"   the host's pairing code: {code}")

    step("signing in to the conductor's GUI with the code from the screen")
    gui_code = None
    for _ in range(30):
        m = re.search(r"Code to sign in:\s+(\d{4}) (\d{4})", open(f"{W}/dirigent.log").read())
        if m:
            gui_code = m.group(1) + m.group(2)
            break
        time.sleep(1)
    if not gui_code:
        sys.exit("the conductor showed no sign-in code")
    ns("ec-dir", f"curl -s -c {W}/cookies.txt -d code={gui_code} http://10.20.0.3:8080/login")
    print(f"   kod {gui_code[:4]} {gui_code[4:]}, inloggad")
    return code


def answer_network(code):
    step("running the plan via the conductor's API")
    answer("start.choice", "Start from a blank slate")
    answer("company.name", "Exempel AB")
    answer("company.domain", "exempel.se")
    answer("host.code", code)
    q = wait_question("network.subnet")
    print(f"   suggestion for the network from the installation's addresses: {q.get('default')}")
    answer("network.subnet", q["default"])
    q = wait_question("network.lan")
    print(f"   choices for LAN: {q['choices']}, suggestion {q.get('default')}")
    answer("network.lan", q["default"])
    q = wait_question("network.wan")
    answer("network.wan", q["default"])


def wait_plan(timeout=300):
    end = time.time() + timeout
    while time.time() < end:
        steps = api("GET", "/api/steps")
        failed = [s for s in steps if s["state"] == "failed"]
        if failed:
            sys.exit(f"the step {failed[0]['id']} failed: {failed[0].get('error')}")
        if all(s["state"] == "done" for s in steps):
            break
        time.sleep(2)
    else:
        sys.exit("the plan did not finish")
    for s in steps:
        print(f"   {s['state']:6}  {s['title']}: {s.get('message', '')}")


def add_user():
    step("adding a user via the GUI's API")
    u = api("PUT", "/api/katalog/users/anna.svensson", {"givenName": "Anna", "surname": "Svensson", "newPassword": True})
    print(f"   anna.svensson got the password {u['password']}")
    return u


def client_dhcp():
    step("the client: DHCP")
    script = f"{W}/udhcpc.sh"
    open(script, "w").write("""#!/bin/sh
case "$1" in bound|renew)
  ip addr flush dev "$interface"
  ip addr add "$ip/$mask" dev "$interface"
  ip route add default via "$router"
  { echo "search $domain"; for d in $dns; do echo "nameserver $d"; done; } > /etc/resolv.conf
  echo "got $ip/$mask, gateway $router, DNS $dns, NTP $ntpsrv, domain $domain";;
esac
""")
    os.chmod(script, 0o755)
    os.makedirs("/etc/netns/ec-cli", exist_ok=True)
    open("/etc/netns/ec-cli/resolv.conf", "w").write("")
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 5 -O ntpsrv -s {script}")
    print("   " + [line for line in out.splitlines() if line.startswith("got")][0])


def main():
    code = setup()
    answer_network(code)
    wait_plan()
    u = add_user()
    client_dhcp()

    step("the client: DNS")
    for name in ["ldap.exempel.se", "www.internet.test"]:
        out = ns("ec-cli", f"busybox nslookup {name}")
        print(f"   {name} -> {re.findall(r'Address: ([0-9.]+)', out)[-1]}")

    step("the client: internet through the firewall")
    print("   " + ns("ec-cli", "busybox wget -qO- http://www.internet.test/"))

    step("the client: sign-in to LDAP")
    dn = "uid=anna.svensson,ou=people,dc=exempel,dc=se"
    ns("ec-cli", f"ldapwhoami -x -H ldap://ldap.exempel.se -D {dn} -w '{u['password']}'")
    out = ns("ec-cli", f"ldapsearch -LLL -x -H ldap://ldap.exempel.se -D {dn} -w '{u['password']}' -b {dn} cn mail")
    print("   signed in as anna.svensson, the directory answers: " + " | ".join(out.splitlines()[1:]))
    r = ns("ec-cli", "ldapwhoami -x -H ldap://ldap.exempel.se -D uid=anna.svensson,ou=people,dc=exempel,dc=se -w wrong-password 2>&1", check=False)
    print("   wrong password: " + r.splitlines()[0])

    step("the internet: trying to reach the company network and the host's services")
    sh("ip -n ec-inet route add 10.20.0.0/24 via 198.51.100.2")
    for what, cmd in [("dirigentens GUI 10.20.0.3:8080", "busybox wget -T 3 -qO- http://10.20.0.3:8080/"),
                      ("LDAP on the host 198.51.100.2:389", "ldapwhoami -x -H ldap://198.51.100.2 -o nettimeout=3"),
                      ("the host agent's API 198.51.100.2:7443", "curl -sk -m 3 https://198.51.100.2:7443/")]:
        r = subprocess.run(f"ip netns exec ec-inet {cmd}", shell=True, capture_output=True, text=True)
        print(f"   {what}: {'BLOCKED' if r.returncode != 0 else 'REACHED (wrong!)'}")
        if r.returncode == 0:
            sys.exit("the firewall let traffic from the internet through")
    print("\nDemo done. Logs in " + W)


if __name__ == "__main__":
    try:
        main()
    finally:
        if "--keep" not in sys.argv and "--behall" not in sys.argv:
            cleanup()
