#!/usr/bin/env python3
"""Demo of phase 3 on top of phase 2's network in network namespaces.

Runs the whole plan (phase 2 and phase 3) via the conductor's API and then shows:

  * the client trusts the company's CA and opens the chat (Mattermost),
    signs in with a password, creates a passkey and then signs in again
    with only the passkey (a virtual authenticator in Chromium);
  * Wi-Fi sign-in with EAP-TTLS against RADIUS, as an access point does;
  * VPN: the user downloads a WireGuard configuration from the
    self-service page and reaches the company network from the internet;
  * logs from the conductor, the host and all containers end up in socd.

Needs everything demo-fas2.py needs, and also Node with Playwright,
eapol_test, wg and wireguard-go. The images for Mattermost and Postgres
must be in Podman, and socd must be built (`make socd`). Run from the
repo root:

    sudo python3 scripts/demo-fas3.py
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import time

spec = importlib.util.spec_from_file_location("fas2", os.path.join(os.path.dirname(__file__), "demo-fas2.py"))
fas2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fas2)
W, sh, ns, bg, step, answer = fas2.W, fas2.sh, fas2.ns, fas2.bg, fas2.step, fas2.answer
fas2.CONTAINERS += ["pki", "idp", "valv", "radius", "vpn", "mattermost", "mattermost-db", "socd", "cccp", "cccp-db", "intranet"]
SHOTS = os.environ.get("EC_DEMO_SKARMBILDER", f"{W}/bilder")


def secrets():
    return json.load(open(f"{W}/dir/hemligheter.json"))


def socd_search(*args):
    # The same socd program reads the event database in the container's data directory.
    out = sh(f"bin/socd search -data {W}/vard/workloads/socd/data -since 2h -limit 10000 -json " + " ".join(args))
    return [json.loads(l) for l in out.splitlines() if l.startswith("{")]


def main():
    if not os.path.exists("bin/socd"):
        sys.exit("build socd first: make socd")
    if not os.path.exists("bin/cccp-server"):
        sys.exit("build the CCCP server first: make cccp")
    sh("pkill -f 'wireguard-go wg0'", check=False)  # from an earlier run with --keep
    code = fas2.setup()
    fas2.answer_network(code)
    q = fas2.wait_question("vpn.address", timeout=600)
    print(f"   VPN address, suggestion {q.get('default')}")
    answer("vpn.address", q["default"])
    fas2.wait_plan(timeout=1200)
    u = fas2.add_user()
    # socd only lets in the administrators.
    fas2.api("PUT", "/api/katalog/groups/admins", {"members": ["anna.svensson"]})
    fas2.client_dhcp()
    home = f"{W}/klient-hem"
    sh(f"rm -rf {home} {SHOTS} && mkdir -p {home}/.pki/nssdb {SHOTS}")

    step("the client: fetches the company's CA and trusts it")
    ns("ec-cli", f"curl -sf http://10.20.0.3:8080/foretags-ca.crt -o {W}/ca.crt")
    print("   " + sh(f"openssl x509 -in {W}/ca.crt -noout -subject -fingerprint -sha256"))
    sh(f"certutil -d sql:{home}/.pki/nssdb -N --empty-password")
    sh(f"certutil -d sql:{home}/.pki/nssdb -A -n company -t C,, -i {W}/ca.crt")

    step("the client: chat with passkey, and a VPN device via the self-service")
    node_path = sh("npm root -g", check=False)
    browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "env", "-i", f"PATH={os.environ['PATH']}", f"HOME={home}",
                        f"NODE_PATH={node_path}", f"PLAYWRIGHT_BROWSERS_PATH={browsers}", "node",
                        os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo-fas3-webblasare.js"),
                        "anna.svensson", u["password"], SHOTS, f"{W}/wg-anna.conf", "socd"], text=True)
    if r.returncode != 0:
        sys.exit("the browser part failed")

    step("Wi-Fi: the access point asks RADIUS (EAP-TTLS/PAP)")
    secret = secrets()["radius.accesspunkter"]
    for who, pw, want in [("anna.svensson", u["password"], "SUCCESS"), ("anna.svensson", "wrong-password", "FAILURE")]:
        open(f"{W}/eap.conf", "w").write(f"""network={{
    key_mgmt=WPA-EAP
    eap=TTLS
    identity="{who}"
    anonymous_identity="anonymous"
    password="{pw}"
    phase2="auth=PAP"
    ca_cert="{W}/ca.crt"
    domain_suffix_match="radius.exempel.se"
}}
""")
        out = ns("ec-cli", f"eapol_test -c {W}/eap.conf -a 10.20.0.1 -p 1812 -s '{secret}' -t 10", check=False)
        got = out.strip().splitlines()[-1] if out.strip() else ""
        mppe = "with Wi-Fi keys (MS-MPPE)" if "MS-MPPE-Recv-Key" in out else ""
        print(f"   {'right' if pw == u['password'] else 'wrong'} password: {got} {mppe}")
        if got != want:
            sys.exit(out[-3000:])

    step("VPN: Anna at a café out on the internet")
    chat_ip = re.findall(r"Address: ([0-9.]+)", ns("ec-cli", "busybox nslookup chatt.exempel.se"))[-1]
    chat = f"curl -s -m 5 --cacert {W}/ca.crt --resolve chatt.exempel.se:443:{chat_ip} https://chatt.exempel.se/api/v4/system/ping"
    r = subprocess.run(f"ip netns exec ec-inet {chat}", shell=True, capture_output=True, text=True)
    print(f"   the chat without VPN: {'REACHED (wrong!)' if r.returncode == 0 else 'not reached'}")
    if r.returncode == 0:
        sys.exit("the company network was reached without VPN")
    conf = open(f"{W}/wg-anna.conf").read()
    addr = [l.split("=", 1)[1].strip() for l in conf.splitlines() if l.startswith("Address")][0]
    open(f"{W}/wg-anna.wg", "w").write("\n".join(l for l in conf.splitlines() if not l.startswith(("Address", "DNS"))) + "\n")
    os.chmod(f"{W}/wg-anna.wg", 0o600)
    ns("ec-inet", "wireguard-go wg0")
    ns("ec-inet", f"wg setconf wg0 {W}/wg-anna.wg")
    ns("ec-inet", f"ip addr add {addr} dev wg0")
    ns("ec-inet", "ip link set wg0 up")
    ns("ec-inet", "ip route add 10.20.0.0/24 dev wg0")
    print(f"   the tunnel is up with address {addr}")
    out = ns("ec-inet", chat.replace("-m 5", "-m 15"))
    print(f"   the chat through the VPN answers: {json.loads(out)['status']}")
    out = ns("ec-inet", "busybox nslookup chatt.exempel.se 10.20.0.1")
    print(f"   the company's DNS through the VPN: chatt.exempel.se -> {re.findall(r'Address: ([0-9.]+)', out)[-1]}")
    step("socd: logs from all servers")
    time.sleep(15)  # the host and the conductor send every ten seconds
    evs = socd_search()
    by = {}
    for e in evs:
        key = f"{e.get('Host') or e.get('host')} / {e.get('App') or e.get('app')}"
        by[key] = by.get(key, 0) + 1
    for k in sorted(by):
        print(f"   {by[k]:5}  {k}")
    apps = {(e.get("App") or e.get("app")) for e in evs}
    want = {"dirigent", "vardagent", "ec-dns", "ec-idp", "ec-mattermost", "ec-mattermost-db", "ec-radius"}
    if not want <= apps:
        sys.exit(f"missing in socd: {sorted(want - apps)}")
    for what, q in [("sign-ins with passkey", "passkey"), ("denied Wi-Fi sign-in", "-app ec-radius denied")]:
        hits = socd_search(q)
        print(f"   {what}: {len(hits)}, for example: {hits[0]['Message'][:110] if hits else '-'}")

    print(f"\nDemo done. Screenshots in {SHOTS}, logs in {W}")


if __name__ == "__main__":
    try:
        main()
    finally:
        if "--keep" not in sys.argv and "--behall" not in sys.argv:
            fas2.cleanup()
            sh("pkill -f 'wireguard-go wg0'", check=False)
            sh("podman network rm -f ec", check=False)
