#!/usr/bin/env python3
"""Demo av fas 3 ovanpå fas 2:s nät i nätverksnamnrymder.

Kör hela planen (fas 2 och fas 3) via dirigentens API och visar sedan:

  * klienten litar på företagets CA och öppnar chatten (Mattermost),
    loggar in med lösenord, skapar en passkey och loggar sedan in igen
    med enbart passkeyn (en virtuell autentiserare i Chromium);
  * Wi-Fi-inloggning med EAP-TTLS mot RADIUS, som en accesspunkt gör;
  * VPN: användaren hämtar en WireGuard-konfiguration från
    självbetjäningssidan och når företagets nät från internet;
  * loggar från dirigenten, värden och alla containrar hamnar i socd.

Kräver allt som demo-fas2.py kräver, och dessutom Node med Playwright,
eapol_test, wg och wireguard-go. Avbildningarna för Mattermost och Postgres
måste finnas i Podman, och socd måste vara byggd (`make socd`). Kör från
repots rot:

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
fas2.CONTAINERS += ["pki", "idp", "valv", "radius", "vpn", "mattermost", "mattermost-db", "socd", "cccp", "cccp-db"]
SHOTS = os.environ.get("EC_DEMO_SKARMBILDER", f"{W}/bilder")


def secrets():
    return json.load(open(f"{W}/dir/hemligheter.json"))


def socd_search(*args):
    # Samma socd-program läser händelsedatabasen i containerns datakatalog.
    out = sh(f"bin/socd search -data {W}/vard/workloads/socd/data -since 2h -limit 10000 -json " + " ".join(args))
    return [json.loads(l) for l in out.splitlines() if l.startswith("{")]


def main():
    if not os.path.exists("bin/socd"):
        sys.exit("bygg socd först: make socd")
    if not os.path.exists("bin/cccp-server"):
        sys.exit("bygg CCCP-servern först: make cccp")
    sh("pkill -f 'wireguard-go wg0'", check=False)  # från en tidigare körning med --behall
    code = fas2.setup()
    fas2.answer_network(code)
    q = fas2.wait_question("vpn.adress", timeout=600)
    print(f"   VPN-adress, förslag {q.get('default')}")
    answer("vpn.adress", q["default"])
    fas2.wait_plan(timeout=1200)
    u = fas2.add_user()
    fas2.client_dhcp()
    home = f"{W}/klient-hem"
    sh(f"rm -rf {home} {SHOTS} && mkdir -p {home}/.pki/nssdb {SHOTS}")

    step("klienten: hämtar företagets CA och litar på den")
    ns("ec-cli", f"curl -sf http://10.20.0.3:8080/foretags-ca.crt -o {W}/ca.crt")
    print("   " + sh(f"openssl x509 -in {W}/ca.crt -noout -subject -fingerprint -sha256"))
    sh(f"certutil -d sql:{home}/.pki/nssdb -N --empty-password")
    sh(f"certutil -d sql:{home}/.pki/nssdb -A -n foretaget -t C,, -i {W}/ca.crt")

    step("klienten: chatt med passkey, och VPN-enhet via självbetjäningen")
    node_path = sh("npm root -g", check=False)
    browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "env", "-i", f"PATH={os.environ['PATH']}", f"HOME={home}",
                        f"NODE_PATH={node_path}", f"PLAYWRIGHT_BROWSERS_PATH={browsers}", "node",
                        os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo-fas3-webblasare.js"),
                        "anna.svensson", u["password"], SHOTS, f"{W}/wg-anna.conf", secrets()["socd.webb"]], text=True)
    if r.returncode != 0:
        sys.exit("webbläsardelen misslyckades")

    step("Wi-Fi: accesspunkten frågar RADIUS (EAP-TTLS/PAP)")
    secret = secrets()["radius.accesspunkter"]
    for who, pw, want in [("anna.svensson", u["password"], "SUCCESS"), ("anna.svensson", "fel-losenord", "FAILURE")]:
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
        mppe = "med Wi-Fi-nycklar (MS-MPPE)" if "MS-MPPE-Recv-Key" in out else ""
        print(f"   {'rätt' if pw == u['password'] else 'fel'} lösenord: {got} {mppe}")
        if got != want:
            sys.exit(out[-3000:])

    step("VPN: Anna på ett café ute på internet")
    chat_ip = re.findall(r"Address: ([0-9.]+)", ns("ec-cli", "busybox nslookup chatt.exempel.se"))[-1]
    chat = f"curl -s -m 5 --cacert {W}/ca.crt --resolve chatt.exempel.se:443:{chat_ip} https://chatt.exempel.se/api/v4/system/ping"
    r = subprocess.run(f"ip netns exec ec-inet {chat}", shell=True, capture_output=True, text=True)
    print(f"   chatten utan VPN: {'NÅDDES (fel!)' if r.returncode == 0 else 'når inte'}")
    if r.returncode == 0:
        sys.exit("företagets nät nåddes utan VPN")
    conf = open(f"{W}/wg-anna.conf").read()
    addr = [l.split("=", 1)[1].strip() for l in conf.splitlines() if l.startswith("Address")][0]
    open(f"{W}/wg-anna.wg", "w").write("\n".join(l for l in conf.splitlines() if not l.startswith(("Address", "DNS"))) + "\n")
    os.chmod(f"{W}/wg-anna.wg", 0o600)
    ns("ec-inet", "wireguard-go wg0")
    ns("ec-inet", f"wg setconf wg0 {W}/wg-anna.wg")
    ns("ec-inet", f"ip addr add {addr} dev wg0")
    ns("ec-inet", "ip link set wg0 up")
    ns("ec-inet", "ip route add 10.20.0.0/24 dev wg0")
    print(f"   tunneln uppe med adress {addr}")
    out = ns("ec-inet", chat.replace("-m 5", "-m 15"))
    print(f"   chatten genom VPN svarar: {json.loads(out)['status']}")
    out = ns("ec-inet", "busybox nslookup chatt.exempel.se 10.20.0.1")
    print(f"   företagets DNS genom VPN: chatt.exempel.se -> {re.findall(r'Address: ([0-9.]+)', out)[-1]}")
    step("socd: loggar från alla servrar")
    time.sleep(15)  # värden och dirigenten skickar var tionde sekund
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
        sys.exit(f"saknas i socd: {sorted(want - apps)}")
    for what, q in [("inloggningar med passkey", "passkey"), ("nekad Wi-Fi-inloggning", "-app ec-radius nekad")]:
        hits = socd_search(q)
        print(f"   {what}: {len(hits)} st, till exempel: {hits[0]['Message'][:110] if hits else '-'}")

    print(f"\nDemo klar. Skärmbilder i {SHOTS}, loggar i {W}")


if __name__ == "__main__":
    try:
        main()
    finally:
        if "--behall" not in sys.argv:
            fas2.cleanup()
            sh("pkill -f 'wireguard-go wg0'", check=False)
            sh("podman network rm -f ec", check=False)
