#!/usr/bin/env python3
"""Demo of the company's own mail (ADR 0032) in network namespaces.

Runs the plan from demo-fas2.py until the mail server is done and then shows:

  * a customer on the internet sends to a user, and is refused as a relay;
  * the user opens the webmail with the company's sign-in, reads the email
    and answers it; the answer reaches the customer's mail server, signed;
  * the conductor's test email goes the same way;
  * only TCP 25 is reached from the internet.

Needs everything demo-fas2.py needs, and also Node with Playwright and
certutil. The images for the mail server and the webmail
(image/avbilder.txt) must be in Podman. The steps the mail does not need may
fail; they are ignored. Run from the repo root:

    sudo python3 scripts/demo-mail.py
"""
import importlib.util
import os
import subprocess
import sys
import time

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("fas2", os.path.join(here, "demo-fas2.py"))
fas2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fas2)
W, sh, ns, bg, step = fas2.W, fas2.sh, fas2.ns, fas2.bg, fas2.step
fas2.CONTAINERS += ["pki", "idp", "valv", "radius", "vpn", "mattermost", "mattermost-db", "socd", "cccp", "cccp-db", "intranet", "intake",
                    "klient", "windeploy", "sambaad", "filserver", "git", "mail", "roundcube", "webmail"]
fas2.ZONES += [{"name": "example.net", "records": [{"name": "@", "type": "MX", "value": "10 mx.example.net."},
                                                    {"name": "mx", "type": "A", "value": "198.51.100.1"}]}]
SHOTS = os.environ.get("EC_DEMO_SKARMBILDER", f"{W}/bilder")
ANSWERS = {"m365.choice": "No", "mail.choice": "Yes"}

# A mail server for example.net that writes what it gets to a directory.
SINK = '''
import os, socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("198.51.100.1", 25)); s.listen()
def serve(c):
    f = c.makefile("rwb")
    def say(x): f.write(x.encode() + b"\\r\\n"); f.flush()
    say("220 mx.example.net")
    while True:
        l = f.readline()
        if not l: return
        cmd = l.split()[0].upper() if l.split() else b""
        if cmd == b"DATA":
            say("354 go"); m = b""
            while (l := f.readline()) not in (b".\\r\\n", b""): m += l
            open(os.path.join(sys.argv[1], str(time.time_ns())), "wb").write(m)
            say("250 ok")
        elif cmd == b"QUIT": say("221 bye"); c.close(); return
        else: say("250 ok")
while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
'''

# Sends an email from the internet; the last line says how it went.
SEND = '''
import smtplib, ssl, sys
to = sys.argv[1]
s = smtplib.SMTP("198.51.100.2", 25, "mx.example.net", timeout=20)
s.starttls(context=ssl._create_unverified_context())  # as mail servers do between themselves
try:
    s.sendmail("customer@example.net", [to], f"From: Carla Customer <customer@example.net>\\r\\nTo: {to}\\r\\nSubject: Can you deliver on Monday?\\r\\n"
               "Date: Tue, 22 Dec 2026 10:00:00 +0000\\r\\nMessage-ID: <1@example.net>\\r\\n\\r\\nHello,\\r\\n\\r\\nWe heard what happened. Are you up and running again?\\r\\n\\r\\nCarla\\r\\n")
    print("accepted")
except smtplib.SMTPRecipientsRefused as e:
    print("refused:", list(e.recipients.values())[0])
'''


def wait_mail(timeout=900):
    """Answers the questions until the mail step is done."""
    needed = {"start", "foretag", "vard", "natverk", "router", "dns", "ldap", "pki", "idp", "m365val", "mailchoice", "mail"}
    end = time.time() + timeout
    while time.time() < end:
        steps = {s["id"]: s for s in fas2.api("GET", "/api/steps")}
        for s in steps.values():
            q = s.get("question")
            if q and q["id"] in ANSWERS:
                fas2.answer(q["id"], ANSWERS.pop(q["id"]))
            if s["state"] == "failed" and s["id"] in needed:
                sys.exit(f"the step {s['id']} failed: {s.get('error')}")
        if steps["mail"]["state"] == "done":
            print("   " + steps["mail"]["message"])
            return
        time.sleep(1)
    sys.exit("the mail server was never done")


def received(count, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        got = sorted(os.listdir(f"{W}/received"))
        if len(got) >= count:
            return open(f"{W}/received/{got[count - 1]}", encoding="utf-8").read()
        time.sleep(0.5)
    sys.exit("the customer's mail server got nothing. " + sh("podman logs --tail 30 ec-mail 2>&1", check=False))


def main():
    code = fas2.setup()
    sh(f"rm -rf {W}/received {W}/klient-hem {SHOTS} && mkdir -p {W}/received {W}/klient-hem/.pki/nssdb {SHOTS}")
    for name, text in [("sink.py", SINK), ("send.py", SEND)]:
        open(f"{W}/{name}", "w").write(text)
    bg("ec-inet", f"python3 {W}/sink.py {W}/received", "sink.log")
    fas2.answer_network(code)
    wait_mail()
    u = fas2.add_user()
    fas2.api("PUT", "/api/katalog/groups/orders", {"members": ["anna.svensson"]})
    fas2.client_dhcp()

    step("the internet: a customer sends an email")
    for to, want in [("anna.svensson@exempel.se", "accepted"), ("orders@exempel.se", "accepted"), ("nobody@exempel.se", "refused"), ("someone@elsewhere.example", "refused")]:
        out = ns("ec-inet", f"python3 {W}/send.py {to}").splitlines()[-1]
        print(f"   to {to}: {out}")
        if not out.startswith(want):
            sys.exit(f"expected {want}")
    sh("ip -n ec-inet route add 10.20.0.0/24 via 198.51.100.2")
    for what, addr in [("IMAP", "198.51.100.2/993"), ("the webmail", "10.20.0.24/443"), ("the webmail", "198.51.100.2/443"), ("IMAP", "10.20.0.24/993")]:
        r = subprocess.run(["ip", "netns", "exec", "ec-inet", "timeout", "3", "bash", "-c", f"echo > /dev/tcp/{addr}"], capture_output=True)
        print(f"   {what} at {addr}: {'BLOCKED' if r.returncode else 'REACHED (wrong!)'}")
        if r.returncode == 0:
            sys.exit("the firewall let traffic from the internet through")

    step("the client: reads the email in the webmail and answers it")
    ns("ec-cli", f"curl -sf http://10.20.0.3:8080/foretags-ca.crt -o {W}/ca.crt")
    home = f"{W}/klient-hem"
    sh(f"certutil -d sql:{home}/.pki/nssdb -N --empty-password")
    sh(f"certutil -d sql:{home}/.pki/nssdb -A -n company -t C,, -i {W}/ca.crt")
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "env", "-i", f"PATH={os.environ['PATH']}", f"HOME={home}",
                        f"NODE_PATH={sh('npm root -g', check=False)}", f"PLAYWRIGHT_BROWSERS_PATH={os.environ.get('PLAYWRIGHT_BROWSERS_PATH', '')}", "node",
                        os.path.join(here, "demo-mail-browser.js"), "anna.svensson", u["password"], SHOTS], text=True)
    if r.returncode != 0:
        sys.exit("the browser part failed. " + sh("podman logs --tail 40 ec-roundcube 2>&1; podman logs --tail 20 ec-webmail 2>&1", check=False))
    m = received(1)
    if "DKIM-Signature:" not in m or "anna.svensson@exempel.se" not in m:
        sys.exit(m)
    print("   the customer got the answer, signed: " + [l for l in m.splitlines() if l.startswith("From:")][0])

    step("the conductor: a test email")
    out = fas2.api("POST", "/api/mail/test", {"to": "customer@example.net"})
    if out:
        sys.exit(str(out))
    m = received(2)
    print("   the customer got it: " + [l for l in m.splitlines() if l.startswith("From:")][0])
    st = fas2.api("GET", "/api/mail")
    print(f"   the Email page: ready {st['server']['ready']}, {len(st['server']['queue'])} waiting")
    for r in st["check"]["records"]:
        print(f"   {r['name']} {r['type']} {r['value'][:60]}")
    print(f"\nDemo done. Screenshots in {SHOTS}, logs in {W}")


if __name__ == "__main__":
    try:
        main()
    finally:
        if "--keep" not in sys.argv:
            fas2.cleanup()
            sh("podman network rm -f ec-mail ec", check=False)
