#!/usr/bin/env python3
"""Demo of phase 4 (Windows) as far as it goes without a real Windows computer.

Runs the whole plan (phase 2–4) via the conductor's API in phase 2's network namespaces.
The technician opts out of Microsoft 365, so the Windows computers are joined to
Samba AD, and gives a made-up Windows media (a small ISO with the same
files that Windows PE needs). Then the demo shows:

  * Samba AD: the user from the directory exists in the Windows domain and can
    sign in with their password; a new password in the GUI is synced there, and
    the same password works on the file server;
  * the network boot chain as a PXE computer sees it: DHCP points to TFTP,
    iPXE fetches the script, wimboot, the answer file with computer name and domain,
    and Windows PE connects to the installation files over SMB;
  * client management: a simulated computer runs setup.ps1's steps with
    ec-klient, checks in, gets the Windows Update policy and a socd cert;
  * the logs from Samba AD, the network installation and client management
    end up in socd.

What does not work without Windows: that setup.exe actually installs, that
the computer is joined to the domain and that ec-klient runs as a Windows service.

Needs everything demo-fas3.py needs except the browser part, and also
7zip, xorriso, ipxe, smbclient and the Samba image in Podman
(ghcr.io/clbi/emergencycompany/samba:latest, build it with
`podman build -t ghcr.io/clbi/emergencycompany/samba:latest images/samba`).
wimboot is downloaded with `make windows`. Podman needs netavark and aardvark-dns
so that the CCCP server finds its database. Takes about 8 minutes. Run from the repo root:

    sudo -E python3 scripts/demo-fas4.py
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

spec = importlib.util.spec_from_file_location("fas2", os.path.join(os.path.dirname(__file__), "demo-fas2.py"))
fas2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fas2)
W, sh, ns, step, answer, api = fas2.W, fas2.sh, fas2.ns, fas2.step, fas2.answer, fas2.api
fas2.CONTAINERS += ["pki", "idp", "vault", "radius", "vpn", "chat", "socd",
                    "sambaad", "clientmgmt", "windeploy", "fileserver", "intranet"]

WIMBOOT = "/usr/lib/emergencycompany/wimboot"
MEDIA = "/var/lib/emergencycompany/media"
MAC = "52:54:00:12:34:56"


def fake_iso():
    """A small ISO with the files Windows PE and setup need."""
    d = f"{W}/iso"
    shutil.rmtree(d, ignore_errors=True)
    for sub in ["boot", "sources"]:
        os.makedirs(f"{d}/{sub}")
    for f, data in [("boot/bcd", "BCD"), ("boot/boot.sdi", "SDI"), ("sources/boot.wim", "WIM " * 1000),
                    ("sources/install.wim", "INSTALL"), ("setup.exe", "MZ")]:
        open(f"{d}/{f}", "w").write(data)
    open(f"{d}/sources/lang.ini", "w").write("[Available UI Languages]\r\nsv-SE = 3\r\n")
    sh(f"xorriso -as mkisofs -quiet -J -o {W}/win11.iso {d}")
    return f"{W}/win11.iso"


def wait_plan(answers, timeout=1800):
    """Waits for the plan and answers questions from answers when they show up."""
    end = time.time() + timeout
    while time.time() < end:
        steps = api("GET", "/api/steps")
        for s in steps:
            if s["state"] == "failed":
                sys.exit(f"the step {s['id']} failed: {s.get('error')}")
            q = s.get("question")
            if q and q["id"] in answers:
                answer(q["id"], answers.pop(q["id"]))
            elif q and q["id"] == "windows.vmCount":
                answer(q["id"], "0")
        if all(s["state"] == "done" for s in steps):
            break
        time.sleep(2)
    else:
        sys.exit("the plan did not finish")
    for s in steps:
        if s["id"] in ("windows", "sambaad", "fileserver", "clientmgmt", "windowsmedia", "windeploy", "windowsvm"):
            print(f"   {s['state']:6}  {s['title']}: {s.get('message', '')}")


def svc_ip(name):
    return re.findall(r"Address: ([0-9.]+)", ns("ec-cli", f"busybox nslookup {name}"))[-1]


def smb(target, user, pw, cmd=None):
    args = ["-L", target[2:]] if cmd is None else [target, "-c", cmd]
    return subprocess.run(["ip", "netns", "exec", "ec-cli", "smbclient", *args, "-U", f"{user}%{pw}", "-m", "SMB3"],
                          text=True, capture_output=True)


def main():
    for f in ["bin/socd", "bin/windows/wimboot"]:
        if not os.path.exists(f):
            sys.exit(f"{f} is missing: run make socd windows")
    os.makedirs(os.path.dirname(WIMBOOT), exist_ok=True)
    shutil.copy("bin/windows/wimboot", WIMBOOT)
    shutil.rmtree(MEDIA, ignore_errors=True)
    code = fas2.setup()
    # As on the USB stick: client agent and socd-agent for Windows in the services' root file system.
    shutil.copytree("bin/windows", f"{W}/rootfs/windows")
    iso = fake_iso()
    fas2.answer_network(code)
    q = fas2.wait_question("vpn.address", timeout=600)
    answer("vpn.address", q["default"])
    wait_plan({"m365.choice": "No", "windows.join": "Samba AD",
               "windows.download": "No, I will provide the ISO myself", "windows.media": iso,
               "ubuntu.download": "Skip, no Ubuntu computers are installed over the network"})
    u = fas2.add_user()
    fas2.client_dhcp()

    step("Samba AD: the user from the directory signs in to the Windows domain")
    print(f"   the domain ad.exempel.se via the company's DNS -> {svc_ip('ad.exempel.se')}")
    deadline = time.time() + 120  # Samba AD syncs every minute
    while True:
        r = smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", u["password"], "ls")
        if r.returncode == 0 or time.time() > deadline:
            break
        time.sleep(5)
    print(f"   anna.svensson with the password from the GUI: {'signed in' if r.returncode == 0 else 'DENIED'}")
    if r.returncode != 0:
        sys.exit(r.stdout + r.stderr)
    r = smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", "wrong-password", "ls")
    print(f"   wrong password: {'signed in (wrong!)' if r.returncode == 0 else 'denied'}")
    shares = smb("//ad.exempel.se", "AD\\anna.svensson", u["password"])
    print("   shares on the domain controller: " + ", ".join(sorted({l.split()[0] for l in shares.stdout.splitlines() if "Disk" in l})))

    step("Samba AD: a new password in the GUI is synced to the domain")
    u2 = api("PUT", "/api/katalog/users/anna.svensson", {"givenName": "Anna", "surname": "Svensson", "newPassword": True})
    t0 = time.time()
    while time.time() - t0 < 120:
        if smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", u2["password"], "ls").returncode == 0:
            break
        time.sleep(5)
    else:
        sys.exit("the new password never reached Samba AD")
    old = smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", u["password"], "ls").returncode == 0
    print(f"   the new password works after {int(time.time() - t0)} s, the old one {'still works (wrong!)' if old else 'is blocked'}")

    step("the file server: the same account and password")
    t0 = time.time()
    while time.time() - t0 < 120:
        r = smb("//files.exempel.se/hem", "anna.svensson", u2["password"], "ls")
        if r.returncode == 0:
            break
        time.sleep(5)
    else:
        sys.exit("the file server did not let anna.svensson in: " + r.stdout + r.stderr)
    shares = smb("//files.exempel.se", "anna.svensson", u2["password"])
    print("   shares on files.exempel.se: " + ", ".join(sorted({l.split()[0] for l in shares.stdout.splitlines() if "Disk" in l})))
    r = smb("//files.exempel.se/hem", "anna.svensson", u2["password"], "mkdir dokument; ls")
    print("   in \\\\files.exempel.se\\hem: " + ", ".join(sorted(f for f in re.findall(r"^\s+(\S+)\s+[A-Z]+\s+\d+", r.stdout, re.M) if f not in (".", ".."))))

    step("network boot: a PXE computer boots")
    script = f"{W}/pxe.sh"
    open(script, "w").write('#!/bin/sh\n[ "$1" = bound ] && echo "next server $siaddr, boot file $bootfile"\n')
    os.chmod(script, 0o755)
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 5 -V PXEClient -x 0x5d:0007 -s {script}")
    line = [l for l in out.splitlines() if l.startswith("next server")][0]
    print("   UEFI computer, DHCP answers: " + line)
    server, boot = re.search(r"next server (\S+), boot file (\S+)", line).groups()
    ns("ec-cli", f"busybox tftp -g -r {boot} -l {W}/pxe-{boot} {server}")
    print(f"   TFTP {server}: {boot}, {os.path.getsize(f'{W}/pxe-{boot}')} byte (iPXE)")
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 5 -V PXEClient -x 0x5d:0007 -x 0x4d:69505845 -s {script}")
    url = re.search(r"startfil (\S+)", out).group(1)
    print(f"   iPXE asks DHCP again and gets the script {url}")
    ipxe = ns("ec-cli", f"curl -sf {url}").replace("${net0/mac}", MAC)
    for l in ipxe.splitlines():
        m = re.match(r"(kernel|initrd)(?: -n \S+)? (http\S+)", l)
        if m:
            data = subprocess.run(["ip", "netns", "exec", "ec-cli", "curl", "-sf", m.group(2)], capture_output=True)
            if data.returncode != 0:
                sys.exit(f"{m.group(2)} could not be fetched")
            print(f"   {m.group(1):6} {m.group(2)}: {len(data.stdout)} byte")
            if "/svar/" in m.group(2):
                xml = data.stdout.decode()
    name = re.search(r"<ComputerName>([^<]+)<", xml).group(1)
    dom = re.search(r"<JoinDomain>([^<]+)<", xml).group(1)
    print(f"   the answer file: the computer is called {name} and is joined to {dom}")
    cmd = ns("ec-cli", f"curl -sf http://{server}/winpe/installera.cmd")
    m = re.search(r'net use Z: \\\\(\S+)\\windows "([^"]+)" /user:(\S+)', cmd)
    r = smb(f"//{m.group(1)}/windows", m.group(3), m.group(2), "ls")
    if r.returncode != 0:
        sys.exit(r.stdout + r.stderr)
    files = sorted(f for f in re.findall(r"^\s+(\S+)\s+[A-Z]+\s+\d+", r.stdout, re.M) if f not in (".", ".."))
    print(f"   Windows PE: net use \\\\{m.group(1)}\\windows -> {', '.join(files)}, setup.exe starts with the answer file")
    print("   datorer: " + ns("ec-cli", f"curl -sf http://{server}/datorer"))

    step("client management: a simulated Windows computer runs setup.ps1")
    setup = ns("ec-cli", "curl -sf http://clients.exempel.se/setup.ps1")
    m = re.search(r"install -server '([^']+)' -token '([^']+)'", setup)
    adir = f"{W}/ec-klient"
    shutil.rmtree(adir, ignore_errors=True)
    os.makedirs(adir)
    sh(f"go build -o {W}/bin/ec-klient ./cmd/ec-klient")
    # setup.ps1 puts the company's CA in the Windows certificate store; here the agent gets it via SSL_CERT_FILE.
    ca = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", setup, re.S).group(0)
    open(f"{adir}/foretags-ca.crt", "w").write(ca + "\n")
    os.environ["SSL_CERT_FILE"] = f"{adir}/foretags-ca.crt"
    ns("ec-cli", f"{W}/bin/ec-klient install -dir {adir} -server {m.group(1)} -token {m.group(2)}")
    print(f"   ec-klient install -server {m.group(1)} -token …")
    ns("ec-cli", f"{W}/bin/ec-klient checkin -dir {adir}")
    ns("ec-cli", f"{W}/bin/ec-klient checkin -dir {adir}")
    sim = json.load(open(f"{adir}/simulerad.json"))
    for k, v in sorted(sim.get("registry", {}).items()):
        print(f"   register HKLM\\{k} = {v}")
    if not any("WindowsUpdate" in k for k in sim.get("registry", {})):  # AU-policyn
        sys.exit("the Windows Update policy did not arrive")
    sd = sim.get("socd") or {}
    print(f"   socd-agent: {'installed against ' + sd.get('server', '?') if sd else 'MISSING'}")
    if not sd:
        sys.exit("the socd agent was not installed")

    step("socd: logs from the Windows services")
    time.sleep(15)
    out = sh(f"bin/socd search -data {W}/vard/workloads/socd/data -since 2h -limit 10000 -json")
    evs = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
    by = {}
    for e in evs:
        a = e.get("App") or e.get("app")
        by[a] = by.get(a, 0) + 1
    for a in ["ec-sambaad", "ec-windeploy", "ec-klient"]:
        print(f"   {a}: {by.get(a, 0)} events")
    for q in ["synced", "answer file handed out", "new computer registered"]:
        hits = [e for e in evs if q in (e.get("Message") or "")]
        print(f"   {hits[0].get('App')}: {hits[0]['Message'][:120]}" if hits else f"   \"{q}\" missing")
        if not hits:
            sys.exit("the event did not reach socd")

    print(f"\nDemo done. Logs in {W}")


if __name__ == "__main__":
    try:
        main()
    finally:
        if "--keep" not in sys.argv and "--behall" not in sys.argv:
            fas2.cleanup()
            sh("podman network rm -f ec", check=False)
            shutil.rmtree(MEDIA, ignore_errors=True)
