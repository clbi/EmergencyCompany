#!/usr/bin/env python3
"""Demo av fas 4 (Windows) så långt det går utan en riktig Windows-dator.

Kör hela planen (fas 2–4) via dirigentens API i fas 2:s nätverksnamnrymder.
Teknikern väljer bort Microsoft 365, så Windows-datorerna ansluts till
Samba AD, och anger ett påhittat Windows-medium (en liten ISO med samma
filer som Windows PE behöver). Sedan visar demon:

  * Samba AD: användaren från katalogen finns i Windows-domänen och kan
    logga in med sitt lösenord; ett nytt lösenord i GUI:t synkas dit, och
    samma lösenord gäller på filservern;
  * nätverksboot-kedjan som en PXE-dator ser den: DHCP pekar på TFTP,
    iPXE hämtar skriptet, wimboot, svarsfilen med datornamn och domän,
    och Windows PE ansluter till installationsfilerna över SMB;
  * klienthanteringen: en simulerad dator kör setup.ps1:s steg med
    ec-klient, checkar in, får Windows Update-policyn och ett socd-cert;
  * loggarna från Samba AD, nätverksinstallationen och klienthanteringen
    hamnar i socd.

Det som inte går utan Windows: att setup.exe faktiskt installerar, att
datorn ansluts till domänen och att ec-klient kör som Windows-tjänst.

Kräver allt som demo-fas3.py kräver utom webbläsardelen, och dessutom
7zip, xorriso, ipxe, smbclient och Samba-avbilden i Podman
(ghcr.io/clbi/emergencycompany/samba:latest, bygg den med
`podman build -t ghcr.io/clbi/emergencycompany/samba:latest images/samba`).
wimboot hämtas med `make windows`. Podman behöver netavark och aardvark-dns
så att Mattermost hittar sin databas. Tar ungefär 8 minuter. Kör från repots rot:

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
fas2.CONTAINERS += ["pki", "idp", "valv", "radius", "vpn", "mattermost", "mattermost-db", "socd",
                    "sambaad", "klient", "windeploy", "filserver"]

WIMBOOT = "/usr/lib/emergencycompany/wimboot"
MEDIA = "/var/lib/emergencycompany/media"
MAC = "52:54:00:12:34:56"


def fake_iso():
    """En liten ISO med de filer Windows PE och setup behöver."""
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
    """Väntar på planen och svarar på frågor ur answers när de dyker upp."""
    end = time.time() + timeout
    while time.time() < end:
        steps = api("GET", "/api/steps")
        for s in steps:
            if s["state"] == "failed":
                sys.exit(f"steget {s['id']} misslyckades: {s.get('error')}")
            q = s.get("question")
            if q and q["id"] in answers:
                answer(q["id"], answers.pop(q["id"]))
            elif q and q["id"] == "windows.vmantal":
                answer(q["id"], "0")
        if all(s["state"] == "done" for s in steps):
            break
        time.sleep(2)
    else:
        sys.exit("planen blev inte klar")
    for s in steps:
        if s["id"] in ("windows", "sambaad", "filserver", "klienthantering", "windowsmedia", "windeploy", "windowsvm"):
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
            sys.exit(f"{f} saknas: kör make socd windows")
    os.makedirs(os.path.dirname(WIMBOOT), exist_ok=True)
    shutil.copy("bin/windows/wimboot", WIMBOOT)
    shutil.rmtree(MEDIA, ignore_errors=True)
    code = fas2.setup()
    # Som på USB-minnet: klientagent och socd-agent för Windows i tjänsternas rotfilsystem.
    shutil.copytree("bin/windows", f"{W}/rootfs/windows")
    iso = fake_iso()
    fas2.answer_network(code)
    q = fas2.wait_question("vpn.adress", timeout=600)
    answer("vpn.adress", q["default"])
    wait_plan({"m365.val": "No", "windows.anslutning": "Samba AD",
               "windows.hamta": "No, I will provide the ISO myself", "windows.media": iso})
    u = fas2.add_user()
    fas2.client_dhcp()

    step("Samba AD: användaren från katalogen loggar in i Windows-domänen")
    print(f"   domänen ad.exempel.se via företagets DNS -> {svc_ip('ad.exempel.se')}")
    deadline = time.time() + 120  # Samba AD synkar varje minut
    while True:
        r = smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", u["password"], "ls")
        if r.returncode == 0 or time.time() > deadline:
            break
        time.sleep(5)
    print(f"   anna.svensson med lösenordet från GUI:t: {'inloggad' if r.returncode == 0 else 'NEKAD'}")
    if r.returncode != 0:
        sys.exit(r.stdout + r.stderr)
    r = smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", "fel-losenord", "ls")
    print(f"   fel lösenord: {'inloggad (fel!)' if r.returncode == 0 else 'nekad'}")
    shares = smb("//ad.exempel.se", "AD\\anna.svensson", u["password"])
    print("   utdelningar på domänkontrollanten: " + ", ".join(sorted({l.split()[0] for l in shares.stdout.splitlines() if "Disk" in l})))

    step("Samba AD: nytt lösenord i GUI:t synkas till domänen")
    u2 = api("PUT", "/api/katalog/users/anna.svensson", {"givenName": "Anna", "surname": "Svensson", "newPassword": True})
    t0 = time.time()
    while time.time() - t0 < 120:
        if smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", u2["password"], "ls").returncode == 0:
            break
        time.sleep(5)
    else:
        sys.exit("det nya lösenordet kom aldrig fram till Samba AD")
    old = smb("//ad.exempel.se/netlogon", "AD\\anna.svensson", u["password"], "ls").returncode == 0
    print(f"   nya lösenordet fungerar efter {int(time.time() - t0)} s, det gamla {'fungerar fortfarande (fel!)' if old else 'är spärrat'}")

    step("filservern: samma konto och lösenord")
    t0 = time.time()
    while time.time() - t0 < 120:
        r = smb("//filer.exempel.se/hem", "anna.svensson", u2["password"], "ls")
        if r.returncode == 0:
            break
        time.sleep(5)
    else:
        sys.exit("filservern släppte inte in anna.svensson: " + r.stdout + r.stderr)
    shares = smb("//filer.exempel.se", "anna.svensson", u2["password"])
    print("   utdelningar på filer.exempel.se: " + ", ".join(sorted({l.split()[0] for l in shares.stdout.splitlines() if "Disk" in l})))
    r = smb("//filer.exempel.se/hem", "anna.svensson", u2["password"], "mkdir dokument; ls")
    print("   i \\\\filer.exempel.se\\hem: " + ", ".join(sorted(f for f in re.findall(r"^\s+(\S+)\s+[A-Z]+\s+\d+", r.stdout, re.M) if f not in (".", ".."))))

    step("nätverksboot: en PXE-dator startar")
    script = f"{W}/pxe.sh"
    open(script, "w").write('#!/bin/sh\n[ "$1" = bound ] && echo "nästa server $siaddr, startfil $bootfile"\n')
    os.chmod(script, 0o755)
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 5 -V PXEClient -x 0x5d:0007 -s {script}")
    line = [l for l in out.splitlines() if l.startswith("nästa server")][0]
    print("   UEFI-dator, DHCP svarar: " + line)
    server, boot = re.search(r"nästa server (\S+), startfil (\S+)", line).groups()
    ns("ec-cli", f"busybox tftp -g -r {boot} -l {W}/pxe-{boot} {server}")
    print(f"   TFTP {server}: {boot}, {os.path.getsize(f'{W}/pxe-{boot}')} byte (iPXE)")
    out = ns("ec-cli", f"busybox udhcpc -i eth0 -n -q -t 5 -V PXEClient -x 0x5d:0007 -x 0x4d:69505845 -s {script}")
    url = re.search(r"startfil (\S+)", out).group(1)
    print(f"   iPXE frågar DHCP igen och får skriptet {url}")
    ipxe = ns("ec-cli", f"curl -sf {url}").replace("${net0/mac}", MAC)
    for l in ipxe.splitlines():
        m = re.match(r"(kernel|initrd)(?: -n \S+)? (http\S+)", l)
        if m:
            data = subprocess.run(["ip", "netns", "exec", "ec-cli", "curl", "-sf", m.group(2)], capture_output=True)
            if data.returncode != 0:
                sys.exit(f"{m.group(2)} gick inte att hämta")
            print(f"   {m.group(1):6} {m.group(2)}: {len(data.stdout)} byte")
            if "/svar/" in m.group(2):
                xml = data.stdout.decode()
    name = re.search(r"<ComputerName>([^<]+)<", xml).group(1)
    dom = re.search(r"<JoinDomain>([^<]+)<", xml).group(1)
    print(f"   svarsfilen: datorn heter {name} och ansluts till {dom}")
    cmd = ns("ec-cli", f"curl -sf http://{server}/winpe/installera.cmd")
    m = re.search(r'net use Z: \\\\(\S+)\\windows "([^"]+)" /user:(\S+)', cmd)
    r = smb(f"//{m.group(1)}/windows", m.group(3), m.group(2), "ls")
    if r.returncode != 0:
        sys.exit(r.stdout + r.stderr)
    files = sorted(f for f in re.findall(r"^\s+(\S+)\s+[A-Z]+\s+\d+", r.stdout, re.M) if f not in (".", ".."))
    print(f"   Windows PE: net use \\\\{m.group(1)}\\windows -> {', '.join(files)}, setup.exe startas med svarsfilen")
    print("   datorer: " + ns("ec-cli", f"curl -sf http://{server}/datorer"))

    step("klienthanteringen: en simulerad Windows-dator kör setup.ps1")
    setup = ns("ec-cli", "curl -sf http://klient.exempel.se/setup.ps1")
    m = re.search(r"install -server '([^']+)' -token '([^']+)'", setup)
    adir = f"{W}/ec-klient"
    shutil.rmtree(adir, ignore_errors=True)
    os.makedirs(adir)
    sh(f"go build -o {W}/bin/ec-klient ./cmd/ec-klient")
    # setup.ps1 lägger företagets CA i Windows certifikatlager; här får agenten den via SSL_CERT_FILE.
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
        sys.exit("Windows Update-policyn kom inte fram")
    sd = sim.get("socd") or {}
    print(f"   socd-agent: {'installerad mot ' + sd.get('server', '?') if sd else 'SAKNAS'}")
    if not sd:
        sys.exit("socd-agenten installerades inte")

    step("socd: loggar från Windows-tjänsterna")
    time.sleep(15)
    out = sh(f"bin/socd search -data {W}/vard/workloads/socd/data -since 2h -limit 10000 -json")
    evs = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
    by = {}
    for e in evs:
        a = e.get("App") or e.get("app")
        by[a] = by.get(a, 0) + 1
    for a in ["ec-sambaad", "ec-windeploy", "ec-klient"]:
        print(f"   {a}: {by.get(a, 0)} händelser")
    for q in ["synkat", "svarsfil utdelad", "ny dator registrerad"]:
        hits = [e for e in evs if q in (e.get("Message") or "")]
        print(f"   {hits[0].get('App')}: {hits[0]['Message'][:120]}" if hits else f"   \"{q}\" saknas")
        if not hits:
            sys.exit("händelsen kom inte fram till socd")

    print(f"\nDemo klar. Loggar i {W}")


if __name__ == "__main__":
    try:
        main()
    finally:
        if "--behall" not in sys.argv:
            fas2.cleanup()
            sh("podman network rm -f ec", check=False)
            shutil.rmtree(MEDIA, ignore_errors=True)
