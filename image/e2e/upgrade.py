#!/usr/bin/env python3
"""Updates an installed environment from an older release, in QEMU.

Installs the conductor and host on the same machine from the USB image of a
release, runs the whole plan with it, and saves data in the services. Then the
machine is turned off, the programs in bin/ are put in place with the script that
is already on the machine (as an update does, ADR 0021), and it boots again. The
checks:

  * the plan becomes done again without any new sign-in or pairing;
  * every service has its data, also those that had a Swedish name (ADR 0053), and
    nothing is left under the old names;
  * Anna's computer, browser, files, Wi-Fi and VPN work, and company.yaml matches.

The programs are changed while the machine is off, so how the host agent and the
conductor restart themselves during an update is not tested here.

    EC_E2E_IMAGE=old.raw sudo -E python3 image/e2e/upgrade.py

Needs the same as image/e2e/e2e.py, and smbclient. bin/ is built by
`make build socd waf restic cccp windows klienter`.
"""
import json
import os
import shutil
import subprocess
import sys
import time

sys.argv.append("--same-machine")
import e2e  # noqa: E402
from e2e import DOMAIN, ROOT, W, api, check, curl, fail, info, ns, sh, step, wait_for  # noqa: E402

BIN = os.environ.get("EC_E2E_BIN", os.path.join(ROOT, "bin"))
MNT = f"{W}/disk"
WORKLOADS = "var/lib/emergencycompany/vardagent/workloads"
# Workloads with data, by the name they had before ADR 0053. A release after it has only the new.
RENAMED = {"brandvagg": "firewall", "filserver": "fileserver", "klient": "clientmgmt", "valv": "vault", "backuplager": "backupstore"}
# The firewall and the backup store keep nothing in their own directories.
WITH_DATA = {"filserver", "klient", "valv"}
MARK = "e2e-before-the-update"


def disk(fn):
    """Runs fn(root) with the machine's root partition mounted. The machine must be off."""
    loop = sh(f"losetup --find --show --partscan {W}/vard1.raw")
    try:
        sh("udevadm settle", check=False)
        parts = json.loads(sh(f"lsblk -bJ -o PATH,SIZE,TYPE {loop}"))["blockdevices"]
        parts = [p for d in parts for p in [d, *d.get("children", [])] if p["type"] == "part"]
        root = max(parts, key=lambda p: int(p["size"]))["path"]
        os.makedirs(MNT, exist_ok=True)
        sh(f"mount {root} {MNT}")
        try:
            return fn(MNT)
        finally:
            sh(f"umount {MNT}")
    finally:
        sh(f"losetup -d {loop}")


def turn_off():
    vm = e2e.vms["vard1"]
    vm.monitor("system_powerdown")
    try:
        vm.p.wait(300 * e2e.SLOW)
    except subprocess.TimeoutExpired:
        fail("the machine did not turn off within five minutes")


def workloads(root):
    d = f"{root}/{WORKLOADS}"
    return {n for n in os.listdir(d) if os.path.isdir(f"{d}/{n}/data")}


def update(root):
    """Marks each workload's data and puts the new programs in place."""
    names = workloads(root)
    for n in names:
        open(f"{root}/{WORKLOADS}/{n}/data/{MARK}", "w").write(n)
    before = sh(f"{root}/usr/local/bin/dirigent -version")
    sh(f"sh {root}/usr/lib/emergencycompany/installera-program {BIN} {root}")
    after = sh(f"{root}/usr/local/bin/dirigent -version")
    check(before != after, f"the programs are changed from {before} to {after}")
    return names


def moved_data(root, before):
    after = workloads(root)
    for old in sorted(before):
        new = RENAMED.get(old, old)
        mark = f"{root}/{WORKLOADS}/{new}/data/{MARK}"
        got = open(mark).read() if os.path.exists(mark) else "nothing"
        check(got == old, f"the data of {old} is in {new}: found {got}")
    left = sorted(n for n in RENAMED if os.path.exists(f"{root}/{WORKLOADS}/{n}"))
    check(not left, f"no directory is left under an old name: {left}")
    info(f"workloads with data: {', '.join(sorted(after))}")


def share(host, pw, command):
    r = subprocess.run(["ip", "netns", "exec", "ec-cli", "smbclient", f"//{host}.{DOMAIN}/ekonomi", "-U", f"anna.svensson%{pw}", "-c", command],
                       capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()


def sign_in(gui_code):
    wait_for(lambda: curl(e2e.GUI + "/login")[0] == 0, "the conductor's GUI answers", 600)
    _, out = curl("-c", f"{W}/cookies.txt", "-o", "/dev/null", "-w", "%{http_code}", "-d", f"code={gui_code}", e2e.GUI + "/login")
    check(out in ("200", "302", "303"), f"sign-in with the code from the screen (HTTP {out})")


def plan(code, moved=False):
    try:
        return e2e.run_plan(code, moved)
    except SystemExit:
        e2e.conductor_log()
        raise


def containers():
    return {w["name"]: w.get("state") for h in api("GET", "/api/datorer").get("hosts") or [] for w in h.get("workloads") or []}


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    for f in [e2e.IMAGE, f"{BIN}/dirigent", f"{BIN}/vardagent", f"{BIN}/ec-svc"]:
        if not os.path.exists(f):
            sys.exit(f"{f} is missing")
    for v in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]:
        os.environ.pop(v, None)
    e2e.cleanup()
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(f"{W}/bilder")
    e2e.network()
    t0 = time.time()

    code, e2e.GUI_CODE = e2e.install_same()
    e2e.GUI = f"http://{e2e.wrong(e2e.DIRIGENT)}:8080"
    sign_in(e2e.GUI_CODE)
    e2e.from_file()
    ids = {s["id"] for s in plan(code)}
    swedish = "valv" in ids
    info(f"the older release has {'Swedish' if swedish else 'English'} service names")
    e2e.check_file()
    pw = api("PUT", "/api/katalog/users/anna.svensson",
             {"givenName": "Anna", "surname": "Svensson", "mail": e2e.ANNA_MAIL, "newPassword": True})["password"]
    e2e.client(pw, "chatt" if swedish else "chat")
    e2e.own_apps()

    step("Anna saves a file on the file server")
    open(f"{W}/file.txt", "w").write("saved before the update\n")
    files = "filer" if swedish else "files"
    wait_for(lambda: share(files, pw, f"put {W}/file.txt before.txt")[0] == 0, f"the file is saved on {files}.{DOMAIN}", 180)
    e2e.settled_and_quiet()
    old = containers()

    step("the machine is turned off and gets the new programs")
    turn_off()
    before = disk(update)
    if swedish:
        check(WITH_DATA <= before, f"the services with old names have data: {', '.join(sorted(before))}")
    e2e.vms["vard1"] = e2e.boots["vard1"]()
    m = e2e.vms["vard1"].expect(r"Code to sign in:\s+(\d{4}) (\d{4})", timeout=600)
    e2e.GUI_CODE = m.group(1) + m.group(2)
    sign_in(e2e.GUI_CODE)
    asked = set(e2e.ANSWERED)
    plan(None, moved=True)
    again = [s for s in api("GET", "/api/steps") if s["state"] != "done"]
    check(not again, f"every step is done after the update: {[s['id'] for s in again]}")
    info(f"new questions: {', '.join(sorted(set(e2e.ANSWERED) - asked)) or 'none'}")

    step("the services after the update")
    now = containers()
    check({RENAMED.get(n, n) for n in old} <= set(now), f"every service is still there: {', '.join(sorted(now))}")
    check(not set(RENAMED) & set(now), f"no service has an old name: {sorted(set(RENAMED) & set(now))}")
    check(set(now.values()) == {"running"}, f"all of them run: { {n: s for n, s in now.items() if s != 'running'} }")
    e2e.check_file()
    e2e.client(pw)
    for host in ["files"] + (["filer"] if swedish else []):
        rc, out = share(host, pw, f"get before.txt {W}/back-{host}.txt")
        check(rc == 0 and open(f"{W}/back-{host}.txt").read() == "saved before the update\n", f"Anna's file is on {host}.{DOMAIN}: {out[-200:]}")
    if swedish:
        out = ns("ec-cli", f"busybox nslookup klient.{DOMAIN}", check=False)
        check("10.20.0." in out.split("Name:")[-1], f"computers still find klient.{DOMAIN}")
    e2e.waf()
    e2e.change_proposal()
    e2e.network_map()
    secrets = e2e.browser(pw)
    e2e.wifi(pw, secrets.get("wifi-radius", ""))
    e2e.internet()

    step("the data on the disk")
    turn_off()
    disk(lambda root: moved_data(root, before))
    e2e.finish(t0)


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        if e.code not in (0, None):
            e2e.console_tails()
        raise
    finally:
        if "--keep" not in sys.argv:
            e2e.cleanup()
