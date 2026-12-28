#!/usr/bin/env python3
"""Checks that every program to choose from for the Ubuntu computers exists
(internal/ubuntuapps/ubuntu-apps.json, ADR 0050): the apt packages in the
archives of the Ubuntu it runs on, and the snaps in the Snap Store.

    apt-get update && python3 image/e2e/ubuntu_apps.py
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def snap(name):
    req = urllib.request.Request(f"https://api.snapcraft.io/v2/snaps/info/{name}?fields=title,publisher,confinement,architectures",
                                 headers={"Snap-Device-Series": "16"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            info = json.load(r)
    except urllib.error.HTTPError as e:
        return False, f"the Snap Store answers {e.code}"
    stable = [c for c in info["channel-map"] if c["channel"]["name"] == "stable" and c["channel"]["architecture"] in ("amd64", "all")]
    p = info["snap"]["publisher"]
    text = f"{info['snap'].get('title')}, from {p['display-name']} ({p.get('validation')})"
    return bool(stable), text + (f", {stable[0]['confinement']}" if stable else ", no stable version for amd64")


def apt(name):
    out = subprocess.run(["apt-cache", "policy", name], capture_output=True, text=True).stdout
    candidate = next((line.split(":", 1)[1].strip() for line in out.splitlines() if "Candidate:" in line), "(none)")
    return candidate != "(none)", candidate


failed = []
with open(f"{ROOT}/internal/ubuntuapps/ubuntu-apps.json") as f:
    for app in json.load(f)["apps"]:
        source, name = app["id"].split(":")
        ok, text = {"snap": snap, "apt": apt}[source](name)
        print("ok     " if ok else "MISSING", app["id"], "-", text)
        if not ok:
            failed.append(app["id"])
if failed:
    sys.exit("missing: " + ", ".join(failed))
