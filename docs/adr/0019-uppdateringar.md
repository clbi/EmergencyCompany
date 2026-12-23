# 19. Signed releases, and the USB stick installs the latest version

Status: decided. Claes: the repo is to be kept up to date at all times so that nobody installs anything old, and the program is to update itself if it has internet when you boot from the USB stick. The details below are assumptions made by Claude.

## Context

A USB stick can lie in a drawer for months before it is used. The image contains Ubuntu packages, container images (Mattermost, Postgres, Samba) and our own programs, and all of that goes out of date. At the same time the installation must work entirely without internet, and an attacker sitting in the affected network must not be able to trick the installation into writing anything other than our image to the disk.

## Decision

**Releases**

- The workflow *Release* (`.github/workflows/release.yml`) builds the image every night if `main` has changed since the latest release, and otherwise once a week so that Ubuntu's security updates (mkosi includes `noble-updates` and `noble-security`) and new patch versions of the container images are included. It can also be run manually.
- The version is the date: `v2026.12.21`, and `v2026.12.21.2` if there are several on the same day. It is built into the programs.
- A release contains the image zstd-compressed and split into 1000 MB pieces (`emergencycompany.raw.zst.00`, `.01` …, under GitHub's limit of 2 GiB per file), the programs from the same build (`ec-program-linux-amd64.tar.zst`, the whole `bin/`) and the version file `manifest.json` with size and SHA-256 for each file and for the uncompressed image.
- The version file is signed with an ed25519 key (`manifest.json.sig`). The private part exists only in the secret `EC_RELEASE_KEY` in the repo; the public part is derived from it and built into the programs (`internal/release.PublicKey`). An image built locally without the key doesn't look for new versions.
- The ten latest releases are kept.

**The installer**

- When it starts it looks for up to 30 seconds for the latest release (`releases/latest/download/manifest.json`). If the version file is signed with the key, contains an image and is newer than the USB stick, it asks whether to install the new version (default yes).
- The new image is downloaded and written directly to the target disk. Each part is verified when it has been downloaded and the whole image when it has been written. If the download is interrupted or something doesn't match, the USB stick's version is installed instead, so that the installation always completes. A bad signature gives a warning and the USB stick's version.
- A release older than the USB stick's is never installed, so an old signed version file can't be used to downgrade.

**Dependencies**

- Dependabot suggests updates of Go modules, GitHub Actions and the Samba image's base image every week. Patch and minor updates are merged automatically by *Merge Dependabot* when CI and the other checks have passed; major versions are not suggested.
- CI checks that `go.mod` stays at `go 1.24`, so a module requiring a newer Go is stopped.
- Components pinned to a version in the `Makefile` and `ci.yml` (socd, the CCCP server and auditing tool, restic, wimboot, golangci-lint, rest-server) and the container images' X.Y tags in `image/avbilder.txt` are checked every week by *Pinned versions* (`scripts/kolla-versioner.sh`). If something has a newer version, the issue *New versions of pinned components* is opened or updated. They are not merged automatically since a new version may need changes in the code. Our own projects (socd, CCCP, unattended-installer) are since [ADR 0033](0033-choosing-when-to-update.md) brought in every night when all tests pass.

## Consequences

- Claes needs to create the release key once (see *The release key* in `image/README.md`). If the private key is lost a new one can be created, but USB sticks with the old key will then no longer fetch new versions, and they need to be rewritten.
- The conductor normally sits behind the host and has no internet when it is installed. If the host has fetched a newer version, the conductor should get it too: connect the conductor to the internet during the installation, or rewrite the USB stick. The handbook says so.
- Installed machines are not updated by this; that is done by the update of the deployed environment, which uses the same releases and `internal/release`.
- The USB stick itself is not rewritten by the installer, since the system runs from it.
