# The USB image

The image is built with [mkosi](https://github.com/systemd/mkosi) and is based on Ubuntu 24.04 LTS. It contains the conductor, the host agent, Podman and libvirt.

## Building

Requires Linux, root, mkosi (version 20 or later), skopeo, zstd and network access to Ubuntu's package archive and Docker Hub.

```sh
sudo make image          # builds out/emergencycompany.raw
```

An image built locally does not look for newer versions, since it lacks the release key (see below).

## Releases

The Release workflow builds the image every night if `main` has changed, and otherwise once a week so that Ubuntu's security updates and new container images are included. Each release on the [releases page](https://github.com/clbi/EmergencyCompany/releases) has the image in parts (`emergencycompany.raw.zst.00`, `.01` …), the programs (`ec-program-linux-amd64.tar.zst`), `ec-usb` for Linux, macOS and Windows an SBOM (`ec-sbom.cdx.json`, see [ADR 0038](../docs/adr/0038-sbom.md)) and a version file (`manifest.json`) signed with the release key. See [ADR 0019](../docs/adr/0019-uppdateringar.md).

### The release key

The workflow needs the secret `EC_RELEASE_KEY` (the ed25519 key's seed, base64). Create it once, without the key showing on screen:

```sh
openssl genpkey -algorithm ed25519 -outform DER | tail -c 32 | base64 | gh secret set EC_RELEASE_KEY -R clbi/EmergencyCompany
```

Don't change the key unnecessarily: USB sticks with the old key then stop fetching new versions and need to be rewritten.

## Writing to a USB stick

The latest release, from any computer:

**Linux or macOS**, in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.sh | sh
```

**Windows**, in PowerShell (Windows asks for administrator rights, and the program continues in a new window):

```powershell
irm https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.ps1 | iex
```

The one-liners download `ec-usb` for the computer's system from the latest release ([scripts/usb.sh](../scripts/usb.sh), [scripts/usb.ps1](../scripts/usb.ps1)) and run it as root or administrator. `ec-usb` lists the USB disks (lsblk, diskutil or Get-Disk; never the system disk), asks which one to use and for confirmation, verifies `manifest.json` with the built-in release key and streams the parts through zstd straight to the disk, checking every part and the whole image. The first MiB, with the partition table, is written last, so an interrupted or corrupt write leaves a stick that does not boot. `ec-usb -disk /dev/sdX` skips the menu.

Your own build:

```sh
sudo dd if=out/emergencycompany.raw of=/dev/sdX bs=4M conv=fsync status=progress
```

## Newer version at installation

When the installer starts, it looks for up to 30 seconds for the latest release on the internet. If it is newer than the USB stick and the version file's signature is valid, it asks whether to install it instead. The image is then downloaded and written directly to the target disk, and each part and the whole image are checked against the version file. If the download is interrupted or something doesn't match, the USB stick's version is installed, so installation always works without internet.

## How it works

1. The machine boots from the USB stick with a read-only root. The installer is shown on the screen (and on the serial port).
2. The technician chooses the role (conductor, host or both on the same machine, ADR 0023), disk, hostname and network.
3. The USB stick's partitions are copied to the disk, and the role, network and hostname are written in. The root grows to the whole disk on first boot.
4. After a restart, `ec-dirigent.service` or `ec-vardagent.service` starts, or both. A host shows its pairing code on the console. The conductor's GUI is shown full screen on the machine's own screen (`ec-kiosk.service`, Chromium in cage) and is reached from other computers on port 8080. Ctrl+Alt+F1 shows the console with the address and the sign-in code, Ctrl+Alt+F7 goes back to the GUI. The script that starts Chromium, and the extension with the way back from other pages, are installed by the conductor (`internal/kiosk`, [ADR 0040](../docs/adr/0040-back-to-the-conductor.md)).

## Hardening

The image is hardened according to [ADR 0016](../docs/adr/0016-hardning.md): the files under `mkosi.extra/etc/` and the script `/usr/lib/emergencycompany/harda`, which runs when the image is built. The conductor gets its own firewall (`ec-brandvagg.service`). This is how the Linux part is tested against CCCP without building the image:

```sh
git clone https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP /tmp/cccp
sudo image/harda-test.sh /tmp/cccp
```

## Container images offline

The images in [avbilder.txt](avbilder.txt) (Mattermost, Postgres and Samba) are fetched by `make avbilder` and put on the USB stick in `/usr/lib/emergencycompany/images` as zstd-compressed docker archives. The host agent loads an image from there with `podman load` if it is missing locally, so the services start without internet. An image that is not on the USB stick is fetched from the internet as before. Add new images to the list when a service gets a new default image.

## Testing in QEMU

```sh
sudo make image-test     # boots the image and installs on an empty disk, see image/test.py
```

## Testing the whole restore

```sh
sudo -E make image-e2e   # after sudo make image
```

[e2e/e2e.py](e2e/e2e.py) installs the image as conductor and host in QEMU, connects them with bridges for the company network and the internet, runs the whole plan via the conductor's API and then checks from a client: DHCP, DNS, internet, LDAP, the chat with passkey, VPN, the vault, socd, Wi-Fi via RADIUS and that the firewall stops traffic from outside. Requires KVM; the tools needed are listed in the script. Runs every night in GitHub Actions (the workflow *Full rebuild*), which saves console logs and screenshots.

## Known limitations

- The computer must boot with UEFI and Secure Boot turned off (the image is not signed).
- The initrd only contains the kernel modules needed to find the root: USB storage, NVMe, SATA, SD/eMMC, virtio and the ext4 and FAT file systems. A computer whose system disk is on another controller (for example hardware RAID) can boot from the USB stick but not from the installed disk until the module is added to `KernelModulesInitrdInclude=` in `mkosi.conf`.
