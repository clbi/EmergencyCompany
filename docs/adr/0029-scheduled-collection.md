# 29. Scheduled collection and the one-way receiver

Status: decided (Claes asked for a collector that runs regularly on a machine and puts what it collects on USB sticks, in a separate S3 store, or in a running EmergencyCompany through a receiver on the WAN side that works like a data diode; the details are Claude's assumptions)

## Context

An export package ([ADR 0012](0012-exportpaket.md)) is only as good as the last time somebody remembered to make one. A scheduled task with flags was possible, but then the passphrase had to be on the computer, the package ended up on the same computer, and nobody noticed when it stopped working. The computer that collects is also in the network that will be attacked, so whatever it can reach the attacker can reach too.

## Decision

### Collecting

- The guide's last step, **Automatic**, sets it up: what to read, where to put the packages, the time and a passphrase. The program copies itself to a permanent place and is run every day by the computer's own scheduler (`ec-export -collect`): Task Scheduler as SYSTEM on Windows, systemd on Linux, launchd on Mac. The guide has to be started as an administrator for this step only.
- The packages are **sealed**. The passphrase gives a key pair (scrypt, then X25519), and only the public half is saved. Each package has a key of its own. The computer can make packages but not open them, neither old nor new ones. The conductor opens them with the same passphrase, like any `.ecx`.
- The computer does keep what it needs to work: the crisis documents, what each source gave the last time, and the sign-ins to the sources and targets. The folder is only readable by administrators.
- A source that cannot be read is replaced by what it gave last time, with a warning in the package. A target that fails does not stop the others. The guide shows how the latest run went.

### Targets

All chosen targets get every package.

1. **USB**: every plugged-in stick that is an EmergencyCompany stick, or has an empty file named `emergencycompany.usb`. The same stick then has both the installation and the latest two packages. The installation copies the stick's visible partition to the conductor, which shows the packages on the Export package page. Nothing is formatted, and other sticks are left alone.
2. **S3**: any provider. The program only ever adds objects, so the key only needs `s3:PutObject`. Together with Object Lock the computer can then neither read, change nor remove what is there. Clearing out old packages is a lifecycle rule in the bucket.
3. **Receiver** on an EmergencyCompany that is already running, for example on standby at another site, see below.
4. A folder, for those who already have a way of moving files.

### The receiver

- A service of its own, `intake`, on the router. It is installed and on from the start (Claes), so that an installation on standby is ready without anyone remembering to turn it on. The firewall opens TCP 7446 from the internet. It can be turned off on the Export package page, which also closes the port.
- From the outside there is exactly one thing to do: hand in a new package under a new name. Nothing can be listed, read, changed or removed, and the answer only says whether it went well. Reading is on another port (7447) that only listens on the router's address in the company network and requires the conductor's client certificate.
- The conductor shows a **code** with the address, the fingerprint of the receiver's certificate and a token. It is pasted into the guide. The certificate is self-signed and says nothing about the company; the collector recognises it by the fingerprint, so no CA has to be installed.
- Only encrypted packages are accepted. The receiver cannot open them and neither can the conductor, until somebody chooses one and enters the passphrase. Nothing is loaded on its own.
- At most five packages a day are accepted, and the latest 30 days that have packages are kept. Somebody who has stolen the code can therefore not push out the good packages in one night, and the conductor shows when each one arrived.
- When packages have arrived but none in three days, the conductor logs an error, and socd raises an alert. The packages are in the nightly backup.

### Getting going

Claes: start it up on a network of its own, load the latest, and go. On the Export package page every collected package has **Load and start**. After the passphrase the conductor

- answers the plan's questions about the company's name and domain, unless they are answered already,
- puts the crisis documents on the conductor and the chosen ones on the intranet,
- reruns the DNS step, so that the company's records are included,
- creates accounts and groups for the people in the package as soon as the directory is running, and shows the initial passwords. They are kept (in a file only root can read) until someone says they are taken care of, also through a restart.

Accounts that already exist are left alone, so it can be done again with a newer package. People who are in the directory but not in the package are listed, not removed. The rest of the plan's questions, such as the network cards, are answered when the installation is made ready.

## Consequences

- Every installation has a port open to the internet. A company that does not collect to it should turn it off.

- The receiver is one-way **in software**. It is not a physical data diode: an error in the TLS code or in the service could in theory let someone in to its container on the router. Those who need a physical diode can put one between two folders and use the folder target.
- Whoever takes over the collector's computer can send false packages from then on. They cannot be told from real ones by the encryption, since the key is public. Choose a package from before the attack; the time shown is the receiver's own.
- Lost passphrase means lost packages. There is no way around it.
- An environment built before the receiver existed needs the step Firewall and router rerun.
- Turning the receiver on or off restarts the firewall, which breaks connections for a few seconds.
- The setting is in the conductor's state, not in `foretaget.yaml`.
- Entra ID needs an app registration with a secret, since nobody is there to sign in. The secret expires and has to be renewed; the guide shows the error when it has.
- Not tried against a real domain, a real tenant or a real provider yet. The signature for S3 is tested against Amazon's published example.
