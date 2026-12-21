# Handbook for the technician on site

This handbook is for you who arrive at a company that has been hit by ransomware, with EmergencyCompany's USB stick in your pocket. It describes what you need to bring, how to install the conductor and the host, what each question in the GUI means and how to check that everything works.

The concepts (conductor, host, plan, step, question, directory …) are explained in [CONTEXT.md](../../CONTEXT.md). The decisions behind them are in [docs/adr/](../adr/).

The conductor's GUI is in English. The installer on the USB stick, the alerts in socd and the pages of the vault and the sign-in service are still in Swedish; where the handbook names one of their labels it gives the Swedish label followed by the English meaning, for example **Värd** (Host).

## Overview

[![How the installation goes, from preparation to handover](installationsflode.svg)](installationsflode.svg)

The addresses in the network are in the [network map](natverkskarta.svg), and how the computers are installed and connected is in the [client flow](klientflode.svg).

## Chapters

1. [Preparation](01-forberedelser.md): hardware, the USB stick and the export package taken out in advance
2. [Installing the conductor and host](02-installation.md): the installer on the machines' screens
3. [The plan in the GUI](03-planen.md): every question, in the order it comes
4. [Users, sign-in and vault](04-anvandare.md): the directory, passkeys and where the passwords are
5. [Windows and Microsoft 365](05-windows-och-m365.md): the options and what they require
6. [Checking the result](06-kontroll.md): checklist before you hand over
7. [Alerts in socd](07-larm.md): what the alerts mean and what you do
8. [Troubleshooting](08-felsokning.md)
9. [The environment as code](09-miljon-som-kod.md): foretaget.yaml, the Git server, pull requests and deviations

## The short version

1. Bring the USB stick, two machines (conductor and a host with **two network cards**) or one machine for both, your own switch and preferably the export package with its passphrase.
2. Disconnect the old network. The new network is built on its own switch.
3. Decide the IP network before you install, for example `10.20.0.0/24`. The host gets `.2`, the conductor `.3`, the router becomes `.1`.
4. Boot the host from the USB stick, choose **Värd** (Host), static address `10.20.0.2/24`, choose the LAN card. Restart without the USB stick.
5. Boot the conductor, choose **Dirigent** (Conductor), static address `10.20.0.3/24`, gateway and DNS `10.20.0.1`. Restart without the USB stick.
6. The GUI is shown on the conductor's screen. Load the export package on the **Export package** page first, then answer the questions under **Plan**. Answer `natverk.subnat` with the same network you installed with.
7. Enter the pairing code from the host's screen when the conductor asks for it.
8. Add the users under **Users** once the directory is running, and yourself in the group `admins`.
9. Go through the [checklist](06-kontroll.md) and hand over the vault, socd and the initial passwords.

## What isn't there yet

- Printers are not included.
