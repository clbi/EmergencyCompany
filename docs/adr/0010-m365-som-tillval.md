# 10. Microsoft 365 as an option via Microsoft Graph

Status: decided (assumptions made by Claude, Claes has not been asked about the details)

## Context

The company can choose Microsoft 365 for email, Teams and SharePoint, and then join the Windows computers to Entra ID ([ADR 0003](0003-windows-anslutning.md)). A tenant and licences require an agreement and payment at Microsoft and cannot be created automatically. Everything after that can be done with Microsoft Graph.

## Decision

- The plan asks early whether M365 is to be used (`m365.val`). If the technician answers no, the M365 steps are done immediately.
- The technician creates the tenant and buys licences themselves. The GUI links to Microsoft's page and suggests Microsoft 365 Business Premium, which also gives Intune. The technician enters the tenant's name (`foretaget.onmicrosoft.com`), which is checked against Microsoft's sign-in.
- The conductor signs in with a **device code** as global administrator, with Microsoft Graph PowerShell's public client ID. The code is shown as a question in the GUI that disappears by itself when the sign-in is done. The sign-in is used only to create an **app registration** of its own ("EmergencyCompany dirigent") with application permissions and the administrator's consent, and a client secret valid for two years. Everything else is done with the app's own token, so that the sync works without the administrator.
- The app's permissions: `Organization.Read.All`, `Domain.ReadWrite.All`, `User.ReadWrite.All`, `LicenseAssignment.ReadWrite.All`, `Group.ReadWrite.All` and `Sites.Read.All`.
- The company's domain is added to the tenant. The technician adds Microsoft's TXT record at the domain's DNS provider; the question is accepted only when Microsoft has verified the domain. The domain becomes the default domain with the services email, Teams and Intune.
- Microsoft's DNS records (MX, SPF, autodiscover, Teams SRV, plus `enterpriseregistration` and `enterpriseenrollment` for Entra join) are shown in the GUI for the public DNS and are also added to the **internal DNS**, which is authoritative for the company's domain from the inside.
- **The directory is the source of truth.** Each user becomes `uid@domain` in the tenant with the same name, disabled users become disabled, and all active users get the licence the technician chose. New accounts get an initial password that must be changed at first sign-in; the initial passwords are shown and can be printed on the GUI's Microsoft 365 page. Accounts removed from the directory are not removed in the tenant, but marked on the page.
- One team (Microsoft 365 group with Teams and a SharePoint site) is created for the whole company (`alla@domain`) and one per group in the directory except `admins`. The global administrator becomes the owner, since Teams requires an owner. Members are added but never removed.
- The GUI's Microsoft 365 page shows the state and can sync users and teams again when the directory has changed.
- The client secret is stored among the conductor's secrets and in the vault under `tjanster/m365/`.

## Consequences

- The passwords in M365 are separate from the directory's. Superseded by [ADR 0011](0011-m365-inloggning-med-passkey.md): the users can sign in to M365 with a passkey via the identity service, and accounts removed from the directory are blocked.
- The sync only goes from the directory to the tenant, and only when the plan runs or someone presses sync. A recurring sync can be added later.
- Autopilot and provisioning packages for Entra-joined Windows computers are not included here.
- Everything against Microsoft is tested against a fake in-memory tenant (`internal/m365/m365test`). A first trial against a real tenant needs a human with a test tenant.
