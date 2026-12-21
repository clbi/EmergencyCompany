# 11. Sign-in to Microsoft 365 with passkey via the identity service

Status: decided (assumptions made by Claude, Claes has not been asked about the details)

Replaces the part about passwords in [ADR 0010](0010-m365-som-tillval.md).

## Context

Claes wants one shared sign-in with passkey for all apps, Microsoft 365 included. With ADR 0010 the users got separate initial passwords at Microsoft. Entra ID can instead pass the sign-in for a custom domain on to an external identity provider (a *federated* domain) with WS-Federation or SAML 2.0. The identity service already speaks SAML 2.0 ([phase 3](../plan.md)), so it is enough to teach it Microsoft's requirements and federate the domain via Microsoft Graph.

## Decision

- **SAML 2.0, not WS-Federation.** The domain is federated with `POST /domains/{domain}/federationConfiguration` (`internalDomainFederation`) and `preferredAuthenticationProtocol: saml`. The app's existing permission `Domain.ReadWrite.All` is enough.
- The federation's values: `issuerUri` is the identity service's SAML identity (`https://id.<domain>/saml/metadata`), `passiveSignInUri` is `https://id.<domain>/saml/sso`, `signOutUri` is `https://id.<domain>/logout` and `signingCertificate` is the SAML certificate, which the conductor reads from the identity service's metadata. `federatedIdpMfaBehavior` is `acceptIfMfaDoneByFederatedIdp` and `promptLoginBehavior` is `disabled`.
- The identity service always has Microsoft 365 as a SAML app (`urn:federation:MicrosoftOnline`, responding to `https://login.microsoftonline.com/login.srf`). It is used only once the domain is federated. The response follows Microsoft's requirements: signed assertion, **persistent NameID = the username** and the attribute **`IDPEmail` = uid@domain** (UPN).
- **ImmutableID = the username.** The sync sets `onPremisesImmutableId` to the username on all users, also before federation, since it cannot be changed for users in a federated domain.
- **Passkey counts as MFA.** If the user signed in with a passkey, the identity service sends `authnmethodsreferences = multipleauthn`, so Microsoft doesn't ask for a second factor. Sign-in with a password doesn't send it.
- In the users step the plan asks whether they are to sign in with passkey (`m365.passkey`). With yes no initial passwords are shown, and the step **m365passkey** federates the domain once the identity service is running. With no, an earlier federation is removed.
- **Accounts removed from the directory are blocked** (`accountEnabled: false`) and signed out from all devices (`revokeSignInSessions`) at every sync. Licence, email and files remain. The Microsoft 365 page has a button to delete a blocked account; Microsoft can restore it for 30 days. Accounts disabled in the directory are also signed out.

## Consequences

- The identity service must be reachable where the users sign in to Microsoft 365: at the office, or from home via VPN. Phones outside the office without VPN can't get in. Publishing the identity service on the internet is a later decision.
- If the identity service goes down nobody gets into Microsoft 365. The global administrator on the onmicrosoft.com domain always signs in at Microsoft and can remove the federation (or answer no in the plan); the users then need new passwords, which are set in Microsoft's admin center.
- Microsoft's documentation for SAML federation states RSA-SHA1, but recommends SHA-256. The identity service signs with RSA-SHA256. If a real tenant doesn't accept that, the signature algorithm needs to be selectable per SAML app.
- Microsoft may need some time (up to a day according to the documentation) before the sign-in goes via the identity service.
- Everything is tested against the fake tenant (`internal/m365/m365test`), which now also receives the SAML response as `login.srf` and checks signature, issuer, recipient, NameID against ImmutableID, `IDPEmail` and that the account is not blocked. A trial against a real tenant needs a human with a test tenant.
