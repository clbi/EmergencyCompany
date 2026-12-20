# 11. Inloggning i Microsoft 365 med passkey via identitetstjänsten

Status: beslutad (antaganden gjorda av Claude, Claes har inte tillfrågats om detaljerna)

Ersätter delen om lösenord i [ADR 0010](0010-m365-som-tillval.md).

## Sammanhang

Claes vill ha en gemensam inloggning med passkey till alla appar, också Microsoft 365. Med ADR 0010 fick användarna separata startlösenord hos Microsoft. Entra ID kan i stället skicka inloggningen för en egen domän vidare till en extern identitetsleverantör (en *federerad* domän) med WS-Federation eller SAML 2.0. Identitetstjänsten kan redan SAML 2.0 ([fas 3](../plan.md)), så det räcker att lära den Microsofts krav och federera domänen via Microsoft Graph.

## Beslut

- **SAML 2.0, inte WS-Federation.** Domänen federeras med `POST /domains/{domän}/federationConfiguration` (`internalDomainFederation`) och `preferredAuthenticationProtocol: saml`. Appens befintliga behörighet `Domain.ReadWrite.All` räcker.
- Federationens värden: `issuerUri` är identitetstjänstens SAML-identitet (`https://id.<domän>/saml/metadata`), `passiveSignInUri` är `https://id.<domän>/saml/sso`, `signOutUri` är `https://id.<domän>/logout` och `signingCertificate` är SAML-certifikatet, som dirigenten läser ur identitetstjänstens metadata. `federatedIdpMfaBehavior` är `acceptIfMfaDoneByFederatedIdp` och `promptLoginBehavior` är `disabled`.
- Identitetstjänsten har alltid Microsoft 365 som SAML-app (`urn:federation:MicrosoftOnline`, svar till `https://login.microsoftonline.com/login.srf`). Den används först när domänen är federerad. Svaret följer Microsofts krav: signerad assertion, **beständigt NameID = användarnamnet** och attributet **`IDPEmail` = uid@domän** (UPN).
- **ImmutableID = användarnamnet.** Synken sätter `onPremisesImmutableId` till användarnamnet på alla användare, också före federationen, eftersom det inte går att ändra för användare i en federerad domän.
- **Passkey räknas som MFA.** Loggade användaren in med passkey skickar identitetstjänsten `authnmethodsreferences = multipleauthn`, så Microsoft inte ber om en andra faktor. Inloggning med lösenord skickar det inte.
- Planen frågar i steget för användare om de ska logga in med passkey (`m365.passkey`). Med ja visas inga startlösenord, och steget **m365passkey** federerar domänen när identitetstjänsten är igång. Med nej tas en tidigare federation bort.
- **Konton som tas bort ur katalogen spärras** (`accountEnabled: false`) och loggas ut från alla enheter (`revokeSignInSessions`) vid varje synk. Licens, e-post och filer finns kvar. Sidan Microsoft 365 har en knapp för att ta bort ett spärrat konto; Microsoft kan återställa det i 30 dagar. Konton som stängs av i katalogen loggas också ut.

## Konsekvenser

- Identitetstjänsten måste gå att nå där användarna loggar in i Microsoft 365: på kontoret, eller hemifrån via VPN. Telefoner utanför kontoret utan VPN kommer inte in. Att publicera identitetstjänsten på internet är ett senare beslut.
- Går identitetstjänsten ner kommer ingen in i Microsoft 365. Den globala administratören på onmicrosoft.com-domänen loggar alltid in hos Microsoft och kan ta bort federationen (eller svara nej i planen); användarna behöver då nya lösenord, som sätts i Microsofts administrationscenter.
- Microsofts dokumentation för SAML-federation anger RSA-SHA1, men rekommenderar SHA-256. Identitetstjänsten signerar med RSA-SHA256. Om en riktig tenant inte godtar det behöver signaturalgoritmen kunna väljas per SAML-app.
- Microsoft kan behöva en stund (upp till ett dygn enligt dokumentationen) innan inloggningen går via identitetstjänsten.
- Allt är testat mot den falska tenanten (`internal/m365/m365test`), som nu också tar emot SAML-svaret som `login.srf` och kontrollerar signatur, utfärdare, mottagare, NameID mot ImmutableID, `IDPEmail` och att kontot inte är spärrat. Ett prov mot en riktig tenant behöver en människa med en testtenant.
