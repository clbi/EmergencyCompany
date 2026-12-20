# 3. Windows-anslutning till Entra ID eller Samba AD

Status: beslutad

## Sammanhang

Windows kan inte domänanslutas mot en ren LDAP-katalog. Det kräver Active Directory (Kerberos, SMB, gruppolicy) eller Entra ID.

## Beslut

Teknikern väljer per installation hur Windows-maskiner ansluts:

- **Entra ID**, när M365 är valt.
- **Samba AD**, som deployas som en container på en värd och får sina användare från katalogen.

## Konsekvenser

Två vägar att testa i fas 4. Katalogen förblir sanningskällan för användare, och synkas till Samba AD eller Entra ID.
