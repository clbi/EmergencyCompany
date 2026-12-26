# 43. The sign-in service tells accounts apart by number

Status: decided (found in the security review of the chat; the solution is Claude's assumption)

## Context

The sign-in service kept passkeys and sessions under the username. Removing an account did not remove them. If a new person got the username of someone who had left, the passkey of the one who left signed in as the new person, in every service. Someone already signed in could also go on for up to ten hours after the account was removed.

It also kept every started sign-in in memory for 15 minutes. Anyone who reached the service could fill the memory without signing in.

## Decision

- Passkeys and sessions belong to the account's `uidNumber`. If the username now has another number, they do not work, and the new person starts without passkeys.
- The directory never uses a number again. It saves the next number for accounts and groups, instead of taking the highest one plus one.
- The sign-in service asks the directory each time a session is used. A removed or disabled account is out at once, and changed groups apply at the next sign-in to an app. If the directory does not answer, nobody gets further on a session.
- A started sign-in is kept, encrypted, in the user's browser instead of in the service.

## Alternatives

- **Remove passkeys when an account is removed.** The directory would have to tell the sign-in service, and a message that does not arrive leaves the hole open.
- **A limit on the number of started sign-ins.** Whoever fills the limit then keeps everyone else out.

## Consequences

- The services' own sessions are not affected: someone signed in to, for example, the vault stays signed in there for up to eight hours. The chat checks the account itself.
- The directory and the sign-in service should be restored from the same backup. If only the directory is restored to an older state, numbers given after that backup can be given again.
