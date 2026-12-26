# 46. Our own webmail instead of Roundcube

Status: decided (Claes approved building it ourselves; the details are Claude's assumptions). Replaces the webmail in [ADR 0032](0032-local-email.md). The mail server is still Stalwart.

## Context

The webmail was Roundcube: PHP and Apache in a container of their own, with a database, a plugin of ours, a configuration file in PHP and a start script that copied the program at each start. Roundcube only signs in with a password, so our service made one for each person, kept it, and put it in each request on the way there. All of this was to show and send email, which the mail server can do over JMAP, an API with JSON.

## Decision

- **The webmail is a part of `ec-svc mail`,** which already stood in front of Roundcube with the company's sign-in. One container and one image less.
- **It talks JMAP to Stalwart as the person who is signed in,** with the administrator's right to act as someone else. There are no passwords for people's mailboxes. The page has an API of its own with the few things it needs; it never sends JMAP itself. Stalwart decides what a person may see.
- **It stores nothing.** Emails, drafts, folders and signatures are in Stalwart, so they are the same in other email programs and are in the backup with the mailboxes.
- **Someone who is disabled is signed out within two minutes.** The people and groups are read from the directory, which is also the address book. A session belongs to the account's number, not only its name ([ADR 0043](0043-accounts-are-told-apart-by-number.md)).
- **Emails are written as plain text.** Answers quote the text of the email. It keeps what we send simple and safe, and everyone can read it.
- **A group's mailbox sends from the group's address,** and what is sent is in the group's folder for sent emails, so that the others see that it has been answered.
- **What is sent is a saved draft.** Once it is sent it is no longer a draft, so asking twice does not send it twice.

### Emails from strangers

An email's HTML is written by anyone in the world, and this company has just been attacked. There are three layers, and each is enough on its own to stop scripts:

1. The server leaves only the elements and attributes on a list (`internal/services/mail/html.go`). Scripts, forms, frames, SVG and anything that goes to another page by itself are gone.
2. The email is a page of its own with a policy (CSP) that allows no scripts, no forms and nothing from the internet.
3. The page is shown in a sandboxed frame, which to the browser is another site. It cannot reach the webmail, its cookies or its API.

Also:

- Pictures from the internet are not fetched until the person asks, since they tell the sender that the email has been read.
- Files are always downloaded, apart from pictures in four formats that are recognised by their contents.
- A sender outside the company is marked as such, and there is a warning if the name is that of someone in the company.

## Alternatives

- **Keep Roundcube.** It works and has more functions, but it is the only PHP in the product, has had serious security holes that were used in attacks, and needs the passwords.
- **Another finished webmail** for JMAP. Those there are bring a build chain and dependencies in JavaScript of their own, and need the sign-in to be solved again.

## Consequences

- We fix the bugs and security holes ourselves.
- There is no formatted text when writing, no private address book, no filters and no automatic answers. An email program over IMAP can be used for more.
- The people written to lately are suggested along with everyone in the company; they are read from the sent emails.
- As before, the webmail is not behind the web application firewall ([ADR 0035](0035-web-application-firewall.md)): what people write in emails looks like attacks far too often.
- Nothing is moved from Roundcube. Nobody ran the system yet (Claes, 2026-12-26).
