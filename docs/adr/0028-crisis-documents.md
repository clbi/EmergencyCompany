# 28. Crisis documents in the export package and on the intranet

Status: decided (Claes asked for a guide that collects documents and for publishing them on the intranet if wanted; the details are Claude's assumptions)

## Context

`ec-export` ([ADR 0012](0012-exportpaket.md)) takes out what computers know. What people need the first days, such as the crisis plan, the insurance policy and the suppliers' numbers, was only a checklist in the report, and those documents are usually on the file server that gets encrypted. The program was also only a command with flags.

## Decision

- Without flags `ec-export` starts a **guide** in the web browser: open the earlier package, read users and network, add documents, save. It is the same program, so there is still one file to copy. The page is served on 127.0.0.1 on a random port and a random path, and checks the Host header, so that neither other computers nor other web pages can reach it. Scheduled runs keep using flags ([ADR 0029](0029-scheduled-collection.md) later added a step for them).
- The guide has a fixed list of **kinds of documents**, with an explanation and for some a template to fill in. A document is a file or a text written in the guide. A kind that has a document is ticked off the checklist of what remains to collect by hand.
- The documents are ordinary files in the package, next to the users, and are encrypted with it. They are checked by checksum when the package is read. At most 50 MB each and 150 MB together.
- Each document has the choice **all staff may read it**. It is never chosen from the start, since many of the documents are sensitive. The technician can change the choice on the conductor, and that choice then goes before the one in the package.
- The conductor keeps all documents in its state directory, which is in the nightly backup. They stay when the package is removed.
- The conductor decides what is on the intranet. It compares with the intranet's list at every change and every hour, sends what is missing and takes away the rest, over mutual TLS on port 7444. Only the certificate with the conductor's name is accepted. If the intranet cannot be reached, it tries again every minute and the page says so.
- On the intranet the documents are shown to everyone who has signed in, and are always downloaded as files, never shown inside the page, so that an HTML file cannot run scripts there.

## Consequences

- Passwords do not belong in the documents. The guide says so but cannot check it.
- A monthly scheduled run needs `-previous`, otherwise the new package has no documents.
- The documents go out of date. The guide shows each document's date.
- Staff can only read them once the intranet is running and they have an account. The crisis plan should also be on paper.
