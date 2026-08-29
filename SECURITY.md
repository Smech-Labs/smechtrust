# Security policy

`ca-trust` builds the system TLS CA trust store. A defect here can cause a
program to trust a CA it should not, or to reject a valid one -- so security
reports are taken seriously.

## Reporting a vulnerability

Please report suspected vulnerabilities privately, by email, to
Auke Kok <sofar@foo-projects.org>.

Not through the issue tracker. This project is hosted on a Forgejo instance
at code.foo-projects.org, and Forgejo has no private reporting channel: there
is no advisory workflow and no confidential issues, so an issue is
world-readable from the moment it is filed. Email is the only private route.

Include what you need to reproduce it: the command, the input certificates (or
a minimal stand-in), and what went wrong. We aim to acknowledge within a few
days.

## Scope

In scope:

- A wrong trust store: trusted certs missing from the output, distrusted certs
  present as anchors, or the reject list dropped.
- A non-atomic update that leaves a partial or corrupt store readable.
- Path or symlink handling that escapes `--root` or writes outside
  `/var/lib/ca-trust`.

Out of scope:

- Bugs in p11-kit itself -- `ca-trust` only orchestrates `trust extract` and
  does no certificate parsing. Report those upstream to p11-kit.
- The contents of the Mozilla CA set or which CAs are trusted.
