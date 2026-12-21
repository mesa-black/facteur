# Contributing

Facteur is small on purpose, and most of what it knows fits in one file:
[`brands.txt`](brands.txt), the names that fake messages borrow and the domains
those senders really write from. That list is where help counts most.

## Adding a brand or a domain

A brand Facteur does not know passes unnoticed. If one is missing, or a brand
it knows writes from a domain the list lacks, open a pull request that changes
`brands.txt`.

One line per brand:

```
Name: keyword, keyword | domain domain
```

- **Name** is what Facteur prints: `Claims to be Name, but writes from…`.
- **Keywords** are matched in the sender's display name as whole words, case
  and accents ignored, and read the way a person reads them: `lnfosAmeIi`
  holds `ameli`. A capital after a small letter starts a word, so
  `InfosAmeli` holds `ameli` too. Keep them specific: a common word as a
  keyword turns real messages red.
- **Domains** are the ones the brand really sends from. Their subdomains are
  included: `ameli.fr` covers `mail.ameli.fr`.

In the pull request, give **a source for each domain**: the brand's own page
that names it, its DMARC record, or the headers of a genuine message (the
`From` and `Authentication-Results` lines are enough; remove your own
address). A domain added without a source lets a fraudster's domain through,
which is worse than a missing brand.

What stays out, and why:

- **brands whose domain is also a public mailbox** (orange.fr, sfr.fr,
  free.fr, laposte.net, icloud.com, outlook.com, gmail.com): anybody can hold
  an address there, so the domain proves nothing;
- **banks**, for now: they write from too many domains to list without
  checking each one. A bank with a short, documented list of domains is
  welcome.

Before merging, each domain is checked against its source, and the keywords
against real messages from the brand: they must not raise an alarm. Run
`make test` before you push; it needs only Docker or Podman.

For a brand that matters only to you, there is no need to wait:
`facteur sender --brands=file` adds the lines of your own file.

## Other mail clients

Apple Mail has a rule script today (`make mail`). **Thunderbird and Outlook
are on the way.** If you would like to test them, or know one of them well,
open an issue: it helps to know who reads mail where.

## Code

`make test` checks formatting, runs `go vet` and the tests, in a pinned Go
image. Test messages and reports in `testdata/` use documentation addresses
(RFC 5737) and `example.org`, never real ones.

Facteur reads headers, never the body of a message, and never goes on the
network. A change that would need either is a discussion to open first, in an
issue.

## Security

A flaw that lets a fake sender pass, or makes Facteur misread a report: see
[`SECURITY.md`](SECURITY.md) rather than a public issue.
