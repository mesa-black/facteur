# Facteur

Who writes in your name? Every day, the servers that receive messages in your
domain's name send it reports nobody opens: who wrote as you, what failed,
which server could not deliver to you encrypted. **Facteur reads them on your
machine and tells you, plainly, whether you can tighten the screws:
`p=reject` for DMARC, `enforce` for MTA-STS.**

```
$ facteur --lang=en reports/

DMARC · example.org · policy p=quarantine
  1 report(s), 2026-12-10 to 2026-12-11 (1 day(s)), from receiver.example
  43 messages in the domain's name, 40 passed DMARC (93%)

  ✗       3  Not authenticated: no signature, no SPF
             1 address: 198.51.100.7 · receiver.example
             3 sent to spam
  ✓      40  DKIM example.org (mailer1)
             1 address: 192.0.2.10 · receiver.example

  → 3 message(s) failed. If those servers are yours, sign their mail with
    DKIM for this domain before going further; if they are not, it is forged
    mail, which p=reject refuses.

TLS-RPT · example.org · sts · mode testing
  122 sessions, 2 failed
  ✗       2  certificate-expired · mx.example.org · sender.example

  → Sessions failed: in enforce mode, that mail would have been refused
    rather than delivered in clear. Fix them before enforce.
```

## What it reads

- **DMARC aggregate reports** ([RFC 7489](https://www.rfc-editor.org/rfc/rfc7489)):
  who sent mail in the domain's name, and whether it was signed. Facteur
  groups the rows by sender, named by the DKIM signature that vouched for
  them (`example.org (mailer1)`), and puts what failed first.
- **SMTP TLS reports** ([RFC 8460](https://www.rfc-editor.org/rfc/rfc8460)):
  how the senders' sessions to your mail servers went under your MTA-STS or
  DANE policy, and which failed and why.

It takes the attachments as they arrive, `.xml`, `.json`, their `.gz` and
`.zip` archives, or a folder of them. A report received twice is counted once.

## What it does not do

- **No network.** It reads files and nothing else: no request, no DNS, no
  update check.
- **No third party.** Your reports list the address of everybody who writes to
  you. Handing them to an online service to be read is the thing this tool
  exists to avoid.
- **No mailbox.** It does not log in to your mail and keeps no password.

## Install

One static binary per platform is attached to each
[release](https://github.com/mesa-black/facteur/releases): macOS and Linux
(amd64, arm64), Windows (amd64). Check it before running it:

macOS (`facteur-darwin-amd64` on an Intel Mac):

```
$ f=facteur-darwin-arm64
$ curl -LO https://github.com/mesa-black/facteur/releases/download/v0.2.0/$f
$ curl -LO https://github.com/mesa-black/facteur/releases/download/v0.2.0/SHA256SUMS
$ shasum -a 256 -c SHA256SUMS --ignore-missing
$ gh attestation verify $f --repo mesa-black/facteur
$ chmod +x $f && sudo mv $f /usr/local/bin/facteur
```

Linux (`facteur-linux-arm64` on ARM):

```
$ f=facteur-linux-amd64
$ curl -LO https://github.com/mesa-black/facteur/releases/download/v0.2.0/$f
$ curl -LO https://github.com/mesa-black/facteur/releases/download/v0.2.0/SHA256SUMS
$ sha256sum -c SHA256SUMS --ignore-missing
$ gh attestation verify $f --repo mesa-black/facteur
$ chmod +x $f && sudo mv $f /usr/local/bin/facteur
```

Windows, in PowerShell (Windows 10 or 11); the two checksums printed must be
the same:

```
> curl.exe -LO https://github.com/mesa-black/facteur/releases/download/v0.2.0/facteur-windows-amd64.exe
> curl.exe -LO https://github.com/mesa-black/facteur/releases/download/v0.2.0/SHA256SUMS
> (Get-FileHash .\facteur-windows-amd64.exe).Hash.ToLower()
> Select-String facteur-windows-amd64.exe .\SHA256SUMS
> gh attestation verify facteur-windows-amd64.exe --repo mesa-black/facteur
```

The checksum says the file is the one published; the attestation says it was
built by this repository's workflow, from the release's tag. `SHA256SUMS.ots`
anchors the checksums in Bitcoin (OpenTimestamps): they existed no later than
the block it names.

With Go: `go install github.com/mesa-black/facteur/cmd/facteur@latest`. With
only a container engine: `make build` writes `bin/facteur`.

## Use

```
facteur [--lang=fr|en] [--json] <file or folder>...
```

- `--lang` picks the language of the summary; by default the one of your
  system.
- `--json` writes the summary for a machine.
- Exit status `0` when every message and every session passed, `1` when
  something failed, `2` when nothing could be read: it fits in a scheduled
  task.

## When it says "ready"

Facteur calls a domain ready for `p=reject` when every message in its reports
passed DMARC, and ready for `enforce` when no TLS session failed, **over at
least 14 days of reports**. That figure is ours, not a standard: a sender that
writes once a fortnight should have had the time to show up once. Under it,
Facteur says to wait.

It cannot tell your servers from someone else's. A failing sender is listed
with its addresses and the receivers that saw it; whether it is yours is for
you to say.

## Who really writes to you

The other way round: a message that reached you, under a name that is not its
sender's. The fake "Ameli" messages pass every check: a hacked account at a
real company sends them, signed, from that company's servers. Mail clients
show the name, "InfosAmeli", in large, and the domain, `zoomcare.com`, not at
all.

```
$ facteur sender --lang=en message.eml
From: InfosAmeli <contact@m.example.com>
  receiver.example checked the domain m.example.com: DMARC pass.
  ✗ Claims to be Ameli, but writes from m.example.com. Ameli writes from ameli.fr, assurance-maladie.fr.
```

It reads the headers of the message, never its body: the `From` name and
address, and the DMARC verdict your provider wrote in `Authentication-Results`
(the topmost one; a sender can write its own lower down). It alarms when the
name claims a brand the domain does not belong to, when the provider found the
address forged (`dmarc=fail`), or when the name shows another address. The
brands and their domains are in [`brands.txt`](brands.txt); `--brands=file`
adds yours. A brand it does not know passes unnoticed: it narrows the trick,
it does not end it. A brand or a domain missing from the list: see
[`CONTRIBUTING.md`](CONTRIBUTING.md). Exit status `1` on an alarm.

**In Apple Mail**, `make mail` installs Facteur in `~/.local/bin` and a rule
script in `~/Library/Application Scripts/com.apple.mail`. Then in Mail:
Settings › Rules › Add Rule, *Every Message*, perform *Run AppleScript*
`facteur-sender`. Every new message goes through it and the fake ones turn
red. For one already received: select it, Message › Apply Rules.

## Develop

`make test` checks formatting, runs `go vet` and the tests, in a pinned Go
image. The test reports in `testdata/` use documentation addresses
(RFC 5737) and `example.org`.

The website is `site/`: static, no script, fonts served from the site.
`make site` serves it locally.

## Licence

MIT. Facteur is a [BlackMesa](https://mesa.black/en/services/) tool, like
[Sablier](https://github.com/mesa-black/sablier) and
[Stellar](https://stellar.mesa.black/).
