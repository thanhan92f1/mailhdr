# mailhdr

[![CI](https://github.com/thanhan92f1/mailhdr/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/mailhdr/actions/workflows/ci.yml)

Explain an email's headers from the command line: the path it took through
`Received` headers with per-hop delays, the SPF / DKIM / DMARC results the
receiving server recorded, and the things that usually matter when someone
asks "why did this land in spam?" or "is this phishing?".

```text
$ mailhdr suspicious.eml
From:     "billing@example.org" <billing@attacker.example>
Subject:  Invoice overdue
Date:     2026-12-26 03:04:00 +0000
Auth:     mx.example.net: spf=softfail dkim=none dmarc=fail

Hops (oldest first):
  #  FROM            IP            BY                WITH  TIME (UTC)           DELAY
  1  localhost       -             bulk.example      SMTP  2026-12-26 03:05:00
  2  unknown         198.51.100.7  mx.example.net    SMTP  2026-12-26 03:00:00  -5m0s
  3  mx.example.net  -             imap.example.net  LMTP  2026-12-26 03:45:00  45m0s
Total delay: 40m0s

error    dmarc-fail            DMARC failed for example.org (policy quarantine)
warning  spf-softfail          SPF soft-failed for example.org
warning  dkim-none             the message is not DKIM-signed
warning  reply-to-differs      Reply-To domain payments.example differs from From domain attacker.example; replies go elsewhere
warning  display-name-address  From display name contains the address billing@example.org but the real address is billing@attacker.example
warning  clock-skew            hop 2 (by mx.example.net) is 5m0s earlier than the previous hop; one of the clocks is wrong
warning  slow-hop              hop 3 (by imap.example.net) took 45m0s
warning  no-message-id         the message has no Message-ID header; some receivers penalise this
```

It is a single static binary with no dependencies, so it is handy on a mail
server, in a support team's toolbox, or in a script that triages abuse
reports. The same logic is available as a Go package.

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/thanhan92f1/mailhdr/releases) and check
it against `SHA256SUMS`, or build from source with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/mailhdr/cmd/mailhdr@latest
```

## Usage

```sh
mailhdr message.eml                 # one message
mailhdr -q inbox/*.eml              # only the findings, one block per file
pbpaste | mailhdr                   # headers copied from "Show original"
mailhdr -json message.eml | jq .    # machine-readable
mailhdr -authserv-id mx.example.net message.eml
```

| Flag | Meaning |
|------|---------|
| `-json` | JSON array with the parsed message, total delay and findings per file. |
| `-authserv-id ID` | Trust only `Authentication-Results` headers from this server (see below). |
| `-slow-hop 10m` | Report hops slower than this. |
| `-skew 2m` | Report hops that appear to go back in time by more than this. |
| `-strict` | Exit 1 on warnings as well as errors. |
| `-q` | Print only the findings. |

Exit status: 0 no errors, 1 at least one error (or warning with `-strict`),
2 a file could not be read or parsed.

Input can be a full `.eml` file, an mbox entry (a leading `From ` line is
skipped) or just the header block. Only the headers are read (at most
1 MiB); bodies are ignored.

## What it checks

| Code | Severity | Meaning |
|------|----------|---------|
| `dmarc-fail` | error | The receiver's DMARC evaluation failed. |
| `dmarc-<result>` | warning | DMARC returned something other than pass/fail (none, temperror...). |
| `spf-fail`, `spf-softfail`, `spf-error` | warning | SPF did not pass; `spf-error` covers temperror/permerror. |
| `dkim-none`, `dkim-fail` | warning | No signature, or no signature verified. |
| `dkim-unaligned` | info | DKIM passed only for a domain unrelated to the From domain. |
| `no-from`, `multiple-from` | error | Missing or repeated From header. |
| `bad-from`, `no-date`, `bad-date`, `no-message-id` | warning | Malformed or missing RFC 5322 headers. |
| `reply-to-differs` | warning | Replies go to a different organisation than the sender. |
| `display-name-address` | warning | The display name shows one address while the message is from another, a classic phishing trick. |
| `return-path-unaligned` | info | The envelope sender's domain differs from From (normal for ESPs and lists). |
| `clock-skew`, `slow-hop` | warning | A hop goes back in time, or took longer than `-slow-hop`. |
| `date-future`, `date-old` | warning / info | The Date header disagrees with the first Received timestamp. |
| `no-auth-results`, `no-trusted-auth`, `no-received`, `hop-no-time` | info / warning | Information that is missing from the headers. |

### Which Authentication-Results to trust

Anyone can add an `Authentication-Results: ... dmarc=pass` header before
sending. Only headers added by your own receiving servers mean anything. By
default mailhdr trusts the topmost one, which is what the last server in
the chain added. If your provider adds several, or you are looking at a
message that went through forwarding, pass `-authserv-id` with your
receiving server's identifier (the first word of its header) to trust every
header from it and nothing else.

## Library

```go
m, err := mailhdr.Parse(file)
if err != nil { ... }
for _, h := range m.Hops {            // oldest first
	fmt.Println(h.From, h.IP, h.By, h.Delay)
}
for _, f := range mailhdr.Analyze(m, mailhdr.Options{}) {
	fmt.Println(f.Severity, f.Code, f.Message)
}
```

`ParseReceived` and `ParseAuthResults` are exported for use on single
header values. See the [package documentation](https://pkg.go.dev/github.com/thanhan92f1/mailhdr).

## Limitations

* mailhdr reports what the receiving server recorded; it does not verify
  DKIM signatures or look up SPF and DMARC records itself.
* DMARC alignment for the DKIM check uses a short built-in list of
  second-level registry labels (`co.uk`, `com.vn`...) instead of the full
  Public Suffix List, so a few exotic suffixes are treated as organisations.
* `Received` headers have no strict grammar in practice. Unknown formats are
  kept in `raw` and only the parts that could be recognised are shown.
* Headers below the topmost trusted server can be forged by the sender,
  including the Received lines; treat the oldest hops as claims.

## License

MIT, see [LICENSE](LICENSE).
