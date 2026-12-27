# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- `mailhdr` command: text report (headers, trusted authentication results,
  hop table, findings) or `-json`, `-authserv-id`, `-slow-hop`, `-skew`,
  `-strict`, `-q`; reads files or stdin; control characters from headers
  are neutralised before printing.
- Release binaries for Linux, macOS, Windows (amd64, arm64) and FreeBSD (amd64) with
  SHA256SUMS.

- `Parse` / `FromHeader`: read the header section of a message (eml, mbox
  entry or pasted headers), decode RFC 2047 words, list Received hops
  oldest first with per-hop delays.
- `ParseReceived` and `ParseAuthResults` (RFC 8601, including the ARC
  variant) for single header values.
- `Analyze` with findings for DMARC/SPF/DKIM results and alignment,
  missing or repeated mandatory headers, Reply-To and display-name tricks,
  clock skew, slow hops and Date drift. Only the topmost (or a chosen
  authserv-id's) Authentication-Results headers are trusted.

[Unreleased]: https://github.com/thanhan92f1/mailhdr/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/mailhdr/releases/tag/v0.1.0
