# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `Parse` / `FromHeader`: read the header section of a message (eml, mbox
  entry or pasted headers), decode RFC 2047 words, list Received hops
  oldest first with per-hop delays.
- `ParseReceived` and `ParseAuthResults` (RFC 8601, including the ARC
  variant) for single header values.
- `Analyze` with findings for DMARC/SPF/DKIM results and alignment,
  missing or repeated mandatory headers, Reply-To and display-name tricks,
  clock skew, slow hops and Date drift. Only the topmost (or a chosen
  authserv-id's) Authentication-Results headers are trusted.
