# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/mailhdr/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue.

mailhdr is meant to be pointed at hostile input (phishing samples, abuse
reports). Crashes, hangs, excessive memory use, reading beyond the 1 MiB
header limit, terminal escape sequences passed through to the output, and
findings that a crafted message can suppress (for example by making a
forged `Authentication-Results` header trusted by default) are security
issues.

Do not attach real messages to a report; anonymise them first.
