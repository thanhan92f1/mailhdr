# Contributing

Thanks for your interest in mailhdr.

## Ground rules

* Never paste real messages into issues or test data. Reduce them to the
  headers that matter and replace names, addresses and IPs with the
  reserved `example.com` / `example.net` / `example.org` domains and the
  documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`.
* New `Received` formats are welcome: add the anonymised header to
  `received_test.go` together with the fields you expect.
* Each finding has a stable code. Changing a code or its severity is a
  breaking change for people who script around the JSON output.
* No dependencies outside the standard library.

## Development

```sh
go test -race ./...
go vet ./...
golangci-lint run
```

CI runs the tests on Linux and Windows with Go 1.22, 1.23 and the latest
release, golangci-lint, a cross-build of every release target and a
gitleaks scan.

## Pull requests

Keep pull requests focused, explain the motivation, and add an entry to
`CHANGELOG.md` under "Unreleased".
