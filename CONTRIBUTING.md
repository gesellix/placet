# Contributing to placet

Thanks for your interest. Placet is security tooling, so changes are
reviewed with that in mind: small, focused pull requests are much easier to
review than large ones.

## Development setup

- Go, in the version from `go.mod`.
- Docker, for the linters and scanners (`make lint`, `make lint-actions`,
  `make semgrep`). They run in pinned images, nothing to install.
- Node.js 24, for the tests of the setup action (`make test-js`, part of
  `make check`).

```sh
make check          # gofmt, go vet, golangci-lint, Go and Node tests
make test-race      # tests with the race detector, as in CI
make fuzz           # every fuzz test for 30 seconds (FUZZTIME=10m for longer; weekly in CI)
make vuln           # govulncheck
make lint-actions   # actionlint and zizmor on the workflows
make semgrep        # Semgrep security rules
make site           # website from site/ and docs/, with a link check
```

## Changes

- Read the specification ([docs/spec/spec-v1.md](docs/spec/spec-v1.md)) first for anything beyond a small fix, and open an
  issue for larger changes, so the design can be discussed before the work
  starts.
- Follow Go conventions and the style of the surrounding code. Keep the CLI
  (`internal/cli`) thin; logic belongs in the packages it calls.
- Tests use freshly generated keys only. Never commit real keys, tokens,
  identities or vaults, not even expired or test ones from a real project.
- Never print secret values, in commands or in tests.
- File formats carry a version. A format change keeps reading the older
  versions, with a test for each.
- Update the documentation (README, `docs/`, the specification, command help) together
  with the behaviour it describes.
- Commit messages: a short subject in the imperative that says what changes,
  and a body explaining why when that is not obvious.
- One topic per pull request.

## AI-assisted contributions

AI and agent-assisted code is welcome; it is used here too. What cannot be
accepted is unreviewed generated code: large diffs the author has not read,
run, or understood. Make sure `make check` passes, and be ready to explain
your changes during review.

## License

By contributing you agree that your contributions are licensed under the
[MIT License](LICENSE).
