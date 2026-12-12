# Images of the tools the workflows and the Makefile run with `docker run`.
# Not built: this file exists so that Dependabot's docker updater keeps the
# tags and digests current, which it cannot do for images named in a
# workflow's `docker run`. Each user reads its line by image name.
# golang must stay at the go line of go.mod: tools/release refuses to build
# with another Go version, since the release checksums depend on it.
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS golang
FROM semgrep/semgrep:1.185.0@sha256:67518c174185a2043fdbed16c70631b79209499b3671178e7194379b48295a0d AS semgrep
FROM rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 AS actionlint
FROM ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516 AS zizmor
