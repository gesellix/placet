# Images of the tools the workflows and the Makefile run with `docker run`.
# Not built: this file exists so that Dependabot's docker updater keeps the
# tags and digests current, which it cannot do for images named in a
# workflow's `docker run`. Each user reads its line by image name.
# Not below .github: Dependabot may change only workflows and actions there, its
# pull requests for a Dockerfile are refused (dependabot-core#15237).
# golang must stay at the go line of go.mod: tools/release refuses to build
# with another Go version, since the release checksums depend on it.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS golang
FROM semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 AS semgrep
FROM rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 AS actionlint
FROM ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516 AS zizmor
FROM ghcr.io/gohugoio/hugo:v0.173.1@sha256:de8d15c3cdc2b0b595e83231d8d0bc4ca741516e57fdd5c41a0988ab258ae227 AS hugo
FROM lycheeverse/lychee:0.24.2@sha256:e2d19e57cf6ab037026f20b8e449a1f30d9d7f81eef4194763aab2eab20bd28d AS lychee
# The terminal recordings (tools/demo): VHS, and the PwdMgr CLI for the local
# vault in the delivery recording, taken from its public peer image.
FROM ghcr.io/charmbracelet/vhs:v2.0.1@sha256:fa3ee7d3a83ff04336b62cb9071ba81ad6a8ef3f55942d15b3d3cc40252b961c AS vhs
FROM ghcr.io/gesellix/pwdmgr-peer:v1.4.0@sha256:7453403a14dec27d9b6f88671d196bdb0c03039b1b4622d598dc4ab1f5518b9d AS pwdmgr
