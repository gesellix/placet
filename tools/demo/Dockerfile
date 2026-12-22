# check=skip=InvalidDefaultArgInFrom

# The image the terminal recordings in docs/images are made with: VHS, CA
# certificates (the VHS image has none), a system bus with a stand-in logind
# (fakelogind), placet built from this checkout, and the PwdMgr CLI for the
# local vault in the delivery recording. Not used by placet itself.
#
# Build from the repository root: make demo-image. The images are pinned in
# .github/tools/Dockerfile; the Makefile passes them in.

ARG GOLANG_IMAGE
ARG VHS_IMAGE
ARG PWDMGR_IMAGE

FROM ${PWDMGR_IMAGE} AS pwdmgr

FROM ${GOLANG_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY tools/demo/fakelogind tools/demo/fakelogind
# The version placet shows (the build has no git checkout to take it from).
ARG PLACET_VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${PLACET_VERSION}" -o /out/placet ./cmd/placet \
 && CGO_ENABLED=0 go build -trimpath -o /out/fakelogind ./tools/demo/fakelogind

FROM ${VHS_IMAGE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY tools/demo/dbus-system.conf /etc/placet-demo/dbus-system.conf
COPY --from=build /out/placet /out/fakelogind /usr/local/bin/
COPY --from=pwdmgr /usr/local/bin/pwdmgr /usr/local/bin/pwdmgr
COPY tools/demo/entrypoint.sh /usr/local/bin/demo-entrypoint
ENTRYPOINT ["demo-entrypoint"]
