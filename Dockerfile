# syntax=docker/dockerfile:1
#
# The website of Facteur as a container image: the static files of site/,
# served by Caddy on :8080, plain HTTP. TLS belongs to whatever is in front
# (the cluster's ingress); the headers belong to the site, so they live in
# container/Caddyfile and travel with the image.
#
#   podman build -t facteur-site .
#   podman run --rm -p 127.0.0.1:8080:8080 facteur-site

# ------------------------------------------------------------------ caddy
# Caddy compiled here rather than taken as released: its latest release still
# shipped two vulnerable dependencies (2026-12-12, the blog's image). The same
# replacements as the blog's, on the build machine's own architecture.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS caddy
ARG TARGETOS TARGETARCH
RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7 \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 xcaddy build v2.11.9 \
      --replace golang.org/x/net=golang.org/x/net@v0.65.0 \
      --replace github.com/klauspost/compress=github.com/klauspost/compress@v1.20.5 \
      --output /caddy

# ------------------------------------------------------------------ dist
# The command line, for people who do not want Go: one static binary per
# platform and their checksums, taken out of the build with
#   docker build --target dist --build-arg VERSION=v1.2.3 --output dist .
# Not part of the image: the website stage, last, is the default.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS dist-build
WORKDIR /src
COPY go.mod *.go brands.txt ./
COPY cmd/ cmd/
ARG VERSION=dev
RUN set -e; for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do \
      os=${target%/*}; arch=${target#*/}; ext=; [ "$os" = windows ] && ext=.exe; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
        go build -trimpath -ldflags="-s -w -X main.Version=$VERSION" \
        -o /dist/facteur-$os-$arch$ext ./cmd/facteur; \
    done; cd /dist && sha256sum facteur-* > SHA256SUMS

FROM scratch AS dist
COPY --from=dist-build /dist /

# ------------------------------------------------------------------ serve
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
# The day of the build, from the CI: a new day changes this argument, so the
# layer below is built again rather than taken from the CI's cache, and a fix
# Alpine published since the last build is not left out (busybox, 17/12/2026).
ARG APK_DAY
RUN apk upgrade --no-cache
COPY --from=caddy /caddy /usr/bin/caddy
# The generator of the background stays in the repository; the page needs
# only what it drew.
COPY site/ /srv/
RUN rm -f /srv/guilloche.py
COPY container/Caddyfile /etc/caddy/Caddyfile
ENV XDG_CONFIG_HOME=/tmp/caddy/config XDG_DATA_HOME=/tmp/caddy/data
USER 65532:65532
EXPOSE 8080
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
