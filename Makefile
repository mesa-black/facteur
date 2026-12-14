.DEFAULT_GOAL := help
.PHONY: help test build site

# Everything runs in a container: the workstation needs a container engine,
# not Go. Podman by default; `make test ENGINE=docker` works the same.
ENGINE ?= podman
# Pinned by digest: what compiles the tool should be the bytes that were checked.
GO_IMAGE ?= golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1
GO = $(ENGINE) run --rm -v "$(CURDIR):/src" -w /src -e GOFLAGS=-buildvcs=false -e GOCACHE=/tmp/gocache -e HOME=/tmp $(GO_IMAGE)

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-6s\033[0m %s\n", $$1, $$2}'

test: ## Check formatting, vet and run the tests
	@$(GO) sh -c 'test -z "$$(gofmt -l .)" || { gofmt -l .; echo "✗ not gofmt-ed"; exit 1; }; go vet ./... && go test ./...'

build: ## Build bin/facteur for this machine's system
	@mkdir -p bin
	@$(GO) sh -c 'GOOS=$(shell uname -s | tr A-Z a-z) GOARCH=$(shell uname -m | sed s/x86_64/amd64/) CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/facteur ./cmd/facteur'
	@printf '  bin/facteur\n'

site: ## Serve the website from site/ on http://127.0.0.1:8098
	@cd site && python3 -m http.server 8098 --bind 127.0.0.1
