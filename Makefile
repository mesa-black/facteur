.DEFAULT_GOAL := help
.PHONY: help test build site mail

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

# Apple Mail: Facteur in ~/.local/bin, and the rule's script where Mail looks
# for scripts it may run.
MAIL_SCRIPTS = $(HOME)/Library/Application Scripts/com.apple.mail
mail: build ## Install Facteur and the Apple Mail rule script that turns fake senders red
	@mkdir -p "$(HOME)/.local/bin" "$(MAIL_SCRIPTS)"
	@install -m 755 bin/facteur "$(HOME)/.local/bin/facteur"
	@osacompile -o "$(MAIL_SCRIPTS)/facteur-sender.scpt" mail/facteur-sender.applescript
	@printf '  ~/.local/bin/facteur\n  %s/facteur-sender.scpt\n' "$(MAIL_SCRIPTS)"

site: ## Serve the website from site/ on http://127.0.0.1:8098
	@cd site && python3 -m http.server 8098 --bind 127.0.0.1

# --- the signed cryptographic inventory -------------------------------------
# Sablier, from a release, in the image the other BlackMesa repositories pin,
# with this repository's key mounted read-only. The key never enters the
# repository: its public halves are in sablier.json, its private halves in
# ~/.sablier.
SABLIER_DIR ?= ../sablier
SABLIER_KEY ?= $(HOME)/.sablier/facteur.key
SABLIER_IMAGE ?= php:8.5-cli-alpine@sha256:d1fbbe78850d1eb9aa8f7da652ec5db61eb4c9377c8215cf5e23f3b528ed4f2b
SABLIER = $(ENGINE) run --rm -i -e HOME=/tmp -v "$(CURDIR):/app" -v "$(abspath $(SABLIER_DIR)):/sablier:ro" \
	-v "$(dir $(SABLIER_KEY)):/keys:ro" -w /app $(SABLIER_IMAGE) php /sablier/bin/sablier
KEY_IN = /keys/$(notdir $(SABLIER_KEY))
TSA ?= http://time.certum.pl,http://timestamp.globalsign.com/tsa/r6advanced1,http://timestamp.digicert.com
ANCHOR ?= opentimestamps

.PHONY: endorse audit anchor
endorse: ## Sign sablier.json, the declaration, with the repository's key
	@test -f "$(SABLIER_KEY)" || { echo "✗ signing key not found: $(SABLIER_KEY)"; exit 1; }
	@$(SABLIER) endorse sablier.json --sign=$(KEY_IN) --lang=fr
	@cp sablier.json sablier.json.sig site/.well-known/

audit: ## Write the signed, timestamped cryptographic inventory into site/audit
	@test -f "$(SABLIER_KEY)" || { echo "✗ signing key not found: $(SABLIER_KEY)"; exit 1; }
	@for lang in fr en; do \
		dir=site/audit; [ "$$lang" = fr ] || dir=site/audit/$$lang; \
		mkdir -p "$$dir"; \
		$(SABLIER) scan . --out="$$dir/report.html" --audit="$$dir/audit.html" --pdf="$$dir/report.pdf" \
			--lang=$$lang --sign=$(KEY_IN) --timestamp=$(TSA) --anchor=$(ANCHOR) --quiet || exit 1; \
	done
	@$(SABLIER) verify site/audit/report.html.sig --declare=sablier.json --lang=fr

anchor: ## Complete the Bitcoin anchoring of the inventory, hours after make audit
	@for dir in site/audit site/audit/en; do $(SABLIER) anchor "$$dir/report.html.ots" --lang=fr; done

# The site's declaration in the format of draft-nadaud-crypto-declaration: the
# decisions of sablier.json for facteur.mesa.black, signed in full by both halves of the
# repository's key, served at /.well-known/crypto-declaration.json. It prints
# the TXT record that binds the key to the domain, at _crypto-declaration.
declaration: ## Write /.well-known/crypto-declaration.json and print its DNS record
	@$(SABLIER) publish-declaration sablier.json --host=facteur.mesa.black --sign=$(KEY_IN) --out=site/.well-known --lang=fr
