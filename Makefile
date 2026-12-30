GO ?= go
MODULES := . opensandbox
export GOWORK := off

.DEFAULT_GOAL := help
.PHONY: help fmt fmt-check tidy vet fix test check vuln

help: ## List targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-z-]+:.*## / { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

fmt: ## Format Go files
	gofmt -w .

define in_modules
	@set -e; for module in $(MODULES); do echo "== $$module"; (cd "$$module" && $(1)); done
endef

fmt-check: ## Check formatting
	@files="$$(gofmt -l .)" || exit 1; \
	test -z "$$files" || { echo "Run gofmt on:"; echo "$$files"; exit 1; }

tidy: ## Verify module metadata against the published dependencies
	$(call in_modules,$(GO) mod tidy -diff)

vet: ## Run static analysis in every module
	$(call in_modules,$(GO) vet ./...)

fix: ## Fail if go fix would change a file in any module (the CI gate)
	@status=0; for module in $(MODULES); do \
		out=$$(cd "$$module" && $(GO) fix -diff ./...) || status=1; \
		if [ -n "$$out" ]; then printf '%s\n' "$$out"; status=1; fi; \
	done; exit $$status

test: ## Run randomized race tests in every module
	$(call in_modules,$(GO) test -race -shuffle=on -count=1 ./...)

vuln: ## Scan for reachable vulnerabilities
	$(call in_modules,govulncheck ./...)

check: fmt-check tidy vet fix test ## Run the repository checks
