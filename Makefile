.PHONY: check test mutants lint build linux sdk-test

check: ## Everything that must pass before a change lands
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	go vet ./...
	GOOS=linux GOARCH=amd64 go vet ./...
	go test -race ./...
	python3 tools/mutants.py
	$(MAKE) sdk-test

test: ## Unit tests, the model checker, the architecture rules and the end-to-end suite
	go test ./...

mutants: ## Check the model checker catches deliberate bugs in the core
	python3 tools/mutants.py

lint: ## Extra linters (needs golangci-lint v2 installed)
	golangci-lint run

build: ## Binaries for this machine, in bin/
	go build -o bin/ ./cmd/...

linux: ## Static binaries for a Linux x86_64 host, in bin/linux/
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/linux/ ./cmd/...

sdk-test: build ## The TypeScript/JavaScript client against the real command (local driver)
	KEKKAI_BIN=$(CURDIR)/bin/kekkai KEKKAI_GUEST=$(CURDIR)/bin/kekkai-guest node --test sdk/test.mjs
