VERSION ?= 0.1.0
PLATFORMS ?= linux/amd64 linux/arm64 darwin/arm64 freebsd/amd64 freebsd/arm64

.PHONY: build test vet fmt dist clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o silo-plugin-notify .

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	@test -z "$$(gofmt -l .)"

dist:
	@rm -rf dist && mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "Building plugin-$${os}-$${arch}..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o "dist/plugin-$${os}-$${arch}" .; \
	done
	@cd dist && sha256sum plugin-* > checksums.txt

clean:
	rm -rf dist silo-plugin-notify
