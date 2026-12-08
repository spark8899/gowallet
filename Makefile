.PHONY: build build-linux-static test vet clean pack

NOW = $(shell date -u '+%Y%m%d%H%M%S')

RELEASE_VERSION = v1.0.0

APP          = gowallet
APP_BIN      = $(APP)
RELEASE_ROOT = release
RELEASE_APP  = release/$(APP)
GIT_COUNT    = $(shell git rev-list --all --count)
GIT_HASH     = $(shell git rev-parse --short HEAD)
RELEASE_TAG  = $(RELEASE_VERSION).$(GIT_COUNT).$(GIT_HASH)

LDFLAGS = -w -s \
	-X github.com/spark8899/gowallet/cmd.Version=$(RELEASE_TAG) \
	-X github.com/spark8899/gowallet/cmd.GitCommit=$(GIT_HASH) \
	-X github.com/spark8899/gowallet/cmd.BuildTime=$(NOW)

all: build

build:
	@CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -trimpath -o $(APP_BIN) main.go
	@echo "Build complete: $(APP_BIN)"
	@ls -lh $(APP_BIN)

build-linux-static:
	@echo "Building static Linux binary..."
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
		-ldflags "$(LDFLAGS) -extldflags '-static'" \
		-trimpath \
		-o $(APP_BIN)_linux_amd64 main.go
	@echo "Linux static build complete: $(APP_BIN)_linux_amd64"
	@ls -lh $(APP_BIN)_linux_amd64

test:
	CGO_ENABLED=0 go test -v -cover ./...

vet:
	CGO_ENABLED=0 go vet ./...

clean:
	rm -rf $(RELEASE_ROOT) $(APP_BIN) $(APP_BIN)_linux_* coverage.out

pack: build
	rm -rf $(RELEASE_ROOT) && mkdir -p $(RELEASE_APP)
	cp $(APP_BIN) $(RELEASE_APP)/
	cd $(RELEASE_ROOT) && tar -cvf $(APP).tar $(APP) && rm -rf $(APP)
