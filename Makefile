.PHONY: test build-windows build-ui fetch-core clean

DIST_DIR := dist
WAILS_BIN := $(shell go env GOPATH)/bin/wails
SINGBOX_VERSION := 1.14.10
WINTUN_VERSION := 0.14.1

test:
	go test -v ./...

fetch-core:
	mkdir -p $(DIST_DIR)/core /tmp/bubbled-core-dl
	curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v$(SINGBOX_VERSION)/sing-box-$(SINGBOX_VERSION)-windows-amd64.zip" -o /tmp/bubbled-core-dl/sb.zip
	unzip -o -j /tmp/bubbled-core-dl/sb.zip "*/sing-box.exe" -d $(DIST_DIR)/core/
	curl -fsSL "https://www.wintun.net/builds/wintun-$(WINTUN_VERSION).zip" -o /tmp/bubbled-core-dl/wintun.zip
	unzip -o -j /tmp/bubbled-core-dl/wintun.zip "wintun/bin/amd64/wintun.dll" -d $(DIST_DIR)/core/
	rm -rf /tmp/bubbled-core-dl

build-windows:
	mkdir -p $(DIST_DIR)/core
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/bubbled-svc.exe ./cmd/bubbled-svc
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/bubbled-ctl.exe ./cmd/bubbled-ctl

build-ui:
	npm --prefix ui/frontend install
	npm --prefix ui/frontend run build
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go -C ui build -tags "desktop,production" -trimpath -ldflags="-s -w -H windowsgui" -o ../$(DIST_DIR)/bubbled-ui.exe .

clean:
	rm -rf $(DIST_DIR) ui/build/bin ui/frontend/dist
