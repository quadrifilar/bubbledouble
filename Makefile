.PHONY: test build-windows build-ui clean

DIST_DIR := dist
WAILS_BIN := $(shell go env GOPATH)/bin/wails

test:
	go test -v ./...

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
