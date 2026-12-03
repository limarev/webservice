BIN := build/foo-service

.PHONY: build clean

build:
	mkdir -p build
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o $(BIN) ./cmd/foo-service

clean:
	rm -rf build
