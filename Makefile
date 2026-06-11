all: build test

# Input: RACE
RACE ?= 0
export CGO_ENABLED ?= 0
ifeq ($(RACE), 1)
	GO_RACE := -race
	export CGO_ENABLED := 1
else
	GO_RACE :=
endif

# This is the list of all Go files in the project.
# We'll use this as the dependency list for all of the Go-based binaries.
ALL_GO_FILES := $(shell find ./ -name '*.go')

# Get the current directory
current_dir = $(shell pwd)

.PHONY: clean
clean:
	go clean

# Runs unit tests
.PHONY: test
test:
	go vet ./...
	go test -cover $(GO_RACE) -parallel 10 ./...

.PHONY: format
format:
	go fmt ./...

.PHONY: build
build:
	go build ./...

