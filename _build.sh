#!/bin/bash
# fileshare: Go build (serverda, ms8107 foydalanuvchi ostida)
set -euo pipefail

export GOROOT=/home/ms8107/sdk/go
export PATH="$GOROOT/bin:/usr/local/bin:/usr/bin:/bin"
export GOCACHE=/home/ms8107/.cache/go-build
export GOFLAGS=-mod=mod

cd /home/ms8107/fileshare

echo "--- go version ---"
go version

echo "--- vet ---"
go vet ./...

echo "--- build ---"
go build -trimpath -o fileshare.new .
ls -la fileshare.new
echo "BUILD_OK"
