#!/bin/sh
# Kullanım: ./build.sh   → dist/NetworkYonetimi-Setup-<sürüm>.exe ve dist/NetworkYonetimi.exe üretir (Linux/macOS/Windows-Git-Bash, Go 1.26+)
set -e
cd "$(dirname "$0")"
VER=$(cat VERSION)
export GOFLAGS=-mod=mod GOSUMDB=off CGO_ENABLED=0
mkdir -p dist
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui -X main.Version=$VER" -o dist/NetworkYonetimiAjan.exe ./cmd/agent
cp dist/NetworkYonetimiAjan.exe agentbin/NetworkYonetimiAjan.exe
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.Version=$VER" -o dist/NetworkYonetimi.exe .
gzip -9 -c dist/NetworkYonetimi.exe > cmd/setup/agenv.exe.gz
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui -X main.version=$VER" -o "dist/NetworkYonetimi-Setup-$VER.exe" ./cmd/setup
rm -f cmd/setup/agenv.exe.gz agentbin/NetworkYonetimiAjan.exe
ls -la dist
