#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
APP_BUNDLE="$BUILD_DIR/AirPodsMode.app"

rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS"

swiftc -O \
    -target x86_64-apple-macos13.0 \
    -framework Cocoa \
    -framework CoreAudio \
    "$SCRIPT_DIR/main.swift" \
    -o "$APP_BUNDLE/Contents/MacOS/AirPodsMode"

cp "$SCRIPT_DIR/Info.plist" "$APP_BUNDLE/Contents/Info.plist"

echo "Built: $APP_BUNDLE"

if [[ "${1:-}" == "--install" ]]; then
    pkill -x AirPodsMode || true
    rm -rf /Applications/AirPodsMode.app
    cp -R "$APP_BUNDLE" /Applications/AirPodsMode.app
    echo "Installed: /Applications/AirPodsMode.app"
fi
