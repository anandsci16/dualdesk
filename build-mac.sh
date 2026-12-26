#!/bin/bash
# Builds DualDesk.app (a universal Intel + Apple Silicon bundle) on macOS.
# Needs the Xcode Command Line Tools:  xcode-select --install
set -e
cd "$(dirname "$0")"
APP="DualDesk.app"
VER="1.2"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "Building (this needs a working Go and the Xcode command line tools)…"
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o /tmp/dd-arm64 .
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o /tmp/dd-amd64 .
lipo -create -output "$APP/Contents/MacOS/DualDesk" /tmp/dd-arm64 /tmp/dd-amd64
chmod +x "$APP/Contents/MacOS/DualDesk"
rm -f /tmp/dd-arm64 /tmp/dd-amd64

if [ -f res/icon.png ]; then
  rm -rf /tmp/dd.iconset; mkdir -p /tmp/dd.iconset
  for s in 16 32 128 256 512; do
    sips -z $s $s res/icon.png --out /tmp/dd.iconset/icon_${s}x${s}.png >/dev/null
    d=$((s*2)); sips -z $d $d res/icon.png --out /tmp/dd.iconset/icon_${s}x${s}@2x.png >/dev/null
  done
  iconutil -c icns /tmp/dd.iconset -o "$APP/Contents/Resources/DualDesk.icns" && ICON="<key>CFBundleIconFile</key><string>DualDesk</string>"
fi

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>DualDesk</string>
  <key>CFBundleDisplayName</key><string>DualDesk</string>
  <key>CFBundleIdentifier</key><string>com.dualdesk.app</string>
  <key>CFBundleExecutable</key><string>DualDesk</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VER</string>
  <key>CFBundleVersion</key><string>$VER</string>
  <key>LSMinimumSystemVersion</key><string>10.15</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  $ICON
</dict></plist>
PLIST

# Ad-hoc signature so macOS keeps the Screen Recording / Accessibility grants.
codesign --force --deep --sign - "$APP" 2>/dev/null || echo "(codesign skipped)"
echo "Built $APP"
