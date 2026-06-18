#!/bin/bash
# Builds NetScope.app (native Swift/AppKit + WKWebView shell around netscope.py)
# and packages it into NetScope.dmg. No Xcode required — uses swiftc directly.
#
# The bundle is assembled, signed and packaged in a clean /tmp work dir so that
# iCloud-Drive's extended attributes (which break code signatures) never touch
# the app that goes inside the DMG. Finished artifacts are copied back here.
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d /tmp/netscope_build.XXXXXX)"
APP="$WORK/NetScope.app"
DMG="$WORK/NetScope.dmg"
trap 'rm -rf "$WORK"' EXIT

echo "▸ Work dir: $WORK"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "▸ Generating app icon…"
ICON_OK=0
if swiftc -O -o "$WORK/icongen" "$SRC/icongen.swift" -framework Cocoa >/dev/null 2>"$WORK/icon.log"; then
  if "$WORK/icongen" "$WORK/icon_1024.png" >/dev/null 2>&1 && [ -f "$WORK/icon_1024.png" ]; then
    ICONSET="$WORK/NetScope.iconset"; mkdir -p "$ICONSET"
    for s in 16 32 128 256 512; do
      sips -z "$s" "$s" "$WORK/icon_1024.png" --out "$ICONSET/icon_${s}x${s}.png"    >/dev/null
      d=$((s * 2))
      sips -z "$d" "$d" "$WORK/icon_1024.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
    done
    iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns" 2>>"$WORK/icon.log" && ICON_OK=1
  fi
fi
[ "$ICON_OK" = 1 ] && echo "  ✓ icon built" || echo "  ⚠ icon step skipped (generic icon)"

echo "▸ Compiling app (Swift)…"
swiftc -O -o "$APP/Contents/MacOS/NetScope" "$SRC/main.swift" -framework Cocoa -framework WebKit

echo "▸ Bundling resources…"
cp "$SRC/netscope.py" "$APP/Contents/Resources/netscope.py"
ICON_KEY=""
[ "$ICON_OK" = 1 ] && ICON_KEY="<key>CFBundleIconFile</key><string>AppIcon</string>"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>NetScope</string>
  <key>CFBundleDisplayName</key><string>NetScope</string>
  <key>CFBundleIdentifier</key><string>com.netscope.app</string>
  <key>CFBundleVersion</key><string>1.0</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>NetScope</string>
  ${ICON_KEY}
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHumanReadableCopyright</key><string>NetScope — local network &amp; Wi-Fi scanner</string>
  <key>NSLocalNetworkUsageDescription</key><string>NetScope scans your local network to list the devices connected to it.</string>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsLocalNetworking</key><true/></dict>
</dict>
</plist>
PLIST

# A *stable* self-signed identity is what lets the macOS "Local Network"
# permission (needed to read MAC addresses) survive rebuilds — ad-hoc signing
# changes the code identity every build, so the grant would reset each time.
CERT_NAME="NetScope Self-Signed"
LOGIN_KC="$HOME/Library/Keychains/login.keychain-db"
ensure_cert() {
  security find-certificate -c "$CERT_NAME" "$LOGIN_KC" >/dev/null 2>&1 && return 0
  local T; T=$(mktemp -d)
  cat > "$T/cfg" <<CFG
[req]
distinguished_name=dn
x509_extensions=v3
prompt=no
[dn]
CN=$CERT_NAME
[v3]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
CFG
  openssl req -x509 -newkey rsa:2048 -keyout "$T/k.pem" -out "$T/c.pem" -days 3650 -nodes -config "$T/cfg" >/dev/null 2>&1
  openssl pkcs12 -export -inkey "$T/k.pem" -in "$T/c.pem" -out "$T/id.p12" -passout pass:netscope -name "$CERT_NAME" >/dev/null 2>&1
  security import "$T/id.p12" -k "$LOGIN_KC" -P netscope -A -T /usr/bin/codesign >/dev/null 2>&1
  rm -rf "$T"
  security find-certificate -c "$CERT_NAME" "$LOGIN_KC" >/dev/null 2>&1
}

echo "▸ Code-signing…"
xattr -cr "$APP" 2>/dev/null || true
if ensure_cert; then SIGN_ID="$CERT_NAME"; else SIGN_ID="-"; fi
codesign --force --deep --sign "$SIGN_ID" "$APP"
codesign --verify --strict "$APP" 2>/dev/null \
  && echo "  ✓ signed as “$SIGN_ID”" || echo "  ⚠ strict verify failed"

echo "▸ Building DMG…"
STAGE="$WORK/stage"; mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/NetScope.app"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "NetScope" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null 2>&1

echo "▸ Delivering artifacts…"
rm -rf "$SRC/NetScope.app" "$SRC/NetScope.dmg"   # no duplicate app copies here
cp "$DMG" "$SRC/NetScope.dmg"          # .dmg is opaque — its clean-signed app is preserved
# install straight into /Applications so there is exactly one app on disk
rm -rf /Applications/NetScope.app
cp -R "$APP" /Applications/NetScope.app

echo ""
echo "✅ Build complete"
echo "   App:  /Applications/NetScope.app  (installed)"
echo "   DMG:  $SRC/NetScope.dmg  (installer / shareable)"
