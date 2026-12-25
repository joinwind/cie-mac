#!/bin/bash
# Builds and locally signs build/CIE Mac.app. With --install, also installs it for this user.
# No developer account is needed: the signature is ad hoc, valid on the Mac that builds it.
set -euo pipefail
cd "$(dirname "$0")/.."
SSL="${OPENSSL:-/opt/homebrew/opt/openssl@3}"
ID=local.cie-mac VER=1.0 MIN="${MACOSX_DEPLOYMENT_TARGET:-$(sw_vers -productVersion | cut -d. -f1).0}"
export MACOSX_DEPLOYMENT_TARGET="$MIN"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
APP="$T/CIE Mac.app"; C="$APP/Contents"; X="$C/PlugIns/CIEToken.appex/Contents"
mkdir -p "$C/MacOS" "$C/Frameworks" "$C/Resources" "$X/MacOS" "$T/i.iconset"
CXX=(clang++ -std=c++20 -O2 -Wall -Wno-misleading-indentation -fvisibility=hidden -fstack-protector-strong -arch arm64 "-I$SSL/include")
pids=()
for f in core/CieCard.cpp core/Ops.cpp core/Pcsc.cpp pkcs11/cie_pkcs11.cpp; do "${CXX[@]}" -c "$f" -o "$T/$(basename "$f" .cpp).o" & pids+=($!); done
"${CXX[@]}" -fobjc-arc -c app/CIEService.mm -o "$T/CIEService.o" & pids+=($!)
"${CXX[@]}" -fobjc-arc -fapplication-extension -c token/CIEToken.mm -o "$T/CIEToken.o" & pids+=($!)
{ swift scripts/icon.swift "$T/i.iconset" && iconutil -c icns "$T/i.iconset" -o "$C/Resources/AppIcon.icns"; } & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done
L=("$SSL/lib/libcrypto.a" -framework Security -framework CoreFoundation -Wl,-dead_strip)
clang++ -arch arm64 -dynamiclib -install_name @rpath/libcie-pkcs11.dylib '-Wl,-exported_symbol,_C_*' "$T"/{cie_pkcs11,CieCard,Ops,Pcsc}.o "${L[@]}" -framework PCSC -o "$C/Frameworks/libcie-pkcs11.dylib"
clang++ -arch arm64 -fobjc-arc -fapplication-extension -Wl,-e,_NSExtensionMain "$T"/{CIEToken,CieCard,Ops}.o "${L[@]}" -framework Foundation -framework CryptoTokenKit -o "$X/MacOS/CIEToken"
swiftc -O -swift-version 5 -parse-as-library -target "arm64-apple-macos$MIN" -import-objc-header app/CIEService.h app/App.swift "$T"/{CIEService,CieCard,Ops,Pcsc}.o "$SSL/lib/libcrypto.a" -lc++ -framework Security -framework PCSC -o "$C/MacOS/CIE Mac"
cat > "$C/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$ID</string><key>CFBundleExecutable</key><string>CIE Mac</string>
<key>CFBundleName</key><string>CIE Mac</string><key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>AppIcon</string><key>CFBundleDevelopmentRegion</key><string>it</string>
<key>CFBundleVersion</key><string>1</string><key>CFBundleShortVersionString</key><string>$VER</string>
<key>CFBundleSupportedPlatforms</key><array><string>MacOSX</string></array>
<key>LSMinimumSystemVersion</key><string>$MIN</string><key>NSHighResolutionCapable</key><true/>
</dict></plist>
P
cat > "$X/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$ID.token</string><key>CFBundleExecutable</key><string>CIEToken</string>
<key>CFBundleName</key><string>CIEToken</string><key>CFBundleDisplayName</key><string>CIE</string><key>CFBundlePackageType</key><string>XPC!</string>
<key>CFBundleVersion</key><string>1</string><key>CFBundleShortVersionString</key><string>$VER</string>
<key>CFBundleSupportedPlatforms</key><array><string>MacOSX</string></array><key>LSMinimumSystemVersion</key><string>$MIN</string>
<key>NSExtension</key><dict><key>NSExtensionAttributes</key><dict>
<key>com.apple.ctk.class-id</key><string>$ID.token</string><key>com.apple.ctk.driver-class</key><string>CIETokenDriver</string>
<key>com.apple.ctk.token-type</key><string>smartcard</string></dict>
<key>NSExtensionPointIdentifier</key><string>com.apple.ctk-tokens</string></dict></dict></plist>
P
cat > "$T/ent.plist" <<P
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>com.apple.security.app-sandbox</key><true/><key>com.apple.security.smartcard</key><true/>
<key>com.apple.security.temporary-exception.files.home-relative-path.read-only</key><array><string>/Library/Application Support/CIE Mac/</string></array>
</dict></plist>
P
cp LICENSE-originale.txt "$C/Resources/"
codesign -f -s - "$C/Frameworks/libcie-pkcs11.dylib"
codesign -f -s - --entitlements "$T/ent.plist" "$C/PlugIns/CIEToken.appex"
codesign -f -s - "$APP"
codesign --verify --deep --strict "$APP"
mkdir -p build; rm -rf "build/CIE Mac.app"; ditto "$APP" "build/CIE Mac.app"
echo "Compilata: build/CIE Mac.app"
if [ "${1:-}" = --install ]; then
    D="$HOME/Applications"; mkdir -p "$D"; rm -rf "$D/CIE Mac.app"; ditto "$APP" "$D/CIE Mac.app"
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$D/CIE Mac.app"
    pluginkit -a "$D/CIE Mac.app/Contents/PlugIns/CIEToken.appex"
    echo "Installata: $D/CIE Mac.app"
fi
