#!/bin/bash
set -euo pipefail

bundle=org.example.teamlauncher
mkdir -p output
build_app() {
    local sdk="$1" target="$2" app="$3" platform="$4"
    local sdk_path
    sdk_path=$(xcrun --sdk "$sdk" --show-sdk-path)
    mkdir -p "$app"
    xcrun --sdk "$sdk" swiftc -parse-as-library -swift-version 5 -O \
        -target "$target" -sdk "$sdk_path" -module-name LeadDesk \
        LeadDesk.swift -o "$app/LeadDesk"
    python3 - "$app" "$platform" "$bundle" <<'PY'
import pathlib, plistlib, sys
app, platform, bundle = sys.argv[1:]
metadata = {
    'CFBundleIdentifier': bundle,
    'CFBundleName': 'LeadDesk',
    'CFBundleExecutable': 'LeadDesk',
    'CFBundleDisplayName': 'Live Leads',
    'CFBundlePackageType': 'APPL',
    'CFBundleInfoDictionaryVersion': '6.0',
    'CFBundleVersion': '3',
    'CFBundleShortVersionString': '1.2',
    'MinimumOSVersion': '16.0',
    'CFBundleSupportedPlatforms': [platform],
    'UIDeviceFamily': [1],
    'LSRequiresIPhoneOS': True,
    'UILaunchScreen': {},
    'UIApplicationSceneManifest': {'UIApplicationSupportsMultipleScenes': False, 'UISceneConfigurations': {}},
    'UISupportedInterfaceOrientations': ['UIInterfaceOrientationPortrait'],
}
(pathlib.Path(app) / 'Info.plist').write_bytes(plistlib.dumps(metadata))
PY
    plutil -lint "$app/Info.plist"
}

xcodebuild -version
build_app iphoneos arm64-apple-ios16.0 Payload/LeadDesk.app iPhoneOS
xcrun vtool -show-build Payload/LeadDesk.app/LeadDesk
zip -qr output/Live-Leads.ipa Payload
unzip -t output/Live-Leads.ipa

build_app iphonesimulator "$(uname -m)-apple-ios16.0-simulator" Simulator/LeadDesk.app iPhoneSimulator
codesign --force --sign - Simulator/LeadDesk.app
device=$(xcrun simctl list devices available -j | python3 -c '
import json,sys
devices=json.load(sys.stdin)["devices"]
for runtime in sorted(devices, reverse=True):
    if ".iOS-" in runtime:
        phones = [d for d in devices[runtime] if d["name"].startswith("iPhone")]
        if phones:
            print(phones[0]["udid"])
            break
')
test -n "$device"
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" Simulator/LeadDesk.app
check_screen() {
    local name="$1"
    shift
    local pid
    pid=$(xcrun simctl launch --terminate-running-process "$device" "$bundle" "$@" | awk 'END {print $NF}')
    sleep 6
    kill -0 "$pid"
    xcrun simctl io "$device" screenshot "output/$name.png"
    kill -0 "$pid"
}
check_screen Home
check_screen Workspace --test-workspace
