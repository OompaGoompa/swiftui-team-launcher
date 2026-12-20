#!/bin/bash
set -euo pipefail

bundle=org.example.teamlauncher
mkdir -p output
build_app() {
    local sdk="$1" target="$2" app="$3" platform="$4"
    local sdk_path
    sdk_path=$(xcrun --sdk "$sdk" --show-sdk-path)
    mkdir -p "$app"
    xcrun --sdk "$sdk" swiftc -parse-as-library -swift-version 5 -Osize \
        -target "$target" -sdk "$sdk_path" -module-name LeadDesk \
        LeadDesk.swift -lz -o "$app/LeadDesk" 2> diagnostics.txt || { head -100 diagnostics.txt; cp diagnostics.txt output/; exit 1; }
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
    'CFBundleVersion': '9',
    'CFBundleShortVersionString': '4.1',
    'MinimumOSVersion': '16.0',
    'CFBundleSupportedPlatforms': [platform],
    'UIDeviceFamily': [1],
    'LSRequiresIPhoneOS': True,
    'UILaunchScreen': {},
    'NSFaceIDUsageDescription':'Use Face ID to unlock your saved leads.',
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
xcrun simctl bootstatus "$device" -b >sim.log || { tail -n 6 sim.log; exit 1; }
xcrun simctl install "$device" Simulator/LeadDesk.app
data=$(xcrun simctl get_app_container "$device" "$bundle" data)
capture() {
    local name="$1"
    for i in {1..100}; do
        if test -f "$data/Documents/$name.ready"; then
            echo "Verified $name is ready"
            xcrun simctl io "$device" screenshot "output/$name.png"
            touch "$data/Documents/$name.done"
            return 0
        fi
        sleep 1
    done
    echo "::error::Did not reach $name"
    xcrun simctl io "$device" screenshot "output/Missing-$name.png"
    exit 1
}
xcrun simctl launch --terminate-running-process "$device" "$bundle" --demo 3 --work
for screen in Jobs Tools Job Document Handoff; do capture "$screen"; done
xcrun simctl launch --terminate-running-process "$device" "$bundle" --demo 3 --review
capture Assessment
xcrun simctl launch --terminate-running-process "$device" "$bundle" --demo 4 --tour
for screen in Settings Templates Recipient English French; do capture "$screen"; done
xcrun simctl launch --terminate-running-process "$device" "$bundle" --demo 1 --edit
capture Editor
xcrun simctl launch --terminate-running-process "$device" "$bundle" --demo 4 --helpdesk
capture Help
for form in Report Invoice Proposal; do cp "$data/Documents/$form.pdf" "output/$form.pdf"; done
