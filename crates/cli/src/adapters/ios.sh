#!/bin/sh
# 05 iOS adapter: run the project's UI tests in a simulator and keep a screenshot as evidence.
#
#   sh 05-adapters/ios.sh <scheme> [device name] [bundle id to launch for the screenshot]
#
# Needs Xcode with its licence accepted. Exits non-zero when the tests fail or cannot run, so a
# machine with no simulator says so instead of passing.
set -eu
scheme=${1:?say the Xcode scheme}
device=${2:-iPhone 16}
bundle=${3:-}
out=${OUT:-05-evidence}
mkdir -p "$out"
command -v xcodebuild >/dev/null 2>&1 || { echo "Xcode is not installed: the app was not verified" >&2; exit 2; }
xcrun simctl boot "$device" 2>/dev/null || true
rm -rf "$out/ios.xcresult"
xcodebuild test -scheme "$scheme" -destination "platform=iOS Simulator,name=$device" -resultBundlePath "$out/ios.xcresult" >"$out/ios.log" 2>&1 || { tail -n 30 "$out/ios.log" >&2; exit 1; }
if [ -n "$bundle" ]; then
  xcrun simctl launch "$device" "$bundle" >/dev/null
  sleep 3
  xcrun simctl io "$device" screenshot "$out/ios.png" >/dev/null
fi
echo "tests passed on $device"
