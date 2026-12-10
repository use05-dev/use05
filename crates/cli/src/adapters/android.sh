#!/bin/sh
# 05 Android adapter: run Maestro flows or the Gradle instrumented tests on a running emulator or
# device, and keep a screenshot as evidence.
#
#   sh 05-adapters/android.sh [maestro flows folder]
#
# Exits non-zero when the tests fail or there is nothing to run them on.
set -eu
flows=${1:-.maestro}
out=${OUT:-05-evidence}
mkdir -p "$out"
command -v adb >/dev/null 2>&1 || { echo "the Android tools are not installed: the app was not verified" >&2; exit 2; }
adb get-state >/dev/null 2>&1 || { echo "no emulator or device is running: the app was not verified" >&2; exit 2; }
if command -v maestro >/dev/null 2>&1 && [ -d "$flows" ]; then
  maestro test "$flows"
elif [ -x ./gradlew ]; then
  ./gradlew connectedAndroidTest
else
  echo "neither Maestro flows nor a Gradle wrapper to test with" >&2
  exit 2
fi
adb exec-out screencap -p >"$out/android.png"
echo "tests passed"
