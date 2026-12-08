#!/usr/bin/env bash
# build.sh - builds the File Locker APK WITHOUT Gradle.
#
# It simply calls the Android SDK command-line tools one after another:
#   1. aapt2 compile   turn res/ into binary resources
#   2. aapt2 link      make the base APK + generate R.java
#   3. javac           compile the Java code
#   4. d8              convert .class files to Android's classes.dex
#   5. zip             put classes.dex into the APK
#   6. zipalign        align the APK
#   7. apksigner       sign the APK
#
# Needs: JDK 17+, the Android SDK (platform android-34 + build-tools), and `zip`.
# Result: build/FileLocker.apk
#
# The version lives in AndroidManifest.xml (versionCode / versionName) -
# edit it there when you release.
#
# Optional environment variables (all have defaults):
#   ANDROID_HOME   SDK folder             (ANDROID_SDK_ROOT also works)
#   KEYSTORE_FILE, KEYSTORE_PASS, KEY_ALIAS, KEY_PASS   your release key
#   ANDROID_JAR, AAPT2, D8, ZIPALIGN, APKSIGNER         point at tools directly (handy in Termux)

set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="${APP_NAME:-FileLocker}"
MIN_SDK=29
TARGET_SDK=34
PLATFORM="${PLATFORM:-android-34}"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"

# ---- find the tools ---------------------------------------------------------
if [ -z "${ANDROID_JAR:-}" ]; then
  [ -n "$SDK" ] || { echo "Set ANDROID_HOME (or ANDROID_JAR and the tool paths)."; exit 1; }
  ANDROID_JAR="$SDK/platforms/$PLATFORM/android.jar"
fi
if [ -z "${AAPT2:-}" ] || [ -z "${D8:-}" ] || [ -z "${ZIPALIGN:-}" ] || [ -z "${APKSIGNER:-}" ]; then
  [ -n "$SDK" ] || { echo "Set ANDROID_HOME (or all of AAPT2, D8, ZIPALIGN, APKSIGNER)."; exit 1; }
  if [ -n "${BUILD_TOOLS_VERSION:-}" ]; then
    BT="$SDK/build-tools/$BUILD_TOOLS_VERSION"
  else
    BT="$(ls -d "$SDK"/build-tools/* | sort -V | tail -n 1)"
  fi
  AAPT2="${AAPT2:-$BT/aapt2}"
  D8="${D8:-$BT/d8}"
  ZIPALIGN="${ZIPALIGN:-$BT/zipalign}"
  APKSIGNER="${APKSIGNER:-$BT/apksigner}"
fi
[ -f "$ANDROID_JAR" ] || { echo "android.jar not found: $ANDROID_JAR"; exit 1; }

# ---- clean ------------------------------------------------------------------
rm -rf build
mkdir -p build/gen build/classes build/dex

echo "[1/7] Compiling resources"
"$AAPT2" compile --dir res -o build/res.zip

echo "[2/7] Linking resources and generating R.java"
"$AAPT2" link -o build/base.apk \
  -I "$ANDROID_JAR" \
  --manifest AndroidManifest.xml \
  --min-sdk-version "$MIN_SDK" \
  --target-sdk-version "$TARGET_SDK" \
  --java build/gen \
  build/res.zip

echo "[3/7] Compiling Java"
javac -source 17 -target 17 -encoding UTF-8 \
  -cp "$ANDROID_JAR" -d build/classes \
  $(find src build/gen -name '*.java')

echo "[4/7] Converting to DEX"
"$D8" --lib "$ANDROID_JAR" --min-api "$MIN_SDK" \
  --output build/dex \
  $(find build/classes -name '*.class')

echo "[5/7] Adding classes.dex to the APK"
cp build/base.apk build/unsigned.apk
(cd build/dex && zip -q -j ../unsigned.apk classes.dex)

echo "[6/7] Aligning"
"$ZIPALIGN" -f -p 4 build/unsigned.apk build/aligned.apk

echo "[7/7] Signing"
KEYSTORE_FILE="${KEYSTORE_FILE:-}"
if [ -z "$KEYSTORE_FILE" ]; then
  # No release key given: use (or create) the standard Android debug key.
  KEYSTORE_FILE="$HOME/.android/debug.keystore"
  KEYSTORE_PASS="android"
  KEY_ALIAS="androiddebugkey"
  KEY_PASS="android"
  if [ ! -f "$KEYSTORE_FILE" ]; then
    mkdir -p "$(dirname "$KEYSTORE_FILE")"
    keytool -genkeypair -keystore "$KEYSTORE_FILE" -storepass android -keypass android \
      -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
      -dname "CN=Android Debug,O=Android,C=US" >/dev/null
  fi
  echo "      (using the debug key - fine for testing, not for releases)"
else
  KEYSTORE_PASS="${KEYSTORE_PASS:?KEYSTORE_PASS is required with KEYSTORE_FILE}"
  KEY_ALIAS="${KEY_ALIAS:?KEY_ALIAS is required with KEYSTORE_FILE}"
  KEY_PASS="${KEY_PASS:-$KEYSTORE_PASS}"
fi

"$APKSIGNER" sign \
  --ks "$KEYSTORE_FILE" \
  --ks-pass "pass:$KEYSTORE_PASS" \
  --key-pass "pass:$KEY_PASS" \
  --ks-key-alias "$KEY_ALIAS" \
  --out "build/$APP_NAME.apk" \
  build/aligned.apk
"$APKSIGNER" verify "build/$APP_NAME.apk"

echo
echo "Done: build/$APP_NAME.apk  (version as declared in AndroidManifest.xml)"
