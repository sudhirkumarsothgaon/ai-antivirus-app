#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
ANDROID_DIR="$ROOT_DIR/android"
BUILD_DIR="$ANDROID_DIR/build"
WWW_DIR="$ANDROID_DIR/assets/www"

SDK_ROOT="${ANDROID_HOME:-/opt/android-sdk}"
BUILD_TOOLS="$SDK_ROOT/build-tools/35.0.0"
PLATFORM_JAR="$SDK_ROOT/platforms/android-36/android.jar"

KEYSTORE="${KAVACH_KEYSTORE:-$HOME/.android/kavach-release.keystore}"
KEY_ALIAS="${KAVACH_KEY_ALIAS:-kavach}"
KEY_PASS="${KAVACH_KEY_PASS:-kavach-ai-local-2026}"

OUT_APK="$ROOT_DIR/Kavach_AI_Antivirus_v1.0.0.apk"
SHORT_APK="$ROOT_DIR/app.apk"

echo "==> Syncing web assets into android/assets/www ..."
rm -rf "$WWW_DIR"
mkdir -p "$WWW_DIR/js"
cp "$ROOT_DIR/index.html" "$ROOT_DIR/styles.css" "$ROOT_DIR/manifest.json" "$ROOT_DIR/sw.js" \
   "$ROOT_DIR/privacy-policy.html" "$ROOT_DIR/icon-192.png" "$ROOT_DIR/icon-512.png" "$ROOT_DIR/favicon.png" "$WWW_DIR/"
cp "$ROOT_DIR/js/"*.js "$WWW_DIR/js/"

echo "==> Preparing signing keystore (stored outside git repo) ..."
if [ ! -f "$KEYSTORE" ]; then
  mkdir -p "$(dirname "$KEYSTORE")"
  keytool -genkeypair -v -keystore "$KEYSTORE" \
    -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$KEY_PASS" -keypass "$KEY_PASS" \
    -dname "CN=Kavach AI Antivirus, OU=Security, O=Kavach AI, L=India, C=IN"
fi

echo "==> Cleaning build dir ..."
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/compiled" "$BUILD_DIR/gen" "$BUILD_DIR/classes" "$BUILD_DIR/dex"

echo "==> Compiling Android resources with aapt2 ..."
"$BUILD_TOOLS/aapt2" compile --dir "$ANDROID_DIR/res" -o "$BUILD_DIR/compiled/res.zip"

echo "==> Linking resources & assets with aapt2 ..."
"$BUILD_TOOLS/aapt2" link \
  -o "$BUILD_DIR/unsigned.apk" \
  -I "$PLATFORM_JAR" \
  --manifest "$ANDROID_DIR/AndroidManifest.xml" \
  -A "$ANDROID_DIR/assets" \
  --java "$BUILD_DIR/gen" \
  --auto-add-overlay \
  "$BUILD_DIR/compiled/res.zip"

echo "==> Compiling Java sources with javac ..."
javac -source 8 -target 8 \
  -bootclasspath "$PLATFORM_JAR" \
  -classpath "$PLATFORM_JAR" \
  -d "$BUILD_DIR/classes" \
  $(find "$BUILD_DIR/gen" "$ANDROID_DIR/src" -name '*.java')

echo "==> Converting bytecode to DEX with d8 ..."
"$BUILD_TOOLS/d8" \
  --lib "$PLATFORM_JAR" \
  --output "$BUILD_DIR/dex" \
  $(find "$BUILD_DIR/classes" -name '*.class')

echo "==> Adding classes.dex into APK ..."
cp "$BUILD_DIR/unsigned.apk" "$BUILD_DIR/with_dex.apk"
zip -j -q "$BUILD_DIR/with_dex.apk" "$BUILD_DIR/dex/classes.dex"

echo "==> Aligning APK with zipalign ..."
"$BUILD_TOOLS/zipalign" -f -p 4 "$BUILD_DIR/with_dex.apk" "$BUILD_DIR/aligned.apk"

echo "==> Signing APK with apksigner ..."
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias "$KEY_ALIAS" \
  --ks-pass "pass:$KEY_PASS" \
  --key-pass "pass:$KEY_PASS" \
  --v1-signing-enabled true \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$OUT_APK" \
  "$BUILD_DIR/aligned.apk"

cp "$OUT_APK" "$SHORT_APK"

echo "==> Verifying APK signature ..."
"$BUILD_TOOLS/apksigner" verify --verbose --print-certs "$OUT_APK"
ls -lh "$OUT_APK" "$SHORT_APK"
echo "==> Build succeeded!"
