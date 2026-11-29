#!/bin/bash
# Builds the RootVodka probe APK without Gradle: aapt2 -> javac -> d8 -> zipalign -> apksigner.
# Needs: Android SDK (build-tools 36.0.0, platforms;android-36), JDK 17, zip.
# Usage:  ANDROID_SDK_ROOT=/path/to/sdk ./build.sh        ->  build/rvprobe.apk
#         QUERIES=0 ...  drops the manifest's <queries>, to measure RootBeer as it ships.
# Signs with the standard Android debug key ($KEYSTORE, default ~/.android/debug.keystore)
# and creates that key if it does not exist yet.
set -euo pipefail
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:?set ANDROID_SDK_ROOT or ANDROID_HOME}}"
BT="$SDK/build-tools/${BUILD_TOOLS:-36.0.0}"
AJ="$SDK/platforms/android-36/android.jar"
SRC="$(cd "$(dirname "$0")" && pwd)"
OUT="$SRC/build"
KS="${KEYSTORE:-$HOME/.android/debug.keystore}"

if [ ! -f "$KS" ]; then
  mkdir -p "$(dirname "$KS")"
  keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias androiddebugkey \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US"
fi

rm -rf "$OUT"; mkdir -p "$OUT/obj"
MANIFEST="$SRC/AndroidManifest.xml"
if [ "${QUERIES:-1}" = 0 ]; then
  sed '/<queries>/,/<\/queries>/d' "$MANIFEST" > "$OUT/AndroidManifest.xml"
  MANIFEST="$OUT/AndroidManifest.xml"
fi
"$BT/aapt2" link -o "$OUT/base.apk" -I "$AJ" --manifest "$MANIFEST" \
  --min-sdk-version 26 --target-sdk-version 36
javac -source 8 -target 8 -nowarn -Xlint:-options -classpath "$AJ" -d "$OUT/obj" $(find "$SRC/java" -name '*.java')
"$BT/d8" --lib "$AJ" --min-api 26 --output "$OUT" $(find "$OUT/obj" -name '*.class')
(cd "$OUT" && zip -j -q base.apk classes.dex)
"$BT/zipalign" -f 4 "$OUT/base.apk" "$OUT/aligned.apk"
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --ks-key-alias androiddebugkey \
  --key-pass pass:android --out "$OUT/rvprobe.apk" "$OUT/aligned.apk"
echo "built $OUT/rvprobe.apk"
