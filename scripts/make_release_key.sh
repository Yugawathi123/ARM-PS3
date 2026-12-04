#!/usr/bin/env bash
# Creates YUGA's release signing key ONCE (Bug 2 fix: a real, stable signature instead of the shared debug key).
# Run it yourself - it asks for a password and never prints or stores it anywhere except android/keystore.properties,
# which is gitignored. BACK UP android/yuga-release.jks and the password: Android only accepts updates signed with
# the same key; if you lose it, phones must uninstall YUGA before installing a new build.
#     bash scripts/make_release_key.sh
set -euo pipefail
cd "$(dirname "$0")/../android"
KEYTOOL=${KEYTOOL:-"/mnt/c/Program Files/Android/Android Studio/jbr/bin/keytool.exe"}
[[ -f yuga-release.jks ]] && { echo "android/yuga-release.jks already exists - not overwriting it."; exit 1; }
read -rsp "New keystore password (min 6 characters): " PW; echo
read -rsp "Repeat it: " PW2; echo
[[ "$PW" == "$PW2" && ${#PW} -ge 6 ]] || { echo "passwords differ or are too short"; exit 1; }
read -rp "Your name or team name for the certificate (e.g. YUGA team): " CN
"$KEYTOOL" -genkeypair -v -keystore yuga-release.jks -alias yuga -keyalg RSA -keysize 4096 -validity 10000 \
  -storepass "$PW" -keypass "$PW" -dname "CN=${CN:-YUGA}, O=YUGA, C=IN"
umask 077
printf 'storeFile=yuga-release.jks\nstorePassword=%s\nkeyAlias=yuga\nkeyPassword=%s\n' "$PW" "$PW" > keystore.properties
echo "Created android/yuga-release.jks and android/keystore.properties (both gitignored)."
echo "Build the signed APK:  cd android && gradlew.bat :app:assembleRelease  -> app/build/outputs/apk/release/app-release.apk"
