# Release & Distribution Guide

Load this guide only when bumping versions, uploading to TestFlight / App Store Connect, or cutting a GitHub Release. Never perform release or upload actions without explicit user approval.

## Apple (TestFlight & App Store Connect)

- **App ID:** `ASC_APP_ID=6842267958` (always override explicitly when reading shared `.env` files that may define another app ID).
- **Credentials:** `./scripts/testflight.sh` reads only App Store Connect / TestFlight keys (`ASC_*`, `APP_STORE_CONNECT_*`, `TESTFLIGHT_GROUP`) from `${TESTFLIGHT_ENV_FILE:-.env}` (e.g. `TESTFLIGHT_ENV_FILE=../inspect/.env`), expanding `$HOME` / `${HOME}` in values and leading `~` in `APP_STORE_CONNECT_KEY_PATH`. Never commit or print credentials.
- **Availability & Privacy:** Free, excluding `CHN`; privacy policy URL points to the `## Privacy` section in `README.md`.
- **Versioning:** Bump `CFBundleVersion` (build number) in `ios/KaisenApp/Info.plist`, `ios/KaisenPacketTunnel/Info.plist`, and `ios/KaisenWidget/Info.plist` before archiving.
- **Build & Archive:**
  1. Run `./scripts/build-ios.sh` so `KaisenFFI.xcframework` and `ios/Generated/kaisen_ffi.swift` are up to date.
  2. Run `./scripts/testflight.sh [ios|macos|all] [--skip-upload]` (archives `generic/platform=iOS` / `generic/platform=macOS`, exports, and uploads via `asc`).

## Android (Signed Release APK & GitHub Release)

- Signing config is read from local `android/keystore.properties` (gitignored, never committed).
- **Build:**
  1. Bump `versionCode` (and `versionName` if applicable) in `android/app/build.gradle.kts`.
  2. Run `./scripts/build-android.sh`.
  3. Run `cd android && ./gradlew assembleRelease`.
  4. Publish the signed `arm64-v8a` APK (`kaisen-<version>-b<build>-arm64.apk`) on a GitHub Release when requested.
