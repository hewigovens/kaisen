#!/usr/bin/env bash
set -euo pipefail

# Build, archive, export, and upload Kaisen iOS and/or macOS builds to TestFlight via `asc`.
# Usage:
#   ./scripts/testflight.sh [ios|macos|all] [--skip-upload]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_PATH="$ROOT_DIR/ios/Kaisen.xcodeproj"
EXPORT_OPTIONS_PLIST="$ROOT_DIR/ios/Configs/TestFlightExportOptions.plist"
RELEASE_ROOT="$ROOT_DIR/ios/build/testflight"
BUNDLE_ID="dev.hewig.kaisen"

TARGET_PLATFORM="${1:-all}"
SKIP_UPLOAD="false"
for arg in "$@"; do
  if [[ "$arg" == "--skip-upload" ]]; then
    SKIP_UPLOAD="true"
  fi
done

# Reads the repository .env first, so app-specific values (ASC_APP_ID, TESTFLIGHT_GROUP) win
# over a credentials file shared with other apps via TESTFLIGHT_ENV_FILE.
load_env() {
  local env_file line key val
  for env_file in "$ROOT_DIR/.env" "${TESTFLIGHT_ENV_FILE:-}"; do
    [[ -f "$env_file" ]] || continue
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?(ASC_KEY_ID|ASC_ISSUER_ID|ASC_PRIVATE_KEY_PATH|ASC_APP_ID|APP_STORE_CONNECT_KEY_ID|APP_STORE_CONNECT_ISSUER_ID|APP_STORE_CONNECT_KEY_PATH|TESTFLIGHT_GROUP)[[:space:]]*=[[:space:]]*(.*[^[:space:]])?[[:space:]]*$ ]] || continue
      key="${BASH_REMATCH[2]}"
      val="${BASH_REMATCH[3]}"
      if [[ "$val" =~ ^\".*\"$ || "$val" =~ ^\'.*\'$ ]]; then
        val="${val:1:${#val}-2}"
      fi
      val="${val//\$HOME/$HOME}"
      val="${val//\$\{HOME\}/$HOME}"
      if [[ -z "${!key:-}" ]]; then
        export "$key=$val"
      fi
    done < "$env_file"
  done

  if [[ -z "${ASC_KEY_ID:-}" && -n "${APP_STORE_CONNECT_KEY_ID:-}" ]]; then
    export ASC_KEY_ID="$APP_STORE_CONNECT_KEY_ID"
  fi
  if [[ -z "${ASC_ISSUER_ID:-}" && -n "${APP_STORE_CONNECT_ISSUER_ID:-}" ]]; then
    export ASC_ISSUER_ID="$APP_STORE_CONNECT_ISSUER_ID"
  fi
  if [[ -z "${ASC_PRIVATE_KEY_PATH:-}" && -n "${APP_STORE_CONNECT_KEY_PATH:-}" ]]; then
    export ASC_PRIVATE_KEY_PATH="${APP_STORE_CONNECT_KEY_PATH/#\~/$HOME}"
  fi
}

xcode_auth_args() {
  XCODE_AUTH_ARGS=()
  if [[ -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" && -n "${ASC_PRIVATE_KEY_PATH:-}" ]]; then
    XCODE_AUTH_ARGS=(
      -authenticationKeyPath "$ASC_PRIVATE_KEY_PATH"
      -authenticationKeyID "$ASC_KEY_ID"
      -authenticationKeyIssuerID "$ASC_ISSUER_ID"
    )
  fi
}

resolve_app_id() {
  if [[ -n "${ASC_APP_ID:-}" ]]; then
    echo "$ASC_APP_ID"
    return
  fi

  asc apps list --bundle-id "$BUNDLE_ID" --output json | python3 -c '
import json, sys
data = json.load(sys.stdin)
items = data.get("data") or []
print(items[0]["id"] if items else "")
'
}

archive_and_export() {
  local platform="$1" # ios | macos
  local destination archive_path export_path asc_platform artifact_flag artifact_path
  local -a extra_build_args=()

  case "$platform" in
    ios)
      destination="generic/platform=iOS"
      asc_platform="IOS"
      artifact_flag="--ipa"
      ;;
    macos)
      destination="generic/platform=macOS"
      asc_platform="MAC_OS"
      artifact_flag="--pkg"
      extra_build_args=("ARCHS=arm64")
      ;;
    *)
      echo "error: unsupported platform '$platform' (expected ios, macos, or all)" >&2
      exit 1
      ;;
  esac

  archive_path="$RELEASE_ROOT/Kaisen-${platform}.xcarchive"
  export_path="$RELEASE_ROOT/export-${platform}"
  mkdir -p "$RELEASE_ROOT"
  rm -rf "$archive_path" "$export_path"

  echo "==> Archiving Kaisen ($platform)..."
  xcodebuild \
    -project "$PROJECT_PATH" \
    -scheme KaisenApp \
    -configuration Release \
    -destination "$destination" \
    -archivePath "$archive_path" \
    -allowProvisioningUpdates \
    ${extra_build_args[@]+"${extra_build_args[@]}"} \
    ${XCODE_AUTH_ARGS[@]+"${XCODE_AUTH_ARGS[@]}"} \
    archive

  echo "==> Exporting Kaisen ($platform) for App Store Connect..."
  xcodebuild \
    -exportArchive \
    -archivePath "$archive_path" \
    -exportPath "$export_path" \
    -exportOptionsPlist "$EXPORT_OPTIONS_PLIST" \
    -allowProvisioningUpdates \
    ${XCODE_AUTH_ARGS[@]+"${XCODE_AUTH_ARGS[@]}"}

  artifact_path="$(find "$export_path" -maxdepth 1 -type f \( -name '*.ipa' -o -name '*.pkg' \) -print -quit)"
  if [[ -z "$artifact_path" ]]; then
    echo "error: no .ipa or .pkg exported to $export_path" >&2
    exit 1
  fi

  local version build_num
  version="$(plutil -extract 'ApplicationProperties.CFBundleShortVersionString' raw -o - "$archive_path/Info.plist")"
  build_num="$(plutil -extract 'ApplicationProperties.CFBundleVersion' raw -o - "$archive_path/Info.plist")"
  echo "==> Exported $artifact_path ($asc_platform $version build $build_num)"

  if [[ "$SKIP_UPLOAD" == "true" ]]; then
    echo "==> --skip-upload set; skipping App Store Connect upload."
    return
  fi

  local app_id
  app_id="$(resolve_app_id)"
  if [[ -z "$app_id" ]]; then
    echo "error: App record for '$BUNDLE_ID' not found in App Store Connect." >&2
    echo "Create it once at https://appstoreconnect.apple.com/apps (Bundle ID: $BUNDLE_ID, SKU: kaisen), then re-run." >&2
    exit 1
  fi

  if [[ -n "${TESTFLIGHT_GROUP:-}" ]]; then
    echo "==> Publishing $platform ($version build $build_num) to TestFlight group '$TESTFLIGHT_GROUP'..."
    # An external group only receives a build once it is submitted for beta app review.
    asc publish testflight \
      --app "$app_id" \
      "$artifact_flag" "$artifact_path" \
      --version "$version" \
      --build-number "$build_num" \
      --group "$TESTFLIGHT_GROUP" \
      --platform "$asc_platform" \
      --submit --confirm \
      --wait
  else
    echo "==> Uploading $platform ($version build $build_num) to App Store Connect (app $app_id)..."
    asc builds upload \
      --app "$app_id" \
      "$artifact_flag" "$artifact_path" \
      --version "$version" \
      --build-number "$build_num" \
      --platform "$asc_platform" \
      --wait
  fi
}

load_env
xcode_auth_args

case "$TARGET_PLATFORM" in
  ios|macos)
    archive_and_export "$TARGET_PLATFORM"
    ;;
  all)
    archive_and_export ios
    archive_and_export macos
    ;;
  *)
    echo "Usage: $0 [ios|macos|all] [--skip-upload]" >&2
    exit 1
    ;;
esac
