#!/bin/bash
# Sign/notarize a container only when signing was explicitly configured.
set -euo pipefail
if [ -z "${APPLE_CERTIFICATE:-}" ]; then
  echo 'Unsigned build: DMG signing and notarization are not configured.'
  exit 0
fi
: "${APPLE_CERTIFICATE_PASSWORD:?Signing requires certificate password}"
: "${APPLE_SIGNING_IDENTITY:?Signing requires Developer ID identity}"
if [ -n "${APPLE_API_KEY:-}" ]; then
  : "${APPLE_API_ISSUER:?API notarization requires issuer}"
  : "${APPLE_API_KEY_PATH:?API notarization requires key file}"
  NOTARY_ARGS=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER")
else
  : "${APPLE_ID:?Notarization requires Apple ID or API key credentials}"
  : "${APPLE_PASSWORD:?Notarization requires password}"
  : "${APPLE_TEAM_ID:?Notarization requires team}"
  NOTARY_ARGS=(--apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID")
fi
if [ "${1:-}" = '--check' ]; then exit 0; fi
[ "$#" -eq 1 ] && [ -f "$1" ] || { echo 'Expected exactly one DMG' >&2; exit 1; }
KEYCHAIN="$RUNNER_TEMP/vanelock-dmg-$(uuidgen).keychain-db"
CERTIFICATE="$RUNNER_TEMP/vanelock-certificate-$(uuidgen).p12"
export CERTIFICATE
KEYCHAIN_PASSWORD="$(uuidgen)"
trap 'security delete-keychain "$KEYCHAIN" 2>/dev/null || true; rm -f "$CERTIFICATE"' EXIT
python3 -c 'import base64, os, pathlib; pathlib.Path(os.environ["CERTIFICATE"]).write_bytes(base64.b64decode(os.environ["APPLE_CERTIFICATE"]))'
chmod 600 "$CERTIFICATE"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security import "$CERTIFICATE" -k "$KEYCHAIN" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
codesign --force --keychain "$KEYCHAIN" --sign "$APPLE_SIGNING_IDENTITY" --timestamp "$1"
xcrun notarytool submit "$1" "${NOTARY_ARGS[@]}" --wait
xcrun stapler staple "$1"
