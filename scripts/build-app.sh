#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

APP_NAME="Mavlessok"
BUNDLE_ID="com.mavlessok.app"
APP_VERSION="${MAVLESSOK_APP_VERSION:-1.0.0}"
BUILD_NUMBER="${MAVLESSOK_BUILD_NUMBER:-1}"
SIGN_IDENTITY="${MAVLESSOK_SIGN_IDENTITY:--}"
BUILD_DIR="${REPO_ROOT}/build"
APP_BUNDLE="${BUILD_DIR}/${APP_NAME}.app"

REQUIRED_EXECUTABLES=(
  ".cores/sing-box"
  ".cores/xray"
)

REQUIRED_FILES=(
  ".cores/geosite.dat"
  ".cores/geoip.dat"
  "assets/icon.icns"
  "Sources/MavlessokCore/Resources/inside_base.lst"
  "Sources/MavlessokCore/Resources/outside_base.lst"
)

for exe in "${REQUIRED_EXECUTABLES[@]}"; do
  if [[ ! -x "${REPO_ROOT}/${exe}" ]]; then
    echo "error: missing required executable '${exe}' (run scripts/fetch-cores.sh or place binary in .cores/)" >&2
    exit 1
  fi
done

for file in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${REPO_ROOT}/${file}" ]]; then
    echo "error: missing required bundle asset '${file}'" >&2
    exit 1
  fi
done

SWIFT_COMMON_FLAGS=(-c release -Xswiftc -warnings-as-errors)

# Inside sandboxed environments where ~/Library/Caches is read-only, redirect SwiftPM/Clang caches to /tmp.
if [[ "${MAVLESSOK_SWIFT_BUILD_SANDBOX:-}" == "1" ]]; then
  USE_TMP_SANDBOX_CACHE=1
elif [[ "${MAVLESSOK_SWIFT_BUILD_SANDBOX:-}" == "0" ]]; then
  USE_TMP_SANDBOX_CACHE=0
elif [[ -z "${HOME:-}" || ! -w "${HOME:-}/Library/Caches" ]] 2>/dev/null; then
  USE_TMP_SANDBOX_CACHE=1
else
  USE_TMP_SANDBOX_CACHE=0
fi

if [[ "${USE_TMP_SANDBOX_CACHE}" -eq 1 ]]; then
  export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-/tmp/mavlessok-clang-cache}"
  export SWIFT_MODULE_CACHE_PATH="${SWIFT_MODULE_CACHE_PATH:-/tmp/mavlessok-swift-cache}"
  SWIFTPM_CACHE_DIR="${SWIFTPM_CACHE_PATH:-/tmp/mavlessok-spm-cache}"
  mkdir -p "${CLANG_MODULE_CACHE_PATH}" "${SWIFT_MODULE_CACHE_PATH}" "${SWIFTPM_CACHE_DIR}"
  SWIFT_COMMON_FLAGS+=(--disable-sandbox --manifest-cache local --cache-path "${SWIFTPM_CACHE_DIR}")
fi

echo "==> Building MavlessokHelper and MavlessokApp (release)..."
swift build "${SWIFT_COMMON_FLAGS[@]}" --product MavlessokHelper
swift build "${SWIFT_COMMON_FLAGS[@]}" --product MavlessokApp

BIN_DIR="$(swift build "${SWIFT_COMMON_FLAGS[@]}" --show-bin-path)"
HELPER_BIN="${BIN_DIR}/MavlessokHelper"
APP_BIN="${BIN_DIR}/MavlessokApp"

if [[ ! -x "${HELPER_BIN}" ]]; then
  echo "error: built MavlessokHelper not found at '${HELPER_BIN}'" >&2
  exit 1
fi
if [[ ! -x "${APP_BIN}" ]]; then
  echo "error: built MavlessokApp not found at '${APP_BIN}'" >&2
  exit 1
fi

echo "==> Assembling ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p \
  "${APP_BUNDLE}/Contents/MacOS" \
  "${APP_BUNDLE}/Contents/Helpers" \
  "${APP_BUNDLE}/Contents/Resources"

cp -f "${APP_BIN}" "${APP_BUNDLE}/Contents/MacOS/MavlessokApp"
chmod 0755 "${APP_BUNDLE}/Contents/MacOS/MavlessokApp"

cp -f "${HELPER_BIN}" "${APP_BUNDLE}/Contents/Helpers/com.mavlessok.helper"
chmod 0755 "${APP_BUNDLE}/Contents/Helpers/com.mavlessok.helper"

cp -f "${REPO_ROOT}/.cores/sing-box" "${APP_BUNDLE}/Contents/Resources/sing-box"
cp -f "${REPO_ROOT}/.cores/xray" "${APP_BUNDLE}/Contents/Resources/xray"
chmod 0755 \
  "${APP_BUNDLE}/Contents/Resources/sing-box" \
  "${APP_BUNDLE}/Contents/Resources/xray"

cp -f "${REPO_ROOT}/.cores/geosite.dat" "${APP_BUNDLE}/Contents/Resources/geosite.dat"
cp -f "${REPO_ROOT}/.cores/geoip.dat" "${APP_BUNDLE}/Contents/Resources/geoip.dat"
cp -f "${REPO_ROOT}/Sources/MavlessokCore/Resources/inside_base.lst" "${APP_BUNDLE}/Contents/Resources/inside_base.lst"
cp -f "${REPO_ROOT}/Sources/MavlessokCore/Resources/outside_base.lst" "${APP_BUNDLE}/Contents/Resources/outside_base.lst"
cp -f "${REPO_ROOT}/assets/icon.icns" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"

chmod 0644 \
  "${APP_BUNDLE}/Contents/Resources/geosite.dat" \
  "${APP_BUNDLE}/Contents/Resources/geoip.dat" \
  "${APP_BUNDLE}/Contents/Resources/inside_base.lst" \
  "${APP_BUNDLE}/Contents/Resources/outside_base.lst" \
  "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"

if [[ -f "${REPO_ROOT}/assets/vok_icon_new.svg" ]]; then
  cp -f "${REPO_ROOT}/assets/vok_icon_new.svg" "${APP_BUNDLE}/Contents/Resources/vok_icon_new.svg"
  chmod 0644 "${APP_BUNDLE}/Contents/Resources/vok_icon_new.svg"
fi

printf 'APPL????' > "${APP_BUNDLE}/Contents/PkgInfo"
chmod 0644 "${APP_BUNDLE}/Contents/PkgInfo"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>ru</string>
	<key>CFBundleDisplayName</key>
	<string>mavlessok</string>
	<key>CFBundleExecutable</key>
	<string>MavlessokApp</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>${BUNDLE_ID}</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>mavlessok</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>${APP_VERSION}</string>
	<key>CFBundleVersion</key>
	<string>${BUILD_NUMBER}</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>LSUIElement</key>
	<false/>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSSupportsAutomaticGraphicsSwitching</key>
	<true/>
</dict>
</plist>
EOF
chmod 0644 "${APP_BUNDLE}/Contents/Info.plist"

if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "${APP_BUNDLE}" >/dev/null 2>&1 || true
  xattr -cr "${APP_BUNDLE}" >/dev/null 2>&1 || true
fi

echo "==> Signing ${APP_BUNDLE} (identity: ${SIGN_IDENTITY})..."
CODESIGN_ARGS=(--force --sign "${SIGN_IDENTITY}")
if [[ "${SIGN_IDENTITY}" != "-" ]]; then
  CODESIGN_ARGS+=(--options runtime)
fi

codesign "${CODESIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/Resources/sing-box"
codesign "${CODESIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/Resources/xray"
codesign "${CODESIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/Helpers/com.mavlessok.helper"
codesign "${CODESIGN_ARGS[@]}" "${APP_BUNDLE}/Contents/MacOS/MavlessokApp"
codesign "${CODESIGN_ARGS[@]}" "${APP_BUNDLE}"

echo "==> Verifying signature..."
codesign --verify --deep --strict "${APP_BUNDLE}"

echo "==> Built and verified: ${APP_BUNDLE}"
