#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CORES_DIR="${MAVLESSOK_CORES_DIR:-${ROOT_DIR}/.cores}"

SING_BOX_VERSION="1.13.21"
XRAY_VERSION="26.11.9"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: macOS (Darwin) is required; got $(uname -s)" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  arm64)
    SING_BOX_ARCH="darwin-arm64"
    XRAY_ARCHIVE_NAME="Xray-macos-arm64-v8a.zip"
    ;;
  x86_64)
    SING_BOX_ARCH="darwin-amd64"
    XRAY_ARCHIVE_NAME="Xray-macos-64.zip"
    ;;
  *)
    echo "Error: Unsupported architecture '${ARCH}'. Expected arm64 or x86_64." >&2
    exit 1
    ;;
esac

SING_BOX_ARCHIVE="sing-box-${SING_BOX_VERSION}-${SING_BOX_ARCH}.tar.gz"
SING_BOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${SING_BOX_ARCHIVE}"
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${XRAY_ARCHIVE_NAME}"

mkdir -p "${CORES_DIR}"
TMP_DIR="$(mktemp -d "${CORES_DIR}/.fetch-tmp.XXXXXX")"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "Fetching cores into ${CORES_DIR} (arch: ${ARCH})..."
echo "Downloading sing-box v${SING_BOX_VERSION}..."
curl -fsSL --retry 3 --connect-timeout 15 -o "${TMP_DIR}/${SING_BOX_ARCHIVE}" "${SING_BOX_URL}"

echo "Downloading Xray-core v${XRAY_VERSION}..."
curl -fsSL --retry 3 --connect-timeout 15 -o "${TMP_DIR}/${XRAY_ARCHIVE_NAME}" "${XRAY_URL}"

mkdir -p "${TMP_DIR}/sing-box" "${TMP_DIR}/xray"
tar -xzf "${TMP_DIR}/${SING_BOX_ARCHIVE}" -C "${TMP_DIR}/sing-box"
unzip -q -o "${TMP_DIR}/${XRAY_ARCHIVE_NAME}" -d "${TMP_DIR}/xray"

SING_BOX_BIN="$(find "${TMP_DIR}/sing-box" -type f -name "sing-box" | head -n 1)"
XRAY_BIN="$(find "${TMP_DIR}/xray" -type f -name "xray" | head -n 1)"
GEOSITE_DAT="$(find "${TMP_DIR}/xray" -type f -name "geosite.dat" | head -n 1)"
GEOIP_DAT="$(find "${TMP_DIR}/xray" -type f -name "geoip.dat" | head -n 1)"

for required_file in "${SING_BOX_BIN}" "${XRAY_BIN}" "${GEOSITE_DAT}" "${GEOIP_DAT}"; do
  if [[ -z "${required_file}" || ! -f "${required_file}" ]]; then
    echo "Error: Missing expected extracted file in archive." >&2
    exit 1
  fi
done

mv -f "${SING_BOX_BIN}" "${CORES_DIR}/sing-box"
mv -f "${XRAY_BIN}" "${CORES_DIR}/xray"
mv -f "${GEOSITE_DAT}" "${CORES_DIR}/geosite.dat"
mv -f "${GEOIP_DAT}" "${CORES_DIR}/geoip.dat"

chmod 755 "${CORES_DIR}/sing-box" "${CORES_DIR}/xray"
chmod 644 "${CORES_DIR}/geosite.dat" "${CORES_DIR}/geoip.dat"

xattr -cr "${CORES_DIR}/sing-box" "${CORES_DIR}/xray" "${CORES_DIR}/geosite.dat" "${CORES_DIR}/geoip.dat" 2>/dev/null || true

codesign --force --sign - "${CORES_DIR}/sing-box"
codesign --force --sign - "${CORES_DIR}/xray"
codesign --verify --strict "${CORES_DIR}/sing-box"
codesign --verify --strict "${CORES_DIR}/xray"

SING_BOX_OUT="$("${CORES_DIR}/sing-box" version)"
echo "--- sing-box version ---"
echo "${SING_BOX_OUT}"

for token in "${SING_BOX_VERSION}" "with_quic" "with_clash_api"; do
  if ! grep -Fq "${token}" <<< "${SING_BOX_OUT}"; then
    echo "Error: sing-box version output missing required token '${token}'." >&2
    exit 1
  fi
done

XRAY_OUT="$("${CORES_DIR}/xray" version)"
echo "--- xray version ---"
echo "${XRAY_OUT}"

if ! grep -Fq "${XRAY_VERSION}" <<< "${XRAY_OUT}"; then
  echo "Error: xray version output missing required version '${XRAY_VERSION}'." >&2
  exit 1
fi

echo "Successfully fetched, signed, and verified cores in ${CORES_DIR}."
