#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copy the built GSlicer bundle (gslicer/target/web) into ./web for serving
# and for the container image. Build it first with gslicer's
# ./scripts/build-web.sh. Set GSLICER_DIR if gslicer is not next to gyard.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GSLICER_DIR="${GSLICER_DIR:-${REPO_ROOT}/../gslicer}"
SRC="${GSLICER_DIR}/target/web"
DST="${REPO_ROOT}/web"

if [ ! -f "${SRC}/index.html" ]; then
    echo "No bundle at ${SRC}; run ./scripts/build-web.sh in gslicer first." >&2
    exit 1
fi

find "${DST}" -mindepth 1 ! -name README.md -delete
cp -a "${SRC}/." "${DST}/"
echo "Copied $(find "${DST}" -type f ! -name README.md | wc -l) files from ${SRC}"
