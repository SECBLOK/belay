#!/usr/bin/env bash
# Stage belay-1, the ONNX Runtime it runs on, the OCR models images are read
# with, and their licences for a desktop installer
# (.github/workflows/release-desktop.yml):
#
#   <stage>/belay-1/    the model bundle plus the runtime library
#   <stage>/belay-ocr/  the OCR models (they run on the same runtime library)
#   <stage>/licenses/   belay-1-{LICENSE,NOTICE}.txt, onnxruntime-*.txt,
#                       belay-ocr-NOTICE.txt
#
# belay-1 is the release pinned in the router (`model pull` checks its
# manifest against the pin and every file against the manifest). ONNX Runtime
# comes from its pinned PyPI wheel (scripts/fetch-onnxruntime.py), and the OCR
# models from theirs (scripts/fetch-ocr-models.py). With the platform `none`
# (no ONNX Runtime build for it, e.g. Intel macOS) nothing is staged and the
# installer ships the router with its rules only; without OCR it cannot
# inspect images and does not send them.
#
#   scripts/stage-router-bundle.sh <router program> <windows-x64|linux-x64|macos-arm64|none> <stage dir>
set -euo pipefail
router=$1 platform=$2 stage=$3
here=$(cd "$(dirname "$0")" && pwd)
# Windows names it python (python3 there can be the Microsoft Store stub).
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) py=python ;;
  *) py=python3 ;;
esac

rm -rf "$stage"
mkdir -p "$stage/licenses"
if [ "$platform" = none ]; then
  echo "no ONNX Runtime build for this platform: the router ships with its rules only"
  exit 0
fi
"$router" --version
"$router" model pull --dir "$stage"
"$py" -I "$here/fetch-onnxruntime.py" "$platform" "$stage/ort"
for f in "$stage"/ort/*; do
  case "$f" in
    *.txt) cp "$f" "$stage/licenses/" ;;
    *) cp "$f" "$stage/belay-1/" ;;
  esac
done
rm -rf "$stage/ort"
"$py" -I "$here/fetch-ocr-models.py" "$stage/belay-ocr"
mv "$stage/belay-ocr/belay-ocr-NOTICE.txt" "$stage/licenses/"
for f in LICENSE NOTICE; do
  curl -fsSL "https://raw.githubusercontent.com/SECBLOK/belay_model/v0.2.0-rc1/$f" -o "$stage/licenses/belay-1-$f.txt"
done
find "$stage" -type f | sort
