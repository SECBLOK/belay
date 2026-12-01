"""Fetch the OCR models the Belay Router reads images with.

The router reads the text in an image with a port of RapidOCR 1.2.3 (the
engine belay-1's image training data was read with) and then classifies that
text. This downloads the pinned `rapidocr_onnxruntime` 1.2.3 wheel from PyPI,
checks its SHA-256, and unpacks into <out dir> only its three ONNX models,
each checked against the SHA-256 the router pins (`OCR_FILES` in
belay-router/classifier/src/model/ocr.rs), plus a notice naming their source
and licence:

    ch_PP-OCRv3_det_infer.onnx           text detection      (PaddleOCR PP-OCRv3)
    ch_ppocr_mobile_v2.0_cls_infer.onnx  text direction      (PaddleOCR)
    ch_PP-OCRv3_rec_infer.onnx           text recognition    (PaddleOCR PP-OCRv3)
    belay-ocr-NOTICE.txt

Nothing else from the wheel is used, and nothing is run from it. The models
run on the ONNX Runtime the installer already carries, on every platform.

    python -I scripts/fetch-ocr-models.py <out dir>
"""

import hashlib
import sys
import urllib.request
import zipfile
from pathlib import Path

WHEEL_URL = (
    "https://files.pythonhosted.org/packages/b7/ef/0df9a58310895ab357f85df67935af6a8fb98f0965c7476cee6fcb966a7e/"
    "rapidocr_onnxruntime-1.2.3-py3-none-any.whl"
)
WHEEL_SHA256 = "c707d3a6eb72d13119afe9602d3cc36d8b2a4a4d74e9575cf1b0e67ed6a27819"

# file name -> SHA-256 (the same pins as the router's OCR_FILES)
MODELS = {
    "ch_PP-OCRv3_det_infer.onnx": "3439588c030faea393a54515f51e983d8e155b19a2e8aba7891934c1cf0de526",
    "ch_ppocr_mobile_v2.0_cls_infer.onnx": "e47acedf663230f8863ff1ab0e64dd2d82b838fceb5957146dab185a89d6215c",
    "ch_PP-OCRv3_rec_infer.onnx": "897a3ededb38fee0dae2c1ccee38241f37df202c9509e3abca02e9217c5ee615",
}

NOTICE = """\
OCR models bundled with Belay (folder models/belay-ocr)

The Belay Router reads the text in images with these three ONNX models:

  ch_PP-OCRv3_det_infer.onnx           text detection
  ch_ppocr_mobile_v2.0_cls_infer.onnx  text direction
  ch_PP-OCRv3_rec_infer.onnx           text recognition

They are PaddleOCR models (PP-OCRv3 and the PP-OCR mobile direction
classifier), Copyright (c) PaddlePaddle Authors, licensed under the Apache
License, Version 2.0: https://github.com/PaddlePaddle/PaddleOCR

They were converted to ONNX and are distributed by the RapidOCR project in
its rapidocr_onnxruntime package, version 1.2.3, licensed under the Apache
License, Version 2.0: https://github.com/RapidAI/RapidOCR

The files are unmodified. A copy of the Apache License, Version 2.0 is at
https://www.apache.org/licenses/LICENSE-2.0 and in belay-1-LICENSE.txt in
this folder.
"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    wheel = out / "rapidocr.whl"
    with urllib.request.urlopen(WHEEL_URL, timeout=120) as r:  # noqa: S310 (pinned https URL)
        wheel.write_bytes(r.read())
    got = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if got != WHEEL_SHA256:
        wheel.unlink()
        print(f"error: wheel SHA-256 {got} != pinned {WHEEL_SHA256}", file=sys.stderr)
        return 1
    with zipfile.ZipFile(wheel) as z:
        for name, want in MODELS.items():
            data = z.read(f"rapidocr_onnxruntime/models/{name}")
            got = hashlib.sha256(data).hexdigest()
            if got != want:
                print(f"error: {name} SHA-256 {got} != pinned {want}", file=sys.stderr)
                return 1
            (out / name).write_bytes(data)
    wheel.unlink()
    (out / "belay-ocr-NOTICE.txt").write_text(NOTICE, encoding="utf-8", newline="\n")
    for f in sorted(out.iterdir()):
        print(f"{f.name}  {f.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
