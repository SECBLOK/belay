"""Fetch the ONNX Runtime build that belay-1 runs on in the Windows installer.

The Belay Router loads ONNX Runtime at run time from the model folder. On
Windows it uses the DirectML build, which runs belay-1 on any DirectX 12 GPU
and falls back to the CPU. This downloads that build's pinned Python wheel from
PyPI, checks its SHA-256, and unpacks into <out dir>:

    onnxruntime.dll, onnxruntime_providers_shared.dll, DirectML.dll
    onnxruntime-LICENSE.txt, onnxruntime-ThirdPartyNotices.txt

Nothing else from the wheel is used, and nothing is run from it.

    python -I scripts/fetch-onnxruntime-directml.py <out dir>
"""

import hashlib
import sys
import urllib.request
import zipfile
from pathlib import Path

VERSION = "1.24.4"
WHEEL = f"onnxruntime_directml-{VERSION}-cp312-cp312-win_amd64.whl"
URL = (
    "https://files.pythonhosted.org/packages/88/ea/"
    "33814eb0ec96775eda4c1d30b0d86e91d7d2cd0d84c66d3915aef0e06fa3/" + WHEEL
)
SHA256 = "f2ecb68b7b7b259d2ef3112ae760149f9b5a1e7c0fbb73d539da6250a648a614"

# Wheel member -> file name in <out dir>. The licence files are required: the
# installer redistributes these DLLs and must carry their terms.
FILES = {
    "onnxruntime/capi/onnxruntime.dll": "onnxruntime.dll",
    "onnxruntime/capi/onnxruntime_providers_shared.dll": "onnxruntime_providers_shared.dll",
    "onnxruntime/capi/DirectML.dll": "DirectML.dll",
    "onnxruntime/LICENSE": "onnxruntime-LICENSE.txt",
    "onnxruntime/ThirdPartyNotices.txt": "onnxruntime-ThirdPartyNotices.txt",
}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    wheel = out / WHEEL
    print(f"fetching {URL}")
    with urllib.request.urlopen(URL) as r, open(wheel, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    got = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if got != SHA256:
        wheel.unlink()
        print(f"error: {WHEEL} has SHA-256 {got}, expected {SHA256}", file=sys.stderr)
        return 1
    with zipfile.ZipFile(wheel) as z:
        names = set(z.namelist())
        missing = [m for m in FILES if m not in names]
        if missing:
            listed = "\n  ".join(sorted(n for n in names if not n.endswith(".py")))
            print(f"error: not in {WHEEL}: {missing}\nwheel holds:\n  {listed}", file=sys.stderr)
            return 1
        for member, name in FILES.items():
            (out / name).write_bytes(z.read(member))
            print(f"  {name}")
    wheel.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
