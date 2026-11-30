"""Fetch the ONNX Runtime build that belay-1 runs on in a Belay installer.

The Belay Router loads ONNX Runtime at run time from the model folder. This
downloads the pinned ONNX Runtime 1.24.4 Python wheel for one platform from
PyPI, checks its SHA-256, and unpacks into <out dir> only the runtime library
(renamed to the name the router looks for) and the licence files:

    windows-x64  onnxruntime.dll, onnxruntime_providers_shared.dll and
                 DirectML.dll (the DirectML build: any DirectX 12 GPU, else
                 the CPU)
    linux-x64    libonnxruntime.so, libonnxruntime_providers_shared.so (CPU)
    macos-arm64  libonnxruntime.dylib (CPU; macOS 14 or later)
    all          onnxruntime-LICENSE.txt, onnxruntime-ThirdPartyNotices.txt

There is no 1.24.4 build for Intel Macs. Nothing else from the wheel is used,
and nothing is run from it.

    python -I scripts/fetch-onnxruntime.py <platform> <out dir>
"""

import hashlib
import sys
import urllib.request
import zipfile
from pathlib import Path

PYPI = "https://files.pythonhosted.org/packages/"
LICENCES = {
    "onnxruntime/LICENSE": "onnxruntime-LICENSE.txt",
    "onnxruntime/ThirdPartyNotices.txt": "onnxruntime-ThirdPartyNotices.txt",
}

# platform -> (wheel URL, SHA-256, {wheel member: file name in <out dir>})
WHEELS = {
    "windows-x64": (
        PYPI + "88/ea/33814eb0ec96775eda4c1d30b0d86e91d7d2cd0d84c66d3915aef0e06fa3/"
        "onnxruntime_directml-1.24.4-cp312-cp312-win_amd64.whl",
        "f2ecb68b7b7b259d2ef3112ae760149f9b5a1e7c0fbb73d539da6250a648a614",
        {
            "onnxruntime/capi/onnxruntime.dll": "onnxruntime.dll",
            "onnxruntime/capi/onnxruntime_providers_shared.dll": "onnxruntime_providers_shared.dll",
            "onnxruntime/capi/DirectML.dll": "DirectML.dll",
        },
    ),
    "linux-x64": (
        PYPI + "6d/ab/5b68110e0460d73fad814d5bd11c7b1ddcce5c37b10177eb264d6a36e331/"
        "onnxruntime-1.24.4-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl",
        "0d640eb9f3782689b55cfa715094474cd5662f2f137be6a6f847a594b6e9705c",
        {
            "onnxruntime/capi/libonnxruntime.so.1.24.4": "libonnxruntime.so",
            "onnxruntime/capi/libonnxruntime_providers_shared.so": "libonnxruntime_providers_shared.so",
        },
    ),
    "macos-arm64": (
        PYPI + "d7/38/31db1b232b4ba960065a90c1506ad7a56995cd8482033184e97fadca17cc/"
        "onnxruntime-1.24.4-cp312-cp312-macosx_14_0_arm64.whl",
        "cad1c2b3f455c55678ab2a8caa51fb420c25e6e3cf10f4c23653cdabedc8de78",
        {"onnxruntime/capi/libonnxruntime.1.24.4.dylib": "libonnxruntime.dylib"},
    ),
}


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in WHEELS:
        print(__doc__, file=sys.stderr)
        return 2
    url, sha256, files = WHEELS[sys.argv[1]]
    files = {**files, **LICENCES}
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    wheel = out / url.rsplit("/", 1)[1]
    print(f"fetching {url}")
    with urllib.request.urlopen(url) as r, open(wheel, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    got = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if got != sha256:
        wheel.unlink()
        print(f"error: {wheel.name} has SHA-256 {got}, expected {sha256}", file=sys.stderr)
        return 1
    with zipfile.ZipFile(wheel) as z:
        names = set(z.namelist())
        missing = [m for m in files if m not in names]
        if missing:
            listed = "\n  ".join(sorted(n for n in names if not n.endswith(".py")))
            print(f"error: not in {wheel.name}: {missing}\nwheel holds:\n  {listed}", file=sys.stderr)
            return 1
        for member, name in files.items():
            (out / name).write_bytes(z.read(member))
            print(f"  {name}")
    wheel.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
