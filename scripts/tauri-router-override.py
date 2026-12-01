"""Write the Tauri config override that adds the Belay Router to an installer.

Run from desktop/src-tauri after the router, belay-1 and ONNX Runtime are
staged in models-staging/ (see .github/workflows/release-desktop.yml):

    models-staging/belay-1/*    -> models/belay-1/*  (model + runtime library)
    models-staging/belay-ocr/*  -> models/belay-ocr/*  (OCR models)
    models-staging/licenses/*   -> LICENSES/*
    --resource SRC=DST          -> any other resource (e.g. the Windows
                                   router program and DirectML.dll)
    --external-bin PATH         -> another sidecar program next to `belay`
                                   (binaries/belay-router on Linux and macOS)

Tauri puts resources next to the program on Windows, in /usr/lib/Belay on
Linux and in Contents/Resources on macOS, which are the folders the router
searches (belay_classifier::install_dirs). The override keeps the resources
already in tauri.conf.json, turns beforeBuildCommand off (CI builds the
frontend and sidecars itself) and skips the updater artifacts.

    python -I ../../scripts/tauri-router-override.py [--resource SRC=DST]...
        [--external-bin PATH]... > ci-override.json
"""

import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--resource", action="append", default=[], metavar="SRC=DST")
    ap.add_argument("--external-bin", action="append", default=[], metavar="PATH")
    args = ap.parse_args()

    conf = json.loads(Path("tauri.conf.json").read_text(encoding="utf-8"))
    res = dict(conf["bundle"]["resources"])
    for pair in args.resource:
        src, _, dst = pair.partition("=")
        if not dst or not Path(src).is_file():
            print(f"error: bad --resource {pair!r} (missing file or '=DST')", file=sys.stderr)
            return 1
        res[src] = dst
    stage = Path("models-staging")
    for sub, dst in (("belay-1", "models/belay-1"), ("belay-ocr", "models/belay-ocr"), ("licenses", "LICENSES")):
        d = stage / sub
        if d.is_dir():
            for f in sorted(d.iterdir()):
                res[f"models-staging/{sub}/{f.name}"] = f"{dst}/{f.name}"

    bundle = {"createUpdaterArtifacts": False, "resources": res}
    if args.external_bin:
        # A JSON merge patch replaces arrays, so restate the existing sidecars.
        bundle["externalBin"] = conf["bundle"]["externalBin"] + args.external_bin
    cfg = {"build": {"beforeBuildCommand": ""}, "bundle": bundle}
    json.dump(cfg, sys.stdout, indent=1)
    print(json.dumps(res, indent=1), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
