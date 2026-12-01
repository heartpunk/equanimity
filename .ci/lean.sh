#!/usr/bin/env bash
set -euo pipefail
python3 - <<'PY'
import json

with open("flake.lock") as flake, open("lake-manifest.json") as lake:
    nix_revision = json.load(flake)["nodes"]["ayxg"]["locked"]["rev"]
    lake_revision = next(p["rev"] for p in json.load(lake)["packages"] if p["name"] == "ayxg")
if nix_revision != lake_revision:
    raise SystemExit("AYXG revisions differ between flake.lock and lake-manifest.json")
PY
lake exe cache get
lake build EquanimityDesign
lake env lean -DwarningAsError=true tests/ProofAudit.lean
git diff --exit-code -- lake-manifest.json
