#!/usr/bin/env python3
"""Extract unmodified ML-DSA-65 keyGen and external pure sigVer ACVP cases."""
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ROOT = Path(__file__).resolve().parent.parent / "fixtures/httpsig/acvp"
ROOT.mkdir(parents=True, exist_ok=True)
for mode in ("keyGen", "sigVer"):
    url = (f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/"
           f"gen-val/json-files/ML-DSA-{mode}-FIPS204/internalProjection.json")
    with urlopen(url) as response:
        raw = response.read()
    source = json.loads(raw)
    groups = [g for g in source["testGroups"] if g["parameterSet"] == "ML-DSA-65"
              and (mode == "keyGen" or (g["signatureInterface"] == "external"
                   and g["preHash"] == "pure"))]
    # Public test seeds/expanded keys are not production secrets. Keep all fields
    # of each selected group so the selection is auditable against the source.
    output = {"source": url, "sourceSha256": hashlib.sha256(raw).hexdigest(),
              "testGroups": groups}
    (ROOT / f"{mode}.json").write_text(json.dumps(output, indent=2) + "\n")
