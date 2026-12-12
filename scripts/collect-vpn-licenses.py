#!/usr/bin/env python3
"""Bundle upstream and actually linked Go dependency notices with the clients."""
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
output = Path(sys.argv[1])
source = sys.argv[2]
raw = subprocess.check_output(["go", "list", "-deps", "-json", source], text=True)
decoder = json.JSONDecoder()
modules = {Path(os.environ["GOROOT"]): "Go runtime"}
while raw.strip():
    value, end = decoder.raw_decode(raw.lstrip())
    raw = raw.lstrip()[end:]
    module = value.get("Module", {})
    if module.get("Dir"):
        modules[Path(module["Dir"])] = module.get("Path", "") + " " + module.get("Version", "")
for name in ["amneziawg-android", "amneziawg-apple"]:
    modules[root / "third_party" / name] = name
parts = []
for directory, title in sorted(modules.items(), key=lambda item: item[1]):
    for file in sorted(directory.iterdir()):
        if file.is_file() and file.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
            parts.append(title + " / " + file.name + "\n" + file.read_text(errors="replace"))
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text("\n\n".join(parts))
