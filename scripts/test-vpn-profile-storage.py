#!/usr/bin/env python3
"""CI-only Android Keystore/AtomicFile regression tests, with synthetic VPN profiles."""
import glob
import os
from pathlib import Path
import re
import subprocess

if os.environ.get("GITHUB_ACTIONS") != "true":
    raise SystemExit("CI emulator fixture only")
devices=subprocess.check_output(["adb","devices"],text=True)
serials=[line.split()[0] for line in devices.splitlines()[1:] if line.endswith("\tdevice") and line.startswith("emulator-")]
if len(serials)!=1:
    raise SystemExit("Expected one CI emulator")
adb=["adb","-s",serials[0]]
for pattern in ("apk/*.apk","apk-tests/*.apk"):
    files=glob.glob(pattern)
    if len(files)!=1:raise SystemExit("Expected one APK: "+pattern)
    subprocess.run(adb+["install","-r","-t",files[0]],check=True,capture_output=True,timeout=90)
result=subprocess.run(adb+["shell","am","instrument","-w","-r","-e","class",
    "app.abysscore.vpn.VpnProfileStorageTest,app.abysscore.vpn.ManagedVpnStorageTest",
    "app.abysscore.vpn.test/androidx.test.runner.AndroidJUnitRunner"],capture_output=True,text=True,timeout=180)
output=result.stdout+"\n"+result.stderr
Path("ui-previews").mkdir(exist_ok=True)
Path("ui-previews/vpn-import-tests.txt").write_text(output,encoding="utf-8")
if result.returncode or not re.search(r"\bOK \(7 tests\)",output):
    print(output[-12000:])
    raise SystemExit("VPN import storage instrumentation failed")
print("VPN_IMPORT_ANDROID_KEYSTORE_OK: 7 tests, synthetic keys, no tunnel or VPS mutation")
