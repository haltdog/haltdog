"""Print the FILES table of packages/npm/lib/uv.js for a uv version: python scripts/pin_uv.py 0.13.17"""

import json
import sys
import urllib.request

WHEELS = {"darwin-arm64": "macosx_11_0_arm64", "darwin-x64": "macosx_10_12_x86_64",
          "linux-x64": "musllinux_1_1_x86_64", "linux-arm64": "musllinux_1_1_aarch64",
          "win32-x64": "win_amd64", "win32-arm64": "win_arm64"}

if __name__ == "__main__":
    with urllib.request.urlopen(f"https://pypi.org/pypi/uv/{sys.argv[1]}/json", timeout=30) as r:
        files = json.load(r)["urls"]
    for platform, tag in WHEELS.items():
        (f,) = [f for f in files if f["filename"].endswith(f"{tag}.whl")]
        print(f'  "{platform}": ["{f["url"].removeprefix("https://files.pythonhosted.org/packages/")}",\n'
              f'    "{f["digests"]["sha256"]}"],')
