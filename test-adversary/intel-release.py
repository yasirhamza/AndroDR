#!/usr/bin/env python3
"""Builds the rules-repo tree a debug build is served in a signed-release scenario (#238).

Usage: intel-release.py <variant> <rules-root> <out-dir>

<rules-root> is the pinned android-sigma-rules submodule: its release.json is the release the app
was built against (BuildConfig.MIN_RELEASE_VERSION), so a tree copied from it verifies on the
device. Each variant changes that copy in one way and nothing else. Nothing here signs anything:
every signature is one the owner made.

  baseline  the pinned release as is; loads normally
  unsigned  release.json.sig removed           -> release_unreachable (an outage, not an alarm)
  tampered  one byte of release.json changed   -> signature_invalid
  rollback  release.json + .sig of the rules repo's first signed release (ed930cc), a valid
            signature on a version below the build floor -> rollback_refused
  mismatch  rules.sha256 differs from the hash the signed index names -> release_mismatch
            (ioc-data.sha256 untouched, so only the sigma_rules feed refuses)

run.sh serves the tree on the device's loopback (adb reverse) and points the debug build at it.
test_intel_release.py pins each variant's one change.
"""

import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROLLBACK_DIR = HERE / "fixtures" / "intel" / "rollback"
VARIANTS = ("baseline", "unsigned", "tampered", "rollback", "mismatch")
INDEX = "release.json"
SIG = "release.json.sig"
RULES_MANIFEST = "rules.sha256"
MISMATCH_LINE = b"# adversary harness: this manifest differs from the one the signed release names\n"
_VERSION_LAST_DIGIT = re.compile(rb'"version"\s*:\s*\d*(\d)')


def tamper(index: bytes) -> bytes:
    """One byte changed: the last digit of the version. The JSON stays well formed, so only the
    signature can refuse it."""
    m = _VERSION_LAST_DIGIT.search(index)
    if m is None:
        raise ValueError("release.json has no integer version to tamper with")
    pos = m.start(1)
    digit = index[pos] - ord("0")
    return index[:pos] + bytes([ord("0") + (digit + 1) % 10]) + index[pos + 1:]


def build(variant: str, rules_root: Path, out: Path) -> None:
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}; expected one of {', '.join(VARIANTS)}")
    for name in (INDEX, SIG, RULES_MANIFEST):
        if not (rules_root / name).is_file():
            raise FileNotFoundError(f"{rules_root / name} missing: is the rules submodule checked out?")
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(rules_root, out, ignore=shutil.ignore_patterns(".git"))
    if variant == "unsigned":
        (out / SIG).unlink()
    elif variant == "tampered":
        (out / INDEX).write_bytes(tamper((out / INDEX).read_bytes()))
    elif variant == "rollback":
        for name in (INDEX, SIG):
            shutil.copyfile(ROLLBACK_DIR / name, out / name)
    elif variant == "mismatch":
        manifest = out / RULES_MANIFEST
        manifest.write_bytes(manifest.read_bytes() + MISMATCH_LINE)


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        build(argv[1], Path(argv[2]), Path(argv[3]))
    except (ValueError, OSError) as e:
        print(f"intel-release.py: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
