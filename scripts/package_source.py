"""Source ZIP with byte-for-byte integrity manifest; no binary/installability claims."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
EXCLUDE = {".git", ".build", "build", "DerivedData", "__pycache__", "node_modules", "xcuserdata"}


def package(target):
    target = target.resolve()
    if ROOT == target or ROOT in target.parents: raise ValueError("Write ZIP outside the source directory")
    files = sorted(p for p in ROOT.rglob("*") if p.is_file() and not EXCLUDE.intersection(p.relative_to(ROOT).parts)
                   and p.name != "Signing.xcconfig")
    hashes = {}
    for path in files:
        if path.suffix in [".p12", ".key", ".mobileprovision", ".provisionprofile", ".mobileconfig"]: raise ValueError("Signing secret or generated personal profile in source tree")
        hashes[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, "ClaudeNetworkGuard-macos/" + path.relative_to(ROOT).as_posix())
        archive.writestr("ClaudeNetworkGuard-macos/SOURCE-SHA256.json", json.dumps(hashes, indent=2) + "\n")
    with zipfile.ZipFile(target) as archive:
        for name, expected in hashes.items():
            actual = hashlib.sha256(archive.read("ClaudeNetworkGuard-macos/" + name)).hexdigest()
            if actual != expected: raise ValueError("ZIP integrity check failed")
    print(json.dumps({"file": str(target), "sourceFiles": len(files), "manifestEntriesVerified": len(hashes),
                      "bytes": target.stat().st_size, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2: sys.exit("usage: package_source.py path/to/source.zip")
    package(Path(sys.argv[1]))
