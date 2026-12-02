"""Run after xcodebuild on macOS. An unsigned bundle passing this is still NOT installable."""
import hashlib
from pathlib import Path
import plistlib
import sys

ROOT = Path(__file__).resolve().parents[1]


def validate(app):
    extensions = list((app / "Contents/Library/SystemExtensions").glob("*.systemextension"))
    assert len(extensions) == 1, "Expected one embedded system extension"
    extension = extensions[0]
    expected = hashlib.sha256((ROOT / "Sources/GuardCore/Resources/guard-policy.js").read_bytes()).digest()
    for bundle in [app, extension]:
        with (bundle / "Contents/Info.plist").open("rb") as source:
            info = plistlib.load(source)
        assert "$" not in info["CFBundleIdentifier"], "Unexpanded bundle identifier"
        executable = bundle / "Contents/MacOS" / info["CFBundleExecutable"]
        assert executable.is_file(), f"Executable missing in {bundle.name}"
        policy = bundle / "Contents/Resources/guard-policy.js"
        assert hashlib.sha256(policy.read_bytes()).digest() == expected, "Built policy differs from tested source"
    with (extension / "Contents/Info.plist").open("rb") as source:
        info = plistlib.load(source)
    assert extension.stem == info["CFBundleIdentifier"], "Extension filename must match its bundle identifier"
    assert info["NetworkExtension"]["NEProviderClasses"]["com.apple.networkextension.app-proxy"] == "ClaudeNetworkGuardProxy.TransparentProxy"
    print("PASS: built host and embedded extension, entry point and production policy bytes. Native activation/leak tests NOT RUN.")


if __name__ == "__main__":
    if len(sys.argv) != 2: sys.exit("usage: validate_bundle.py path/to/ClaudeNetworkGuard.app")
    validate(Path(sys.argv[1]))
