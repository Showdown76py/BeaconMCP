"""Check both artifacts against the tracked checkout without extracting either."""

from __future__ import annotations

import argparse
import subprocess
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify_names(label: str, names: list[str], expected: set[str]) -> None:
    actual = set(names)
    missing = expected - actual
    unexpected = actual - expected
    if missing or unexpected or len(actual) != len(names):
        raise SystemExit(
            f"{label} failed. Missing {sorted(missing)}, unexpected {sorted(unexpected)}, "
            f"{len(names) - len(actual)} duplicate entries."
        )


def verify_file(name: str, data: bytes) -> None:
    source = ROOT / name
    if source.is_symlink() or source.read_bytes() != data:
        raise SystemExit(f"Archive content differs from the checkout for {name}.")


def check(directory: Path) -> None:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    base = f"beaconmcp-{version}"
    files = set(subprocess.check_output(
        ["git", "ls-files", "-z"], cwd=ROOT, text=True,
    ).rstrip("\0").split("\0"))
    if not files or "LICENSE" not in files:
        raise SystemExit("Run in a tracked project checkout.")
    with tarfile.open(directory / f"{base}.tar.gz") as source:
        expected = {f"{base}/{name}" for name in files | {"PKG-INFO"}}
        verify_names("sdist", source.getnames(), expected)
        for member in source:
            if not member.isfile():
                raise SystemExit(f"Unexpected archive member {member.name}.")
            name = member.name.removeprefix(base + "/")
            if name != "PKG-INFO":
                with source.extractfile(member) as content:
                    verify_file(name, content.read())

    with zipfile.ZipFile(directory / f"{base}-py3-none-any.whl") as wheel:
        package = {name[4:] for name in files if name.startswith("src/")}
        metadata = {"METADATA", "WHEEL", "entry_points.txt", "RECORD", "licenses/LICENSE"}
        expected = package | {f"{base}.dist-info/{name}" for name in metadata}
        verify_names("wheel", wheel.namelist(), expected)
        for name in package:
            verify_file(f"src/{name}", wheel.read(name))
        verify_file("LICENSE", wheel.read(f"{base}.dist-info/licenses/LICENSE"))
    print(f"Verified {len(files)} source files, {len(package)} package files and the license.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=ROOT / "dist")
    check(parser.parse_args().directory)
