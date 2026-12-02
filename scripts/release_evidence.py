"""Build and check a CycloneDX inventory of the exact release wheel bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
from email.parser import BytesParser
from pathlib import Path
from zipfile import ZipFile


SBOM_NAME = "receiptd-wheel.cdx.json"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def one_artifact(dist: Path, pattern: str) -> Path:
    matches = sorted(dist.glob(pattern))
    if len(matches) != 1:
        raise ValueError(f"expected one {pattern} in {dist}, found {len(matches)}")
    return matches[0]


def wheel_inventory(wheel: Path) -> tuple[str, str, dict[str, str]]:
    with ZipFile(wheel) as archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir()]
        names = [entry.filename for entry in entries]
        if len(names) != len(set(names)):
            raise ValueError("wheel contains duplicate member names")
        metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise ValueError("wheel must contain exactly one distribution METADATA")
        metadata = BytesParser().parsebytes(archive.read(metadata_names[0]))
        name = metadata.get("Name")
        version = metadata.get("Version")
        if not name or not version:
            raise ValueError("wheel METADATA lacks package name or version")
        files = {entry.filename: sha256(archive.read(entry)) for entry in entries}
    return name, version, files


def expected_bom(wheel: Path) -> dict:
    name, version, files = wheel_inventory(wheel)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "library",
                "name": name,
                "version": version,
                "description": "File inventory of the release wheel; external dependencies are not included.",
                "hashes": [{"alg": "SHA-256", "content": sha256(wheel.read_bytes())}],
            },
            "lifecycles": [{"phase": "build"}],
        },
        "components": [
            {
                "type": "file",
                "name": path,
                "bom-ref": f"wheel-file:{path}",
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }
            for path, digest in sorted(files.items())
        ],
    }


def create(dist: Path) -> None:
    wheel = one_artifact(dist, "*.whl")
    sdist = one_artifact(dist, "*.tar.gz")
    sbom = dist / SBOM_NAME
    sbom.write_text(json.dumps(expected_bom(wheel), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    artifacts = sorted((wheel, sdist, sbom), key=lambda path: path.name)
    (dist / "SHA256SUMS").write_text(
        "".join(f"{sha256(path.read_bytes())}  {path.name}\n" for path in artifacts),
        encoding="ascii",
    )
    print(f"wrote SHA256SUMS and {SBOM_NAME}")


def verify(dist: Path) -> None:
    wheel = one_artifact(dist, "*.whl")
    actual = json.loads((dist / SBOM_NAME).read_text(encoding="utf-8"))
    if actual != expected_bom(wheel):
        raise ValueError("SBOM file names, hashes, or wheel metadata differ from wheel contents")
    print(f"SBOM matches {len(actual['components'])} wheel files")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify"))
    parser.add_argument("dist", type=Path)
    args = parser.parse_args()
    if args.command == "create":
        create(args.dist)
    else:
        verify(args.dist)


if __name__ == "__main__":
    main()
