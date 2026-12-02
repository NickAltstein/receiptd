"""Build and check a CycloneDX inventory of the exact release wheel bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
from email.parser import BytesParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen
from zipfile import ZipFile


SBOM_NAME = "receiptd-wheel.cdx.json"
DEPENDENCY_SBOM_NAME = "receiptd-deps.cdx.json"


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
    dependency_sbom = dist / DEPENDENCY_SBOM_NAME
    _, version, _ = wheel_inventory(wheel)
    verify_dependency_sbom(dependency_sbom, version)
    sbom = dist / SBOM_NAME
    sbom.write_text(json.dumps(expected_bom(wheel), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    artifacts = sorted((wheel, sdist, sbom, dependency_sbom), key=lambda path: path.name)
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
    _, version, _ = wheel_inventory(wheel)
    verify_dependency_sbom(dist / DEPENDENCY_SBOM_NAME, version)
    print(f"SBOM matches {len(actual['components'])} wheel files")


def verify_dependency_sbom(path: Path, version: str) -> None:
    bom = json.loads(path.read_text(encoding="utf-8"))
    components = bom.get("components")
    dependencies = bom.get("dependencies")
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.6":
        raise ValueError("dependency SBOM is not CycloneDX 1.6")
    if not isinstance(components, list) or not isinstance(dependencies, list):
        raise ValueError("dependency SBOM lacks components or dependency graph")
    observed = {
        str(component.get("name", "")).lower().replace("_", "-"): str(component.get("version", ""))
        for component in components if isinstance(component, dict)
    }
    if observed.get("receiptd") != version:
        raise ValueError("dependency SBOM receiptd version differs from wheel")
    requirements = Path(__file__).resolve().parents[1] / "requirements-audit.txt"
    for line in requirements.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, pinned_version = line.split("==", 1)
        if observed.get(name.lower().replace("_", "-")) != pinned_version:
            raise ValueError(f"dependency SBOM lacks pinned package {name}=={pinned_version}")
    if not any(isinstance(entry, dict) and entry.get("dependsOn") for entry in dependencies):
        raise ValueError("dependency SBOM has an empty dependency graph")


def check_existing_pypi(dist: Path) -> None:
    """Refuse a release-asset replacement that would diverge from published PyPI files."""
    wheel = one_artifact(dist, "*.whl")
    sdist = one_artifact(dist, "*.tar.gz")
    name, version, _ = wheel_inventory(wheel)
    url = f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json"
    request = Request(url, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=15) as response:
            release = json.load(response)
    except HTTPError as exc:
        if exc.code == 404:
            print(f"PyPI {name} {version} is not published yet")
            return
        raise
    published = {
        item["filename"]: item["digests"]["sha256"]
        for item in release.get("urls", [])
    }
    for artifact in (wheel, sdist):
        if published.get(artifact.name) != sha256(artifact.read_bytes()):
            raise ValueError(f"PyPI {artifact.name} differs from this release build")
    print(f"PyPI {name} {version} matches both distribution files")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify", "check-existing-pypi"))
    parser.add_argument("dist", type=Path)
    args = parser.parse_args()
    if args.command == "create":
        create(args.dist)
    elif args.command == "verify":
        verify(args.dist)
    else:
        check_existing_pypi(args.dist)


if __name__ == "__main__":
    main()
