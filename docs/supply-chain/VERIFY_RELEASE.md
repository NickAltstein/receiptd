# Check release evidence

The `release.yml` workflow runs when a GitHub release is published. It builds one sdist and wheel from the release tag, writes `SHA256SUMS`, creates two CycloneDX 1.6 documents, requests GitHub build-provenance attestations, and attaches the distributions and evidence to the release page. Only after a release-triggered run succeeds does `publish.yml` download its `release-evidence` artifact, check the hashes, stage the same wheel and sdist bytes, and upload those files to PyPI. `publish.yml` does not build a second wheel.

The GitHub release becomes public before the PyPI upload. Its PyPI link can be unavailable until the evidence workflow and publisher finish; if evidence fails, PyPI publication does not start. Rerunning the evidence workflow replaces release assets with the newly checked build. If that version is already on PyPI, a different wheel or sdist digest stops replacement.

If no evidence run exists for an already published release, dispatch one with its existing tag:

```bash
gh workflow run release.yml -f tag=v1.3.0
```

This rebuilds from the tag, attests the artifacts, and attaches them to the release. It does **not** publish to PyPI: `publish.yml` accepts only a successful evidence run whose trigger event is `release`. If PyPI never received the version, the release must be republished to generate a new release event, or the attested artifacts must be published through an authorized manual process. Dispatching evidence alone does not repair a missing PyPI publication.

From a checkout of the release tag, download the release assets (set `TAG` to the release you are checking):

```bash
TAG=v1.3.0
gh release download "$TAG" -R NickAltstein/receiptd -D dist
```

Check the artifact bytes against the checksum file. This command uses GNU `sha256sum` and runs from the downloaded `dist` directory:

```bash
(cd dist && sha256sum -c SHA256SUMS)
```

Check GitHub's build-provenance attestations for the downloaded wheel and sdist. `gh attestation verify` fetches the signed statements from GitHub and matches each artifact's digest:

```bash
gh attestation verify dist/*.whl -R NickAltstein/receiptd
gh attestation verify dist/*.tar.gz -R NickAltstein/receiptd
```

`receiptd-wheel.cdx.json` inventories the exact wheel members. Compare those file components and SHA-256 hashes with the wheel, then check that `receiptd-deps.cdx.json` lists receiptd, third-party packages, and a dependency graph:

```bash
python3 scripts/release_evidence.py verify dist
```

The dependency SBOM describes a clean Python 3.12 environment with the release wheel and the pinned runtime dependencies in `requirements-audit.txt`. It is an installed-environment dependency graph, not a claim that all users resolve the same versions on every supported Python version. The wheel inventory separately binds individual ZIP members to hashes.

After PyPI publication, compare a downloaded wheel with the release asset:

```bash
python3 -m pip download --no-deps --only-binary=:all: --dest pypi "receiptd==${TAG#v}"
cmp pypi/receiptd-*.whl dist/receiptd-*.whl
```

**UNVERIFIED:** No release was published during this session. The release-asset upload, cross-workflow artifact download, PyPI publication, and `gh attestation verify` commands have not run against a real release. The PyPI byte comparison above also awaits that release.
