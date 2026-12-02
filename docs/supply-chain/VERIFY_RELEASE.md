# Check release evidence

The `release.yml` workflow runs when a GitHub release is published. It builds its own sdist and wheel from the release tag, writes `SHA256SUMS` and a CycloneDX 1.6 inventory of every file in that wheel, and requests GitHub build-provenance attestations for the files in `dist/`. The evidence is uploaded as the `release-evidence` workflow artifact. The separate `publish.yml` workflow builds and uploads to PyPI; do not assume its wheel has the same bytes. Compare SHA-256 digests before applying this evidence to a PyPI download.

From a checkout of the release tag, find the release-evidence run and download its artifact (replace `RUN_ID` with the run you selected):

```bash
gh run list -R NickAltstein/receiptd --workflow release.yml --event release
gh run download RUN_ID -R NickAltstein/receiptd -n release-evidence -D dist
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

Compare the CycloneDX file components and SHA-256 hashes against the exact members of the wheel, and check the wheel digest in its metadata component:

```bash
python3 scripts/release_evidence.py verify dist
```

The SBOM is a **wheel file inventory**. It does not claim to enumerate resolved external dependencies; `requirements-audit.txt` is the separately pinned Python 3.12 runtime dependency resolution used by CI's `pip-audit` job.

**UNVERIFIED:** No release was published during this session, so the `release: published` workflow, artifact download, and `gh attestation verify` commands have not run against a real release. The PyPI workflow's separately built distributions have not been compared with this workflow's output.
