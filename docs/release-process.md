# Release process

## Preconditions

- The version in `pyproject.toml` and `src/devops_toolkit/version.py` matches.
- `CHANGELOG.md` contains a dated entry for the release.
- The generated catalog is current.
- `requirements/dev-constraints.txt` matches `pyproject.toml`.
- Configuration examples, JSON schemas, reports, and documentation links validate.
- Unit/contract and isolated integration tests pass.
- Ruff, mypy, Bandit, native syntax checks, and repository self-audits pass.
- `pip-audit` completes in CI with network access to its vulnerability service.
- The wheel and source distribution pass `twine check`.
- Gitleaks, actionlint, ShellCheck, and pinned PSScriptAnalyzer checks pass in hosted CI.
- Two independently generated complete-source ZIPs are byte-identical.

## Local release candidate

```bash
export PIP_CONSTRAINT="$PWD/requirements/dev-constraints.txt"
python -m pip install -e '.[dev]'
make lock-check
make validate
make build
python -m twine check dist/*
python tools/build_release.py
sha256sum dist/* > dist/SHA256SUMS.txt
```

Install the wheel in a fresh environment and run at least:

```bash
devops-toolkit version
devops-toolkit health --json
devops-toolkit validate-config --config configs/examples/toolkit.example.yaml
devops-toolkit render-sample --format json --output sample.json
```

The pre-release is built as PEP 440 `2.0.0rc1` (wheel/sdist filenames); the future human-facing tag is `v2.0.0-rc.1`. Do not retag the already published `v1.0.2` release. A green packaging preflight is not publication approval. The Draft PR must remain unmerged until a human approves the version choice and the Kubernetes migration impact.

## Tag and GitHub release

1. Commit the release changes.
2. **Only after human approval and merge**, create the annotated `v2.0.0-rc.1` prerelease tag at the exact reviewed release commit. Python package version is `2.0.0rc1`; the release checker requires the exact tag `v2.0.0-rc.1` for this version and rejects alternative spellings.
3. Push the tag.
4. The release workflow validates, builds, checks, and hashes the distributions and complete source archive.
5. Download the validated `release-assets` artifact from the tag workflow run.
6. Create a draft GitHub Release, select **Set as a pre-release**, and leave **Set as the latest release** unchecked. Attach every validated asset, verify the checksums, and generate release notes. Keep the draft until checks pass and publication is explicitly approved. Publish only as a pre-release so the stable release remains Latest.
7. Review the published checksums and install the attached wheel in a fresh environment.

The release must remain a draft until the release-commit checks pass. Do not create or push the `v2.0.0-rc.1` tag while preparing the candidate PR or merely to populate a draft release; tag creation is the explicit promotion gate after CI approval.

The annotated `v1.0.0` tag and its unpublished GitHub draft are immutable historical release records that predate the corrected portfolio wording. Do not edit, publish, retag, recreate, or attach assets to that draft. Version 1.0.1 is the first publishable successor.

The workflow does not publish to PyPI by default. PyPI publication should be introduced separately with trusted publishing and an explicit protected environment.

## Maintaining the locked internal toolchain

The package continues to publish compatible dependency ranges for library consumers. Reproducible CI, development, and release validation instead use `requirements/dev-constraints.txt` as an internal lock applied through `PIP_CONSTRAINT`.

When dependency ranges change, regenerate the universal lock with `make lock`, review the diff, and commit the updated `requirements/dev-constraints.txt` alongside the manifest change. Generation performs a fresh resolution and may refresh compatible versions. `make lock-check` and the Python workflows use `tools/check_dev_constraints.py check` to resolve the current manifest under the committed pins and compare the resulting graph with the lock without changing it. New compatible upstream releases alone do not cause drift.

## Post-release

- Confirm the GitHub Release assets and checksums.
- Verify the release tag is protected.
- Open the next `Unreleased` section.
- Record provider-specific compatibility issues without overstating untested environments.
