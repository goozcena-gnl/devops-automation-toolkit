# Changelog

All notable changes are documented here. The format follows Keep a Changelog and the project follows semantic versioning.

## [Unreleased]

## [2.0.0rc1] - 2026-11-13 (unpublished release candidate)

This is a **draft candidate**, not a published release or tag. The major-version proposal reflects explicit, potentially incompatible changes to the public live Kubernetes collection behavior; final SemVer choice requires human review. Python packaging uses `2.0.0rc1` while the planned annotated tag, only after approval, is `v2.0.0-rc.1`.

### Breaking changes / security

- Kubernetes Triage no longer collects cluster-scoped Nodes by default. Set `tools.kube-triage.allow_cluster_scope: true` in a reviewed configuration when Node evidence is required; without it, the report records an intentional exclusion and partial evidence (#76).
- Live Kubernetes Upgrade Readiness requires explicit `tools.kube-upgrade-readiness.allow_cluster_scope: true`, with authorized contexts, servers, and cross-namespace RBAC. Without approval, it exits with safety-blocked code `7`. Offline `--snapshot` remains supported (#76).
- An explicit `allowed_contexts: []` denies every context, including the active context selected implicitly. An explicit `allowed_namespaces: []` denies every namespace, including `--all-namespaces`. Both denials exit `7`. Before upgrading, replace empty lists with approved names or omit the key only if policy permits unrestricted selection for that dimension.
- Kubernetes Triage and Rightsize authorize effective context, namespace, API endpoint and response scope before remote requests; Rightsize uses namespaced Pods and PodMetrics list endpoints (#76).

### Fixed

- Secret Sentinel reports incomplete working-tree/Git-history evidence explicitly and preserves exit `5` for partial or failed collection, unless a finding threshold triggers exit `1` (#74).
- IaC Repository Gate no longer reports validation success on incomplete, malformed or inconsistent Terraform/OpenTofu `validate -json` responses; complete rejection stays a finding rather than an incomplete validation (#74, #75).

### Changed

- Updated Plumber to v0.7.23 (#73) and refreshed pinned development dependencies in #64, #65, #66, #67 and #68. The library runtime dependency ranges remain unchanged.
- Added synthetic, fake-kubectl, contract and regression evidence for the new collection states and Kubernetes read policies. The existing report schema version remains `1.0`; consumers must still handle additional metadata, partial reports and safety-blocked exits.

### Validation boundary

- GitHub Actions CI, Security and Plumber passed on source base SHA `f3033bb99645480cddb17d373bfe4fea4fee2952`; the non-publishing Release Preflight run `43430767700` passed on that base. The candidate itself requires **new** checks and an exact-head preflight. No live cloud/Kubernetes-provider validation, new tag, GitHub Release, or publication is claimed. See [migration](docs/migration-v2.md).


## [1.0.2] - 2026-11-06

Maintenance release consolidating the security, packaging, quality and dependency changes documented below. Source version 1.0.2 does not by itself imply that a GitHub Release or distribution has been published; publication is tracked separately by the approved tag, release assets and their checksums.

### Security

- Extended B02 v2.3 residual masking and synthetic regression coverage for Authorization/Proxy-Authorization headers with LF/CRLF continuations, quoted and shell-concatenated fragments, provider-prefixed sensitive fields, URL userinfo, and credentials cut by log windows. Tested cases preserve benign diagnostics, JSON structure, log lines, and evidence locations; this does not establish universal redaction or live-provider coverage (#70).
- The shared redactor now masks credentials in structured evidence: quoted, escaped, and Unicode-escaped JSON keys; complete quoted, scalar, object, and array values; private-key blocks inside JSON strings and arrays; and URL userinfo without a password. CI Evidence Collector sanitizes CI metadata, log file names, the `--logs-dir` report target, report copies, and every bundle ZIP member before serialization, with collision-safe sanitized log identities (#57).
- The CLI no longer echoes credential-bearing `--output` or `--bundle` paths unredacted (#57).
- Updated the locked development toolchain for published advisories: uv 0.13.4 (GHSA-hq85-5cpj-mr62) and certifi 2026.10.19 (GHSA-6q48-6c7w-9gw2) (#50); setuptools 84.1.0 (GHSA-xmj3-9gf7-h52w) and filelock 4.2.1 (GHSA-2g95-wg33-c5x2) (#55).
- Added pinned Plumber CI/CD security scanning, an action/binary version-alignment guard, and job-scoped `security-events: write` for its SARIF upload (#13, #39, #40, #58).
- Documented scoped governance for GitHub Actions Guard release-finding waivers; zero findings remains the default release criterion (#51).

### Fixed

- CI Evidence Collector rejects invalid metadata, log identities, or report data before writing a bundle, exits with the existing invalid-input code `2`, and leaves no partial archive (#57).
- Hosted Windows CI accepts Workstation Doctor's documented partial-evidence exit code `5` without masking other failures (#60).
- GitHub Actions Guard type annotations remain strict-mypy clean across PyYAML stub versions without runtime changes (#12).

### Changed

- Added the read-only Release Preflight workflow for wheel/sdist builds, packaged-schema and clean-install checks, and byte-for-byte source-ZIP reproducibility before publication (#62).
- Added the internal locked toolchain `requirements/dev-constraints.txt`, deterministic drift detection, and grouped coupled Dependabot updates (#15, #32).
- Widened compatible ranges: `rich<16` (runtime), build `setuptools<85`, and development `mypy<3` and `twine<8` (#1, #2, #6, #11).
- Refreshed locked development and CI dependencies, including Pydantic 2.14.1 with pydantic-core 2.50.1, mypy 2.4.0, Ruff 0.17.1, uv 0.13.5, and pinned GitHub Actions updates (#19, #24–#26, #28–#31, #33–#38, #44–#47, #56, #59).
- Added validated GitHub Copilot repository instructions (#41).
- Prepared Python package, native collector, checked-in report example, test, install, and release-process metadata for version 1.0.2 while retaining report schema version `1.0`.

### Validation boundary

- Report schema `1.0`, stable exit codes, the fingerprint algorithm, configuration precedence, and read-only/report-only defaults are unchanged. Redaction coverage uses synthetic credentials and fake-provider fixtures; it is not live-provider validation. Configured redaction-pattern propagation (B03) is not included.

## [1.0.1] - 2026-08-09

### Added

- Fixture-backed report-format evidence and repository social-preview assets, with the existing MIT license surfaced in the README.
- Curated five-tool inspection path and architecture interview walkthrough.

### Changed

- Corrected P0/P1 portfolio maturity and evidence wording without broadening the toolkit's validated scope.
- Aligned current Python package, native collector, checked-in report example, install, and release metadata with version 1.0.1 while retaining report schema version `1.0`.

### Validation boundary

- Tool behavior, stable exit codes, configuration precedence, and read-only/report-only defaults are unchanged; fixture and hosted validation are not presented as live-provider proof.

## [1.0.0] - 2026-07-21

### Added

- Stable CLI, report, finding, configuration, and exit-code contracts for all 20 ranked tools.
- Packaged JSON schemas in the Python wheel.
- Release metadata, documentation-link, catalog, schema-parity, and owner-placeholder contract checks.
- Compatibility matrix, release process, release checklist, and final Phase 7 validation report.
- Reproducible source archive, checksums, wheel, source distribution, and validated tag-build workflow.
- Agent guidance, 20-tool traceability matrix, and one synthetic contract example per tool.
- Hosted actionlint and full-history Gitleaks gates with pinned scanner releases.

### Changed

- Promoted the package from the staged 0.x implementation series to version 1.0.0.
- Split unit/contract coverage from subprocess-heavy integration validation in Makefile, Taskfile, and CI.
- Made the packaged configuration schema the runtime source of truth.
- Updated repository ownership, documentation, catalog wording, and stable-support policy.
- Sanitized checked-in examples and aligned their report metadata with version 1.0.0.

### Fixed

- Added strict validation for Phase 6 tool configuration keys.
- Removed generated `egg-info` metadata from release source archives.
- Corrected stale phase-specific architecture and project-status documentation.
- Repaired the malformed historical changelog structure.
- Made the deterministic source-archive builder independent of an installed package.
- Made the packaged report schema directly usable for offline validation without remote reference resolution.
- Aligned Bash and PowerShell collector report versions with the v1.0.0 package.
- Made Workstation Doctor tolerate inaccessible PATH entries and null-padded WSL output as partial evidence.
- Corrected Windows fake-CLI integration behavior and explicit Linux-only test skipping.
- Resolved ShellCheck export warnings and excluded generated diagnostic reports from source archives.
- Made external command decoding resilient to non-UTF-8 bytes on Windows.
- Applied configured directory exclusions consistently to Git-history secret scans.
- Made source ZIP file permissions derive from canonical Git modes on every host platform.

## [0.6.0] - 2026-07-21

### Added

- Azure and AWS IAM exposure auditing.
- Multi-cloud waste inventory.
- Azure and AWS budget governance.
- Refresh-only Terraform/OpenTofu drift analysis.
- Kubernetes upgrade-readiness analysis.

## [0.5.0] - 2026-07-21

### Added

- Container Image Gate.
- CI Evidence Collector.
- Prometheus Auditor.
- SLO and Error-Budget Calculator.
- Kubernetes Rightsizing Auditor.

## [0.4.0] - 2026-07-21

### Added

- Terraform Plan Risk Analyzer.
- Expanded Linux Incident Snapshot.
- GitHub Repository Baseline.
- Kubeconfig Hygiene.
- TLS Auditor.

## [0.3.0] - 2026-07-21

### Added

- Secret Sentinel.
- Workstation Doctor.
- IaC Repository Gate.
- GitHub Actions Guard.
- Kubernetes Triage.

## [0.2.0] - 2026-07-21

### Added

- Repository foundation and installable Python package.
- Shared finding, reporting, redaction, subprocess, safety, configuration, and policy libraries.
- JSON schemas and console, JSON, Markdown, and SARIF reporters.
- Unit, contract, CI, security, integration, release, and documentation foundations.
