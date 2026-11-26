# Release evidence

Verify this source revision with the native Go verifier and the Ubuntu [container workflow](../.github/workflows/ci.yml). The workflow names the exact checked-out commit in its build log and runtime report. A pull-request workflow can test a synthetic merge commit. Compare that tree to the submitted source before using its results as evidence for a candidate.

| Evidence | Record |
| --- | --- |
| Application and contract tests | `go-test.jsonl` records each Go test and its outcome. |
| Docker, Compose, Linux configuration and runtime controls | `runtime/runtime.json` records Docker and Buildx versions, the Compose configuration checks, PID 1 inspection, cgroup v2 limits, health transitions and cleanup results. `runtime/commands.log` records the actual commands. |
| Runtime image comparison | The runtime JSON includes both clean build IDs and layer hashes and their file inventories. It also records the baseline image size, shared executable checksum and HTTP equivalence. |
| Vulnerability scan | `runtime/scan/scan.json` provides the raw Trivy report. The adjacent summaries identify the image, scanner, vulnerability database update time and applicable severity counts or scan failure. |
| Source ZIP | The source-candidate workflow artifact stores the exact-commit ZIP and `SHA256SUMS.txt`. |

The source ZIP contains an explicit reviewed set of files. Normalized ZIP entry timestamps and stored entries keep the archive deterministic for one Git commit. Each entry is checked against its Git blob and the ZIP comment records the commit. Verify from a Git checkout containing the exact commit rather than from the extracted ZIP alone.

```bash
python3 -B scripts/release_source.py build "$COMMIT"
python3 -B scripts/release_source.py verify "$COMMIT"
```

The package command prints the number of verified files and SHA-256. The public [workflow runs](https://github.com/soroushneyestani/hardened-container-stack-reference/actions/workflows/ci.yml) contain the hosted artifacts. The [v0.1.0 release](https://github.com/soroushneyestani/hardened-container-stack-reference/releases/tag/v0.1.0) records the selected main and tag runs, measured comparison and source package checksum. See the [v0.1.0 release notes](releases/v0.1.0.md) and [verification guide](SECURITY_TESTS.md) for limitations and reproduction steps.
