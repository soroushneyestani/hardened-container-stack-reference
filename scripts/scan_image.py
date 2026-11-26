"""Record a Trivy scan of one local image and enforce the release severity gate."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys


SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
GO_VERSION = "1.27.4"


def command(*arguments: str, timeout: int = 30) -> str:
    # A caller's Trivy options must not weaken coverage or the severity gate.
    environment = {key: value for key, value in os.environ.items() if not key.upper().startswith("TRIVY_")}
    result = subprocess.run(arguments, capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=timeout, check=False, env=environment)
    if result.returncode:
        raise ValueError(f"{Path(arguments[0]).name} exited {result.returncode}: {result.stderr[-4000:].strip()}")
    return result.stdout.strip()


def scan(trivy: str, image: str, output: Path) -> dict:
    metadata = json.loads(command("docker", "image", "inspect", "--format", "{{json .}}", image))
    image_id = metadata.get("Id")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id or ""):
        raise ValueError("Docker returned no exact image ID")
    version = command(trivy, "--version").splitlines()[0]
    cache = output / "cache"
    report = output / "scan.json"
    config = output / "scan-config.yaml"
    ignore = output / "scan-ignore"
    config.write_text("{}\n", encoding="utf-8")
    ignore.write_text("", encoding="utf-8")
    started = datetime.now(timezone.utc).isoformat()
    command(trivy, "--config", str(config), "image", "--image-src", "docker", "--scanners", "vuln",
            "--ignorefile", str(ignore), "--list-all-pkgs",
            "--cache-dir", str(cache), "--format", "json", "--output", str(report),
            "--timeout", "4m", "--no-progress", image, timeout=270)
    data = json.loads(report.read_text(encoding="utf-8"))
    database = json.loads((cache / "db" / "metadata.json").read_text(encoding="utf-8"))
    updated = datetime.fromisoformat(database["UpdatedAt"].replace("Z", "+00:00"))
    if updated.utcoffset() is None or updated.year < 2000:
        raise ValueError("Trivy did not record a valid vulnerability database update time")
    if data.get("Metadata", {}).get("ImageID") != image_id or data.get("ArtifactType") != "container_image":
        raise ValueError("the Trivy report does not identify the requested Docker image")

    standard_library = []
    findings = []
    counts = dict.fromkeys(SEVERITIES, 0)
    for result in data["Results"]:
        for package in result.get("Packages") or []:
            if result["Type"] == "gobinary" and package["Name"] == "stdlib":
                standard_library.append(package["Version"].removeprefix("go").removeprefix("v"))
        for finding in result.get("Vulnerabilities") or []:
            severity = finding["Severity"]
            counts[severity] += 1
            findings.append({
                "id": finding["VulnerabilityID"],
                "target": result["Target"],
                "package": finding["PkgName"],
                "version": finding["InstalledVersion"],
                "fixed_version": finding.get("FixedVersion"),
                "severity": severity,
            })
    if GO_VERSION not in standard_library:
        raise ValueError(f"Trivy did not inventory the Go {GO_VERSION} standard library in the binary")
    return {
        "scanner": version,
        "database": database,
        "started_at": started,
        "image": image,
        "image_id": image_id,
        "repository_digests": metadata.get("RepoDigests") or [],
        "go_stdlib_versions": standard_library,
        "severity_counts": counts,
        "findings": findings,
        "gate_passed": counts["HIGH"] == 0 and counts["CRITICAL"] == 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trivy", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    try:
        summary = scan(args.trivy, args.image, output)
        lines = [
            f"{summary['scanner']} | vulnerability database updated {summary['database']['UpdatedAt']}",
            f"Image {summary['image_id']} | scan started {summary['started_at']}",
            "Counts " + ", ".join(f"{level}={count}" for level, count in summary["severity_counts"].items()),
        ]
        for finding in summary["findings"]:
            fixed = finding["fixed_version"] or "no fixed version reported"
            lines.append(f"{finding['severity']} {finding['id']} {finding['package']} "
                         f"{finding['version']} ({fixed})")
        lines.append("Release severity gate " + ("passed." if summary["gate_passed"] else "failed."))
    except (OSError, ValueError, IndexError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        summary = {"gate_passed": False, "error": str(error)}
        lines = [f"Scan incomplete: {error}"]
    (output / "scan-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (output / "scan-summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if summary["gate_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
