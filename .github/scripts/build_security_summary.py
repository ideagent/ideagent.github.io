"""Build assets/security_summary.json from Docker Scout output.

Inputs per image (slug from .github/scout-images.json):
  <sarif-dir>/<slug>.sarif.json    docker scout cves --format sarif
  <meta-dir>/<slug>.inspect.json   docker buildx imagetools inspect --format '{{json .}}'
  <meta-dir>/<slug>.spdx.json      docker scout sbom --format spdx

The summary is what security.html renders in the supply-chain table.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "unspecified"]


def warn(message):
    # GitHub Actions annotation: visible in the run summary, does not fail the job.
    print(f"::warning::{message}")


def parse_purl(purl):
    """'pkg:apk/wolfi/expat@2.10.0-r1?os_name=wolfi' -> ('expat', '2.10.0-r1')."""
    path = purl.split("?", 1)[0].split("#", 1)[0]
    name_part, _, version = path.rpartition("@")
    if not name_part:
        return path.rsplit("/", 1)[-1], ""
    return name_part.rsplit("/", 1)[-1], version


def read_cves(sarif_path):
    sarif = json.loads(sarif_path.read_text())
    cves = []
    for run in sarif["runs"]:
        for rule in run["tool"]["driver"].get("rules", []):
            props = rule.get("properties", {})
            severity = props.get("cvssV3_severity", "").lower()
            if severity not in SEVERITIES:
                severity = "unspecified"
            score = props.get("security-severity")
            packages = sorted({"{}@{}".format(*parse_purl(p)) for p in props.get("purls", [])})
            cves.append({
                "id": rule["id"],
                "severity": severity,
                "score": float(score) if score else None,
                "packages": packages,
                "affected": props.get("affected_version"),
                "fixed": props.get("fixed_version"),
                "url": rule.get("helpUri"),
            })
    order = {s: i for i, s in enumerate(SEVERITIES)}
    cves.sort(key=lambda c: (order[c["severity"]], -(c["score"] or 0), c["id"]))
    return cves


def read_image_meta(inspect_path, slug):
    """Digest and build date from `docker buildx imagetools inspect`."""
    if not inspect_path.exists():
        warn(f"{slug}: no imagetools inspect output, digest/created unknown")
        return None, None
    data = json.loads(inspect_path.read_text())
    digest = (data.get("manifest") or {}).get("digest")
    image = data.get("image") or {}
    # Single-platform images return one config; multi-platform images return
    # a map of platform -> config. Use the newest build date in both cases.
    configs = [image] if "created" in image else list(image.values())
    created = max((c["created"] for c in configs if isinstance(c, dict) and c.get("created")), default=None)
    if not digest:
        warn(f"{slug}: digest not found in imagetools inspect output")
    if not created:
        warn(f"{slug}: created date not found in imagetools inspect output")
    return digest, created


def read_package_count(spdx_path, slug):
    if not spdx_path.exists():
        warn(f"{slug}: no SPDX SBOM, package count unknown")
        return None
    packages = json.loads(spdx_path.read_text()).get("packages")
    if packages is None:
        warn(f"{slug}: SPDX SBOM has no 'packages' list")
        return None
    return len(packages)


def build_image(entry, sarif_dir, meta_dir):
    slug = entry["slug"]
    cves = read_cves(sarif_dir / f"{slug}.sarif.json")
    digest, created = read_image_meta(meta_dir / f"{slug}.inspect.json", slug)
    counts = {s: 0 for s in SEVERITIES}
    for cve in cves:
        counts[cve["severity"]] += 1
    return {
        "slug": slug,
        "name": entry["name"],
        "ref": entry["ref"],
        "tag": entry["ref"].rsplit(":", 1)[-1],
        "digest": digest,
        "created": created,
        "packages": read_package_count(meta_dir / f"{slug}.spdx.json", slug),
        "counts": counts,
        "fixable": sum(1 for c in cves if c["fixed"]),
        "report": f"assets/scout/{slug}.sarif.json",
        "cves": cves,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--sarif-dir", type=Path, required=True)
    parser.add_argument("--meta-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    entries = json.loads(args.config.read_text())
    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "images": [build_image(e, args.sarif_dir, args.meta_dir) for e in entries],
    }
    args.output.write_text(json.dumps(summary, indent=2) + "\n")
    for image in summary["images"]:
        print(image["name"], image["counts"])


if __name__ == "__main__":
    main()
