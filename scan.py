"""Scans pinned Python packages for known vulnerabilities using the PyPI JSON API."""
import json
import urllib.request


def fetch(path):
    req = urllib.request.Request(
        f"https://pypi.org/pypi/{path}/json",
        headers={"User-Agent": "dependency-vuln-scanner"},
    )
    with urllib.request.urlopen(req, timeout=20) as res:
        return json.load(res)


def vuln_id(vuln):
    cves = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
    return cves[0] if cves else vuln["id"]


def scan(line):
    name, _, version = (part.strip() for part in line.partition("=="))
    if not version:
        return f"| {name} | - | - | - | Error: use name==version |", []
    try:
        latest = fetch(name)["info"]["version"]
        vulns = fetch(f"{name}/{version}").get("vulnerabilities", [])
    except (OSError, ValueError) as err:
        return f"| {name} | {version} | - | - | Error: {type(err).__name__} |", []
    found = {}
    for vuln in vulns:
        if not vuln.get("withdrawn"):
            fixed = ", ".join(vuln.get("fixed_in") or []) or "No fix listed"
            found.setdefault(vuln_id(vuln), fixed)
    status = "❌ Vulnerable" if found else "✅ No known issues"
    row = f"| {name} | {version} | {latest} | {len(found)} | {status} |"
    return row, [f"| {name} | {cve} | {fix} |" for cve, fix in sorted(found.items())]


def main():
    with open("packages.txt", encoding="utf-8") as f:
        lines = [s.strip() for s in f if s.strip() and not s.startswith("#")]
    results = [scan(line) for line in lines]
    report = [
        "# Dependency Vulnerability Report",
        "",
        "| Package | Version | Latest | Vulnerabilities | Status |",
        "|---|---|---|---|---|",
        *[row for row, _ in results],
        "",
        "## Details",
        "",
        "| Package | ID | Fixed in |",
        "|---|---|---|",
        *[detail for _, details in results for detail in details],
    ]
    with open("REPORT.md", "w", encoding="utf-8") as f:
        f.write("\n".join(report) + "\n")


if __name__ == "__main__":
    main()
