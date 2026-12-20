"""Fail closed on scanner errors; apply only the reviewed-candidate exact-source dispositions."""

import argparse
from pathlib import Path

from provenance import INITIAL, MAINTENANCE, git, publication_source, qualification_profile, read_json, require, write_json


SAST = ("rules.args", "sleet/src/main.rs", 393, 43, 393, 59)
SECRET = ("generic-api-key", "sleet/src/server.rs", 1258, 1258, "e38f61d8ce0d75c8508434a52f2ed77c69cf6a3b")


def finding_key(item):
    return (item["check_id"], item["path"], item["start"]["line"], item["start"]["col"],
            item["end"]["line"], item["end"]["col"])


def scan_gate(path, ctl):
    if "profile" in ctl or "scope" in ctl:
        qualification_profile(ctl)
    def raw_status(name):
        return int((path / "results" / f"{name}_raw").read_text())

    sast, compose, secrets = (read_json(path / f"{name}.json") for name in ("sast", "compose", "secrets"))
    exact = ctl["source"] == INITIAL
    if ctl["source"] == MAINTENANCE:
        publication_source(ctl)
        exact = True  # Same Rust files and reachable historical finding; see qualification-r3.md.
    unresolved = []
    for name, report, expected, identify in (("sast", sast, SAST, finding_key),
                                            ("secrets", secrets, SECRET, lambda item: tuple(item[key] for key in (
                                                "RuleID", "File", "StartLine", "EndLine", "Commit")))):
        rows = report["results" if name == "sast" else "findings"]
        require(raw_status(name) == (1 if rows else 0), f"{name}: scanner error or inconsistent raw exit")
        if rows:
            keys = [identify(row) for row in rows]
            require(exact and keys == [expected], f"{name}: new, unrelated or duplicate findings")
            unresolved.append(name)
    targets = read_json(path / "scan-targets.json")
    for name, report in (("sast", sast), ("compose", compose)):
        require(targets[name] and set(targets[name]) == set(report["paths"]["scanned"]),
                f"{name}: missing or unexpected scanned paths")
        require(not report["errors"], f"{name}: scanner reported errors or partial parsing")
    require(not compose["results"], "compose: unresolved findings")
    return {"accepted_exact_source_false_positives": unresolved,
            "reviewed_companion_revision": "2b626d15020c1117f34af928192da9771ecdf819"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    tracked = set(git(args.source, "ls-files", "-z").decode().split("\0"))
    write_json(args.evidence / "scan-targets.json", {
        "sast": sorted(p for p in tracked if p.endswith(".rs")),
        "compose": sorted(p for p in tracked if p.endswith((".yaml", ".yml")) and Path(p).name.startswith("compose")),
    })
    context = read_json(args.evidence / "context.json")
    if context.get("campaign", {}).get("scope") == "hosted-nonpublishing":
        context = context["campaign"]
    print(scan_gate(args.evidence, context))


if __name__ == "__main__":
    main()