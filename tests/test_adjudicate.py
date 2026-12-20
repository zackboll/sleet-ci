"""Exercise the proposal with synthetic metadata and Git objects, without native dispatch."""

import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import adjudicate as a
from hosted import architecture_context
import provenance as p
from security_evidence import scan_gate
from source_history import COVERAGE, METHOD, expected_inventory, git


class AdjudicationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "source"
        self.ev = self.root / "security-evidence"
        self.records = self.root / "records"
        self.repo.mkdir()
        git(self.repo, "init", "-q")
        for name, content in (("sample.rs", b"fn main() {}\n"), ("compose.yml", b"services: {}\n"),
                              ("picture.bin", b"\x00fixture\n"), ("Cargo.lock", b"# fixture\n")):
            (self.repo / name).write_bytes(content)
        git(self.repo, "add", ".")
        git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "synthetic observations")
        identity = p.identity(self.repo)
        self.context = {"campaign": {"source": identity, "profile": "synthetic", "campaign": {
            "companion_repository": p.COMPANION, "ci_commit": "a" * 40, "ci_tree": "b" * 40,
            "run_id": 15, "attempt": 1}}, **architecture_context("amd64")}
        self.inventory = expected_inventory(self.repo, identity)
        self.targets = a.target_inventory(self.repo)
        self.fixture = {"check_id": "fixture-sast-rule", "path": "sample.rs",
                        "start": {"line": 1, "col": 1, "offset": 0}, "end": {"line": 1, "col": 3, "offset": 2}}
        self.evidence("context.json", self.context)
        self.evidence("scan-targets.json", self.targets)
        self.evidence("sast.json", {"errors": [], "paths": {"scanned": ["sample.rs"]}, "results": [self.fixture]})
        self.evidence("compose.json", {"errors": [], "paths": {"scanned": ["compose.yml"]}, "results": []})
        self.evidence("iac.json", {"SchemaVersion": 2, "Results": [{"Target": "Containerfile", "Type": "dockerfile",
                       "reported_findings": 0, "MisconfSummary": {"Successes": 1, "Failures": 0}}]})
        commit = identity["commit"]
        self.evidence("secrets.json", {"findings": [{"RuleID": "fixture-history-rule", "File": "sample.rs",
                                                     "StartLine": 1, "EndLine": 1, "Commit": commit}]})
        edge, = self.inventory["commits"][commit]["patches"]
        self.evidence(COVERAGE, {"method": METHOD, "context": self.context, "observed": [
            {"commit": commit, "from": None, **{k: v for k, v in edge.items() if k != "parent"}}], "scanner": {
                "version": "8.30.0", "exit": 1, "report_sha256": p.digest((self.ev / "secrets.json").read_bytes()),
                "summary": {"commits": [1], "bytes": [edge["added_bytes"]], "finding_totals": [1], "diagnostics": 0}}})
        for name in a.STATUSES:
            self.code(name, int(name in {"sast_raw", "secrets_raw", "scan_gate"}))
        self.observation = self.observe()
        self.executable = "c" * 64
        self.packet = self.review_packet()
        self.trust = {"policy_authorizations": [a.record_hash(self.packet["policy-authorization.json"])],
                      "maintainer_decisions": [a.record_hash(self.packet["maintainer-decision.json"])]}
        self.write_packet(self.packet)

    def code(self, name, code):
        path = self.ev / "results" / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"{code}\n")

    def evidence(self, name, value):
        p.write_json(self.ev / name, value)

    def observe(self):
        return a.observe(self.ev, self.context, self.targets, self.inventory)

    def write_packet(self, packet):
        for name, data in packet.items():
            p.write_json(self.records / name, data)

    def evaluate(self, *, trust=None, executable=None):
        return a.evaluate(self.observe(), self.records, executable or self.executable, self.trust if trust is None else trust)

    def review_packet(self):
        observer = a.record_hash(self.observation)
        reviewer = {"actor": "fixture-reviewer", "reference": "review-1", "rationale": "Synthetic review"}
        maintainer = {"actor": "fixture-maintainer", "reference": "decision-1", "rationale": "Synthetic decision"}
        policy = {"subject": {"policy": a.POLICY, "executable_sha256": self.executable,
                              "scanner_companion": {k: self.context["campaign"]["campaign"][k] for k in
                                                    ("companion_repository", "ci_commit", "ci_tree")}},
                  "technical_review": reviewer | {"outcome": "recommend-approval"},
                  "maintainer_approval": maintainer | {"outcome": "approve-exact-policy"}}
        scope = {"observation_sha256": observer, "binary_patch_records": 1, "archive_candidates": 0}
        receipt = scope | {"procedure": "Inspect known fixture bytes", "results": "No archives in fixture"}
        p.write_json(self.records / "inspection-receipt.json", receipt)
        inspection = scope | {"outcome": "complete-no-new-indicators", "scope": "Synthetic blob inventory",
                              "limitations": "No encoded-payload detection",
                              "receipt_sha256": p.digest((self.records / "inspection-receipt.json").read_bytes())}
        review = reviewer | {"observation_sha256": observer, "inspection_sha256": a.record_hash(inspection),
                             "inspection_outcome": "scope-verified", "findings": {
                                 key: {"outcome": "verified-benign", "rationale": "Benign fixture"}
                                 for key in self.observation["findings"]}}
        decision = maintainer | {"technical_review_sha256": a.record_hash(review),
                                 "policy_authorization_sha256": a.record_hash(policy),
                                 "inspection_outcome": "accept-reviewed-scope", "findings": {
                                     key: {"outcome": "accept-verified-benign", "rationale": "Exact fixture accepted"}
                                     for key in self.observation["findings"]}}
        return {"policy-authorization.json": policy, "technical-review.json": review, "maintainer-decision.json": decision,
                "inspection.json": inspection, "inspection-receipt.json": receipt}

    def test_complete_synthetic_packet_does_not_change_raw_or_qualify(self):
        self.assertEqual(self.evaluate()["status"], "RECORDS_VALIDATED")
        self.assertEqual(self.observe(), self.observation)
        self.assertEqual(self.observation["raw_exits"], {"sast_raw": 1, "secrets_raw": 1, "compose": 0, "iac": 0})
        self.assertEqual(self.observation["gate_exits"]["scan_gate"], 1)
        with self.assertRaisesRegex(ValueError, "new, unrelated or duplicate"):
            scan_gate(self.ev, {"source": self.inventory["source"]})

    def test_repository_trust_is_empty_and_records_cannot_supply_it(self):
        trust = a.trust_registry(Path(__file__).resolve().parents[1])
        self.assertEqual(trust, {"policy_authorizations": [], "maintainer_decisions": []})
        p.write_json(self.records / "adjudication-trust.json", self.trust)
        with self.assertRaisesRegex(ValueError, "policy approval is not trusted"):
            self.evaluate(trust=trust)
        with self.assertRaisesRegex(ValueError, "finding decision is not trusted"):
            self.evaluate(trust=self.trust | {"maintainer_decisions": []})
        with self.assertRaisesRegex(ValueError, "wrong executable policy identity"):
            self.evaluate(executable="d" * 64)

    def test_each_missing_record_blocks(self):
        for name, data in self.packet.items():
            with self.subTest(name=name):
                (self.records / name).unlink()
                with self.assertRaisesRegex(ValueError, "missing or unsafe evidence"):
                    self.evaluate()
                p.write_json(self.records / name, data)

    def test_incomplete_or_unresolved_findings_and_nonindependent_review_block(self):
        policy, review, decision = (self.packet[f"{name}.json"] for name in
                                    ("policy-authorization", "technical-review", "maintainer-decision"))
        key = next(iter(review["findings"]))
        for name, replacement, reason in (
            ("policy-authorization", policy | {"maintainer_approval": policy["technical_review"]}, "independent"),
            ("technical-review", review | {"findings": {}}, "unreviewed"),
            ("technical-review", review | {"findings": review["findings"] | {"unknown": {}}}, "unknown"),
            ("technical-review", review | {"findings": review["findings"] | {key: {"outcome": "confirmed-defect",
                                                                                "rationale": "fixture"}}}, "unresolved"),
            ("maintainer-decision", decision | {"actor": review["actor"]}, "independent"),
            ("maintainer-decision", decision | {"findings": {}}, "missing finding"),
        ):
            with self.subTest(name=name, reason=reason):
                self.write_packet(self.packet | {f"{name}.json": replacement})
                with self.assertRaisesRegex(ValueError, reason):
                    self.evaluate()

    def test_inspection_scope_and_receipt_block_independently_of_scanner_coverage(self):
        name = "inspection.json"
        for changes in ({"binary_patch_records": 0}, {"archive_candidates": 1}, {"outcome": "incomplete"}):
            with self.subTest(changes=changes):
                self.write_packet(self.packet | {name: self.packet[name] | changes})
                with self.assertRaisesRegex(ValueError, "inspection coverage"):
                    self.evaluate()
        self.write_packet(self.packet | {"inspection-receipt.json": self.packet["inspection-receipt.json"] |
                                         {"results": "changed receipt"}})
        with self.assertRaisesRegex(ValueError, "receipt differs"):
            self.evaluate()

    def test_rehashed_or_swapped_evidence_is_not_the_reviewed_observation(self):
        self.evidence("sast.json", p.read_json(self.ev / "sast.json") | {"results": [self.fixture | {
            "check_id": "different-fixture-rule"}]})
        with self.assertRaisesRegex(ValueError, "different observations"):
            self.evaluate()
        for name in ("ci_commit", "ci_tree", "attempt"):
            swapped = copy.deepcopy(self.context)
            swapped["campaign"]["campaign"][name] = 2 if name == "attempt" else "0" * 40
            self.evidence("context.json", swapped)
            with self.assertRaisesRegex(ValueError, "wrong source, companion or attempt"):
                self.observe()
        self.evidence("context.json", self.context | {"architecture": "arm64"})
        with self.assertRaisesRegex(ValueError, "wrong source, companion or attempt"):
            self.observe()
        swapped = copy.deepcopy(self.context)
        swapped["campaign"]["source"]["commit"] = "0" * 40
        self.evidence("context.json", swapped)
        with self.assertRaisesRegex(ValueError, "wrong source, companion or attempt"):
            self.observe()

    def test_rehashed_review_cannot_self_authorize(self):
        review = self.packet["technical-review.json"] | {"rationale": "Changed after review"}
        decision = self.packet["maintainer-decision.json"] | {"technical_review_sha256": a.record_hash(review)}
        self.write_packet({"technical-review.json": review, "maintainer-decision.json": decision})
        with self.assertRaisesRegex(ValueError, "finding decision is not trusted"):
            self.evaluate()
        path = self.records / "technical-review.json"
        path.write_text(path.read_text().replace("{", '{"rationale": "duplicate",', 1))
        with self.assertRaisesRegex(ValueError, "duplicate JSON fields"):
            self.evaluate()

    def test_cli_results_never_claim_effective_policy_or_qualification(self):
        ctl = self.context["campaign"]
        commit, tree = (ctl["campaign"][key] for key in ("ci_commit", "ci_tree"))
        for args, status, exit_code in (([], "OBSERVED_ONLY", 0),
                                        (["--records", str(self.records)], "BLOCKED", 1)):
            argv = ["adjudicate.py", str(self.ev), str(self.repo), "--companion", commit,
                    "--arch", "amd64", "--run", "15", "--attempt", "1", *args]
            output = io.StringIO()
            with self.subTest(status=status), redirect_stdout(output), patch.object(sys, "argv", argv), \
                    patch.object(a, "git", side_effect=[b"", f"{commit}\n{tree}\n".encode()]), \
                    patch.object(a, "hosted_controller", return_value=ctl), \
                    patch.object(a, "qualification_profile") as profile, patch.object(a, "check_qualification_checkout"), \
                    patch.object(a, "pinned_inventory", return_value=self.inventory), \
                    patch.object(a, "target_inventory", return_value=self.targets), \
                    patch.object(a, "policy_digest", return_value=self.executable):
                profile.return_value.id = a.STACKED
                self.assertEqual(a.main(), exit_code)
            result = json.loads(output.getvalue())
            self.assertEqual((result["status"], result["qualification"], result["effective_policy"]),
                             (status, "NOT_EVALUATED", False))

    def test_errors_bad_exits_and_inconsistent_coverage_block(self):
        for name, original, code, reason in (("sast_raw", 1, 2, "SAST scanner failure"),
                                              ("secrets_raw", 1, 2, "scanner failure"),
                                              ("iac", 0, 1, "mandatory scanner"),
                                              ("compose", 0, 1, "mandatory scanner"),
                                              ("tracked_unchanged", 0, 1, "source gate"),
                                              ("scan_gate", 1, 0, "legacy scan gate")):
            with self.subTest(name=name):
                self.code(name, code)
                with self.assertRaisesRegex(ValueError, reason):
                    self.observe()
                self.code(name, original)
        report = p.read_json(self.ev / "sast.json")
        for change, reason in (({"errors": ["scanner error"]}, "scanner error"),
                               ({"paths": {"scanned": []}}, "target coverage"),
                               ({"paths": {"scanned": ["sample.rs", "sample.rs"]}}, "target coverage"),
                               ({"results": [self.fixture, self.fixture]}, "duplicate scanner findings")):
            with self.subTest(change=change):
                self.evidence("sast.json", report | change)
                with self.assertRaisesRegex(ValueError, reason):
                    self.observe()
        self.evidence("sast.json", report)
        coverage = p.read_json(self.ev / COVERAGE)
        self.evidence(COVERAGE, coverage | {"observed": []})
        with self.assertRaisesRegex(ValueError, "scanner patch input"):
            self.observe()


if __name__ == "__main__":
    unittest.main()