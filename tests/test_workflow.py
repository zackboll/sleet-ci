"""Exercise job routing and the default success gate without starting runners."""

from pathlib import Path
import re
import unittest


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/qualify.yml"
TRUSTED = "github.repository == 'zackboll/sleet-ci' && github.event_name == 'workflow_dispatch'"
MANDATORY = ("package_preflight", "resolve", "native", "security", "publish", "pull")


def routing(text):
    # Only the job-level mappings in this workflow are under test. Reject unfamiliar
    # routing syntax rather than silently approximating its meaning.
    _, jobs = text.split("\njobs:\n", 1)
    parts = re.split(r"^  ([a-z_]+):\s*\n", jobs, flags=re.MULTILINE)
    result = {}
    for job, body in zip(parts[1::2], parts[2::2], strict=True):
        needs = re.search(r"^    needs: (.+)$", body, re.MULTILINE)
        condition = re.search(r"^    if: \$\{\{ (.+) \}\}$", body, re.MULTILINE)
        if re.search(r"^    if:", body, re.MULTILINE) and not condition:
            raise AssertionError(f"unrecognized condition for {job}")
        result[job] = (tuple(needs[1].strip("[]").split(", ")) if needs else (), condition[1] if condition else "")
    return result


def outcomes(graph, mode, overrides=None, *, cancelled=False, failed_scope=False):
    """Evaluate the supported conjunctive guards and transitive default success."""
    values = {}
    ancestors = {}
    for job, (dependencies, condition) in graph.items():
        ancestors[job] = set(dependencies).union(*(ancestors[d] for d in dependencies))
        clauses = condition.split(" && ") if condition else []

        def enabled(clause):
            if clause == "!cancelled()":
                return not cancelled
            if clause in TRUSTED.split(" && "):
                return not failed_scope
            if clause == "inputs.source_sha == ''":
                return mode != "full"
            if match := re.fullmatch(r"inputs.mode (==|!=) '([a-z-]+)'", clause):
                return (mode == match[2]) == (match[1] == "==")
            if match := re.fullmatch(r"needs\.([a-z_]+)\.result == 'success'", clause):
                return values[match[1]] == "success"
            raise AssertionError(f"unrecognized routing clause: {clause}")

        default = (not cancelled and all(values[d] == "success" for d in ancestors[job]))
        run = ("!cancelled()" in clauses or default) and all(enabled(c) for c in clauses)
        values[job] = (overrides or {}).get(job, "success") if run else "skipped"
    return values


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text()
        self.graph = routing(self.text)

    def test_standalone_only_runs_both_probe_jobs(self):
        self.assertEqual({k for k, v in outcomes(self.graph, "verify-packages").items() if v == "success"},
                         {"package_setup", "standalone_read"})
        self.assertEqual(outcomes(self.graph, "verify-packages", {"package_setup": "failure"})["standalone_read"], "skipped")
        self.assertEqual({k for k, v in outcomes(self.graph, "reproduce-package-creation").items() if v == "success"},
                         {"package_setup"})

    def test_full_routing_and_unchanged_mandatory_edges(self):
        self.assertEqual({k: v[0] for k, v in self.graph.items()}, {
            "package_setup": (), "standalone_read": ("package_setup",), "package_preflight": (),
            "resolve": ("package_preflight",), "native": ("resolve",), "security": ("resolve",),
            "publish": ("resolve", "native", "security"), "pull": ("resolve", "publish"), "verdict": MANDATORY,
        })
        result = outcomes(self.graph, "full")
        self.assertEqual({k for k, v in result.items() if v == "success"}, {*MANDATORY, "verdict"})
        self.assertEqual(result["package_setup"], "skipped")
        self.assertEqual(result["standalone_read"], "skipped")

    def test_terminal_runs_after_each_mandatory_failure_or_skip(self):
        for job in MANDATORY:
            for status in ("failure", "skipped", "cancelled"):
                with self.subTest(job=job, status=status):
                    result = outcomes(self.graph, "full", {job: status})
                    self.assertEqual(result[job], status)
                    self.assertEqual(result["verdict"], "success")  # Scheduled to run the rejecting verifier.
                    if job == "package_preflight":
                        self.assertTrue(all(result[k] == "skipped" for k in MANDATORY[1:]))
                    if job in ("resolve", "native", "security"):
                        self.assertEqual(result["publish"], "skipped")
                        self.assertEqual(result["pull"], "skipped")
        self.assertEqual(outcomes(self.graph, "full", cancelled=True)["verdict"], "skipped")
        self.assertEqual(outcomes(self.graph, "full", failed_scope=True)["verdict"], "skipped")

    def test_regression_controls_recreate_both_r4_skips(self):
        graph = self.graph | {"package_preflight": (("package_setup",), f"!cancelled() && {TRUSTED} && inputs.mode == 'full'")}
        result = outcomes(graph, "full")
        self.assertEqual((result["package_preflight"], result["resolve"], result["verdict"]),
                         ("success", "skipped", "success"))
        r4 = graph | {"verdict": (MANDATORY, "!cancelled() && needs.resolve.result == 'success'")}
        self.assertEqual(outcomes(r4, "full")["verdict"], "skipped")
        self.assertNotEqual(outcomes(r4, "full"), outcomes(self.graph, "full"))

    def test_verifier_runs_after_download_failure(self):
        terminal = self.text.split("\n  verdict:\n", 1)[1]
        self.assertRegex(terminal, r"(?m)^      - id: download$")
        self.assertIn("DOWNLOAD_RESULT: ${{ steps.download.outcome }}", terminal)
        self.assertIn("PACKAGE_PREFLIGHT_RUN: ${{ inputs.package_preflight_run }}", terminal)
        self.assertRegex(terminal, r"(?m)^      - name: Check all evidence[^\n]*\n        if: \$\{\{ !cancelled\(\) \}\}$")