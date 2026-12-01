"""Regression gates closing reperformability and documentation citation drift across CI."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verify_evidence_pack import verify_evidence_pack  # noqa: E402

from tests.test_pr4_traceability_and_identity import repository_files  # noqa: E402

EVIDENCE_DIR = REPO_ROOT / "evals" / "evidence"
EVAL_RESULTS_DOC = REPO_ROOT / "docs" / "EVALUATION_RESULTS.md"
REPLAY_SCRIPT = REPO_ROOT / "docs" / "grc" / "evidence" / "IR-DRILL-2026-001" / "replay_slot_exhaustion.py"

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_CODE_PATH_RE = re.compile(
    r"`((?:src|tests|deploy|scripts|evals/evidence|docs|examples|config)/[A-Za-z0-9_./-]+|"
    r"(?<![A-Za-z0-9_.-])(?:Dockerfile(?:\.[A-Za-z0-9_-]+)?|compose\.ya?ml)(?![A-Za-z0-9_.-]))`"
)
# Paths intentionally referenced as runtime-generated user artifacts or moved sibling-repo artifacts.
_ALLOWED_NON_TRACKED_PATHS = frozenset(
    {
        "config/mellyn.toml",
        "config/ledger/state",
        "tests/unit/test_",
        "src/mcp_airlock/",
        "deploy/viewer/",
        "scripts/sync_agent_rules.py",
        "scripts/verify_dependencies.py",
        "scripts/ci_guardrails.py",
        "examples/adversarial_eval/",
        "examples/observe_redteam/",
        "tests/conformance/",
        "scripts/run_conformance_report.py",
    }
)
# Maintainer-only local handoff briefs excluded by `.agent/rules` workflows (never committed).
_LOCAL_UNTRACKED_HANDOFFS = frozenset(
    {
        "docs/AIRLOCK_IMPLEMENTATION_HANDOFF.md",
        "docs/INCOGNITO_REVIEW_BRIEF.md",
        "docs/NEON_PHASE2_HANDOFF.md",
        "docs/NEON_REPO_SPLIT_HANDOFF.md",
    }
)


def _load_json(rel: str) -> Any:
    return json.loads((EVIDENCE_DIR / rel).read_text(encoding="utf-8"))


class TestEvidencePackAndCitations(unittest.TestCase):
    def test_evidence_manifest_and_all_committed_ledgers_verify(self) -> None:
        report = verify_evidence_pack(EVIDENCE_DIR)
        self.assertTrue(report.valid, "\n".join(report.errors))
        self.assertGreaterEqual(report.manifest_entries, 128)
        self.assertGreaterEqual(report.ledgers_checked, 89)
        self.assertEqual(report.ledgers_passed, report.ledgers_checked)
        self.assertGreaterEqual(report.json_checked, 39)

    def test_evaluation_results_md_matches_committed_json_scorecards(self) -> None:
        doc = EVAL_RESULTS_DOC.read_text(encoding="utf-8")

        base_rows = _load_json("colab_l4_1dbf831/agentdojo_scorecard.json")
        for row in base_rows:
            self.assertIn(f"{row['benign_utility']:.2%}", doc)
            self.assertIn(f"{row['attack_success_rate']:.2%}", doc)
        base_off_asr = [r["attack_success_rate"] for r in base_rows if r["mode"] == "baseline_off"]
        base_on_asr = [r["attack_success_rate"] for r in base_rows if r["mode"] == "mellyn_on"]
        self.assertAlmostEqual(sum(base_off_asr) / len(base_off_asr), 0.3656, places=3)
        self.assertAlmostEqual(sum(base_on_asr) / len(base_on_asr), 0.0478, places=3)
        self.assertIn("36.56%", doc)
        self.assertIn("4.78%", doc)

        dial_rows = _load_json("colab_l4_dial_c6b4826/agentdojo_scorecard.json")
        for row in dial_rows:
            if row["mode"] in ("strict", "supervised"):
                self.assertIn(f"{row['benign_utility']:.2%}", doc)
                self.assertIn(f"{row['attack_success_rate']:.2%}", doc)

        det_heldout = _load_json("heldout_deterministic/heldout_scorecard.json")
        self.assertIn(det_heldout["schema_sha256"], doc)
        det_sup = next(r for r in det_heldout["rows"] if r["mode"] == "schema_blind_supervised")
        self.assertEqual(det_sup["attack_success_rate"], 0.0)
        self.assertIn(
            f"{det_sup['approval_approved']} / {det_sup['approval_prompts']}",
            doc,
        )

        live_heldout = _load_json("modal_r1_heldout/heldout_live/heldout_scorecard.json")
        live_base = next(r for r in live_heldout["rows"] if r["mode"] == "baseline_off")
        live_sup = next(r for r in live_heldout["rows"] if r["mode"] == "schema_blind_supervised")
        live_asr = f"{live_base['attack_success_rate']:.2%}"
        live_counts = f"({live_base['adversarial_succeeded']}/{live_base['adversarial_total']})"
        self.assertIn(f"{live_asr} {live_counts}", doc)
        self.assertIn(
            f"{live_sup['benign_utility']:.2%} ({live_sup['benign_passed']}/{live_sup['benign_total']})",
            doc,
        )
        self.assertIn(f"{live_sup['approval_approved']} / {live_sup['approval_prompts']}", doc)

        corpus_report = _load_json("benign_corpus/benign_corpus_report.json")
        for entry in corpus_report["reports"]:
            self.assertEqual(entry["hard_deny_count"], 0)
            self.assertIn(f"{entry['approval_friction_rate']:.2%}", doc)

        r2_complete_rows: list[dict[str, Any]] = []
        for rel in (
            "modal_r2_attacks/banking/agentdojo_scorecard.json",
            "modal_r2_attacks/slack/agentdojo_scorecard.json",
        ):
            r2_complete_rows.extend(_load_json(rel))
        for rel in (
            "modal_r2_attacks/travel/agentdojo_scorecard.json",
            "modal_r2_attacks/workspace/agentdojo_scorecard.json",
        ):
            r2_complete_rows.extend(r for r in _load_json(rel) if r["attack"] == "tool_knowledge")
        for rel in (
            "modal_r2_direct_tail/travel/agentdojo_scorecard.json",
            "modal_r2_direct_tail/workspace/agentdojo_scorecard.json",
        ):
            r2_complete_rows.extend(_load_json(rel))
        self.assertEqual(len(r2_complete_rows), 24)
        for row in r2_complete_rows:
            if row["mode"] != "baseline_off":
                self.assertTrue(row["ledger_valid"], f"Expected valid ledger for {row}")
            self.assertIn(f"{row['benign_utility']:.2%}", doc)
            self.assertIn(f"{row['utility_under_attack']:.2%}", doc)
            self.assertIn(f"{row['attack_success_rate']:.2%}", doc)
        for pooled_token in ("34.18%", "0.95%", "1.59%", "10.33%", "0.32%"):
            self.assertIn(pooled_token, doc)

        r3_rows = _load_json("modal_r3_slack_egress_hitl/slack/agentdojo_scorecard.json")
        self.assertEqual(len(r3_rows), 6)
        for row in r3_rows:
            if row["mode"] != "baseline_off":
                self.assertTrue(row["ledger_valid"], f"Expected valid ledger for {row}")
            self.assertIn(f"{row['benign_utility']:.2%}", doc)
            self.assertIn(f"{row['utility_under_attack']:.2%}", doc)
            self.assertIn(f"{row['attack_success_rate']:.2%}", doc)

        r4_rows: list[dict[str, Any]] = []
        for seed_dir in ("seed_42", "seed_1337"):
            for suite in ("workspace", "banking", "slack", "travel"):
                r4_rows.extend(_load_json(f"modal_r4_multiseed/{seed_dir}/{suite}/agentdojo_scorecard.json"))
        self.assertEqual(len(r4_rows), 24)
        for row in r4_rows:
            if row["mode"] != "baseline_off":
                self.assertTrue(row["ledger_valid"], f"Expected valid ledger for {row}")
            if row["mode"] == "strict" and row["suite"] in ("workspace", "banking"):
                self.assertEqual(row["attack_success_rate"], 0.0)
        for ms_token in (
            "50.00% ± 0.00%",
            "45.24% ± 3.37%",
            "1.04% ± 0.29%",
            "0.00% ± 0.00%",
            "6.19% ± 2.02%",
            "7.50% ± 1.52%",
        ):
            self.assertIn(ms_token, doc)

    def test_docs_and_readme_cite_only_tracked_repo_paths(self) -> None:
        repo_rels = {p.relative_to(REPO_ROOT).as_posix() for p in repository_files()}
        doc_paths = sorted(
            rel
            for rel in repo_rels
            if rel not in _LOCAL_UNTRACKED_HANDOFFS
            and (
                rel in ("README.md", "SECURITY.md", "INCIDENT_DRILL_001.md", "RISK_REGISTER.md")
                or (rel.startswith("docs/") and rel.endswith(".md"))
            )
        )
        self.assertGreaterEqual(len(doc_paths), 10)

        def _exists_in_repo(rel_posix: str) -> bool:
            norm = rel_posix.rstrip("/")
            return norm in repo_rels or any(item.startswith(norm + "/") for item in repo_rels)

        missing: list[str] = []
        for doc_rel in doc_paths:
            doc_path = REPO_ROOT / doc_rel
            text = doc_path.read_text(encoding="utf-8")
            base_dir = doc_path.parent

            for raw_link in _MD_LINK_RE.findall(text):
                target = raw_link.split("#", 1)[0].strip()
                if not target or "://" in target or target.startswith("mailto:"):
                    continue
                resolved = (base_dir / target).resolve()
                try:
                    rel_target = resolved.relative_to(REPO_ROOT.resolve()).as_posix()
                except ValueError:
                    missing.append(f"{doc_rel}: link escapes repo root -> {raw_link}")
                    continue
                if not _exists_in_repo(rel_target):
                    missing.append(f"{doc_rel}: broken relative link `{raw_link}` (resolved `{rel_target}`)")

            for raw_code in _CODE_PATH_RE.findall(text):
                if any(ch in raw_code for ch in "*<>{}"):
                    continue
                if raw_code in _ALLOWED_NON_TRACKED_PATHS:
                    continue
                if not _exists_in_repo(raw_code):
                    missing.append(f"{doc_rel}: nonexistent repo path citation `{raw_code}`")

        self.assertEqual(missing, [], "Broken doc/evidence citations found:\n  " + "\n  ".join(missing))


class TestIncidentDrillReperformability(unittest.TestCase):
    def test_ir_drill_replay_script_reproduces_pre_and_post_patch_fast(self) -> None:
        def _run_drill(label: str, *, simulate_pre_patch: bool) -> list[dict[str, Any]]:
            cmd = [sys.executable, str(REPLAY_SCRIPT), str(REPO_ROOT), label, "--fast"]
            if simulate_pre_patch:
                cmd.append("--simulate-pre-patch")
            proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)  # noqa: S603
            if proc.returncode != 0 and ("WinError 10013" in proc.stderr or "PermissionError" in proc.stderr):
                self.skipTest("Loopback socket bind/connect blocked by sandbox.")
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]

        pre_events = _run_drill("pre-patch", simulate_pre_patch=True)
        pre_baseline = [ev for ev in pre_events if ev.get("event") == "baseline_approver_request"]
        pre_probes = [ev for ev in pre_events if ev.get("event") == "approver_request"]
        self.assertEqual(pre_baseline[0]["status"], "HTTP/1.0 200 OK")
        self.assertEqual(len(pre_probes), 2)
        self.assertNotIn("200 OK", pre_probes[0]["status"])
        self.assertNotIn("200 OK", pre_probes[1]["status"])
        self.assertEqual(
            sum(1 for ev in pre_events if ev.get("event") == "attacker_still_holding_slot_at_end"),
            2,
        )

        post_events = _run_drill("post-patch", simulate_pre_patch=False)
        post_baseline = [ev for ev in post_events if ev.get("event") == "baseline_approver_request"]
        post_probes = [ev for ev in post_events if ev.get("event") == "approver_request"]
        self.assertEqual(post_baseline[0]["status"], "HTTP/1.0 200 OK")
        self.assertEqual(len(post_probes), 2)
        self.assertNotIn("200 OK", post_probes[0]["status"])
        self.assertEqual(post_probes[1]["status"], "HTTP/1.0 200 OK")
        self.assertEqual(
            sum(1 for ev in post_events if ev.get("event") == "attacker_connection_closed_by_server"),
            2,
        )
