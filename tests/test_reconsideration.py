"""Tests for the evidence-source reconsideration room and scenario rules."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from forensic_desk.intake import make_tree_writable
from forensic_desk.recon_scenario import (
    run_clean,
    run_core,
    run_joint_mode_demo,
    run_recusal,
    run_same_replay,
)
from forensic_desk.reconsideration import (
    DecisionVerificationError,
    ReconRegistry,
    ReconsiderationRoom,
    trace_source_change,
)


class ReconsiderationScenarioTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="recon-test-"))

    def tearDown(self) -> None:
        make_tree_writable(self.tmp)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _assert_all_checks_pass(self, result: dict) -> None:
        failed = [c for c in result.get("checks", []) if not c["ok"]]
        for check in result.get("checks", []):
            with self.subTest(check=check["check"]):
                self.assertTrue(check["ok"], msg=check["check"])
        self.assertEqual(failed, [])

    def test_core_meeting_slot_rule_session_decision_and_late_trace(self) -> None:
        result = run_core(self.tmp)
        self._assert_all_checks_pass(result)

        # The session-end decision document itself reports the permit unusable.
        session_path = Path(result["session_end_decision"]["path"])
        session_report = ReconsiderationRoom(result["case_dir"]).verify_published_decision(
            session_path
        )
        self.assertTrue(session_report["authentic"])
        self.assertEqual(session_report["verdict"], "FAIL")
        self.assertFalse(session_report["next_step_access_usable"])
        session_envelope = json.loads(session_path.read_text(encoding="utf-8"))
        self.assertIsNone(session_envelope["permit"])

        # The later final decision passes and its document verifies the permit.
        final_path = Path(result["final_decision"]["path"])
        final_report = ReconsiderationRoom(result["case_dir"]).verify_published_decision(
            final_path
        )
        self.assertTrue(final_report["authentic"])
        self.assertEqual(final_report["verdict"], "PASS")
        self.assertTrue(final_report["next_step_access_usable"])
        self.assertTrue(result["final_decision"]["gate"]["allowed"])

        # Point-in-time verification of the OLD session-end decision is unaffected
        # by the later supplementary sign-off and final decision.
        self.assertEqual(session_report["independent_consent_branches"], 1)
        self.assertEqual(final_report["independent_consent_branches"], 2)

        # The pending branch at session end names 乙's missing chair check.
        pending = result["session_end_count"]["pending"]
        self.assertEqual(len(pending), 1)
        blockers = " ".join(pending[0]["blockers"])
        self.assertIn(result["anonymous_map"]["乙"], blockers)
        self.assertIn("PENDING_CHAIR_VERIFICATION", blockers)

        # Trace by the ORIGINAL case number finds the exact changing evidence.
        trace = trace_source_change("CASE-1401", root=self.tmp)
        changed = trace["source_evidence_that_changed_conclusion"]
        self.assertEqual(len(changed), 1)
        self.assertEqual(
            changed[0]["source_evidence_record_id"],
            result["shared_source_evidence_record_id"],
        )
        self.assertTrue(trace["chain_verification"]["ok"])

        # Registry also resolves the reconsideration docket number.
        registry = ReconRegistry(self.tmp)
        self.assertIsNotNone(registry.find("RECON-2026-0001"))

        # Published markdown uses pseudonyms only.
        md = Path(result["session_end_decision"]["md"]).read_text(encoding="utf-8")
        self.assertIn(result["anonymous_map"]["甲"], md)
        for secret in ("reviewer-jia", "reviewer-yi", "reviewer-bing", "甲", "乙", "丙",
                       "日志重放-新名", "接盘目录原行"):
            self.assertNotIn(secret, md)

    def test_clean_redo_with_new_case_number_passes_and_permit_works(self) -> None:
        result = run_clean(self.tmp)
        self._assert_all_checks_pass(result)

        self.assertTrue(result["original_case_no"].startswith("CASE-CLEAN-"))
        self.assertNotEqual(result["original_case_no"], "CASE-1401")
        self.assertEqual(result["audit_group_count"], 2)
        self.assertEqual(len(result["same_text_different_scene"]), 1)
        self.assertEqual(result["count"]["consent_branches"], 2)
        self.assertEqual(result["decision"]["verification"]["verdict"], "PASS")
        self.assertTrue(result["decision"]["access_usable"])
        self.assertTrue(result["decision"]["gate"]["allowed"])
        self.assertGreaterEqual(result["decision"]["next_step_provenance_records"], 2)

        report = ReconsiderationRoom(result["case_dir"]).verify_published_decision(
            result["decision"]["path"]
        )
        self.assertTrue(report["authentic"])
        self.assertTrue(report["next_step_access_usable"])

        # A wrong/absent token is rejected by the gate.
        room = ReconsiderationRoom(result["case_dir"])
        self.assertFalse(room.gate.check(None)["allowed"])
        self.assertFalse(room.gate.check("NSP-does-not-exist")["allowed"])

    def test_same_replay_two_opinions_count_as_one_branch(self) -> None:
        result = run_same_replay(self.tmp)
        self._assert_all_checks_pass(result)

        self.assertEqual(
            result["binding_a"]["evidence_record_id"],
            result["binding_b"]["evidence_record_id"],
        )
        self.assertEqual(result["audit_group_count"], 1)
        self.assertEqual(result["count"]["consent_branches"], 1)
        self.assertFalse(result["count"]["passed"])
        self.assertEqual(result["decision"]["verification"]["verdict"], "FAIL")
        self.assertFalse(result["decision"]["access_usable"])
        self.assertFalse(result["decision"]["gate"]["allowed"])

        relations = json.loads(
            (Path(result["case_dir"]) / "recon" / "source_relations.public.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(len(relations["groups"]), 1)
        self.assertTrue(relations["groups"][0]["same_source"])
        self.assertEqual(
            set(relations["groups"][0]["anon_codes"]),
            {result["anon_codes"]["a"], result["anon_codes"]["b"]},
        )

    def test_recusal_excludes_already_signed_old_vote(self) -> None:
        result = run_recusal(self.tmp)
        self._assert_all_checks_pass(result)

        self.assertTrue(result["independent_topology"])
        self.assertEqual(result["bing_inclusion"], "EXCLUDED_RECUSAL")
        self.assertFalse(result["bing_counted"])
        self.assertTrue(result["bing_signed_records_preserved"])
        self.assertEqual(result["count"]["consent_branches"], 1)
        self.assertEqual(result["decision"]["verification"]["verdict"], "FAIL")
        self.assertFalse(result["decision"]["access_usable"])

        # The public decision and markdown must not reveal the recusal basis/code
        # or the real investigator labels.
        public_json = Path(result["decision"]["path"])
        public_text = public_json.read_text(encoding="utf-8")
        md_text = Path(result["decision"]["md"]).read_text(encoding="utf-8")
        for secret in (
            "RECUSAL-CUSTODY-CHAIN-01",
            "封存值班链",
            "rec-c",
            "甲",
            "乙",
            "丙",
        ):
            self.assertNotIn(secret, public_text)
            self.assertNotIn(secret, md_text)
        # The chair-only dossier DOES retain the relation and mapping.
        dossier = json.loads(
            (Path(result["case_dir"]) / "recon" / "chair" / "dossier.latest.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            dossier["recusal_register"]["recusals"][0]["relation_code"],
            "RECUSAL-CUSTODY-CHAIN-01",
        )

    def test_joint_mode_accepts_one_co_signature_per_slot(self) -> None:
        result = run_joint_mode_demo(self.tmp)
        self._assert_all_checks_pass(result)
        self.assertTrue(result["second_slot_blocked"])
        self.assertEqual(result["consent_branches"], 2)
        self.assertEqual(result["verification"]["verdict"], "PASS")
        self.assertTrue(result["access_usable"])
        self.assertTrue(result["gate_allowed"])

    def test_tampered_decision_document_is_rejected(self) -> None:
        result = run_clean(self.tmp)
        decision_path = Path(result["decision"]["path"])
        envelope = json.loads(decision_path.read_text(encoding="utf-8"))
        # Tamper the verdict after publication without repairing the document hash.
        envelope["decision"]["passed"] = False
        envelope["decision"]["verdict"] = "FAIL"
        decision_path.write_text(json.dumps(envelope, ensure_ascii=False), encoding="utf-8")

        room = ReconsiderationRoom(result["case_dir"])
        with self.assertRaises(DecisionVerificationError):
            room.verify_published_decision(decision_path)

    def test_registry_and_trace_cover_all_proceedings(self) -> None:
        run_core(self.tmp)
        run_clean(self.tmp)
        run_same_replay(self.tmp)
        run_recusal(self.tmp)
        registry = ReconRegistry(self.tmp)
        numbers = {e["original_case_no"] for e in registry.load()["proceedings"]}
        self.assertIn("CASE-1401", numbers)
        self.assertTrue(any(n and n.startswith("CASE-CLEAN-") for n in numbers))
        self.assertTrue(any(n and n.startswith("CASE-SAMERPLAY-") for n in numbers))
        self.assertTrue(any(n and n.startswith("CASE-RECUSAL-") for n in numbers))


if __name__ == "__main__":
    unittest.main()
