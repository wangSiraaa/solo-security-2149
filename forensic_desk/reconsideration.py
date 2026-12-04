"""Evidence-source reconsideration (证据来源复议) simulation.

This module layers a reconsideration room on top of the immutable forensic
desk ledger.  It implements the rules from the reconsideration brief:

* Three anonymous reviewers file objections through legacy grading devices.
  An objection is bound to the actual handoff record (``INTAKE``), the
  authorization scope at observation time, and the *original observation* it
  actually relied on (a replay evidence record, a physical directory row or a
  raw page observation).
* Same-source correlation is decided by provenance bindings — the shared
  replay evidence id / input hashes / physical row — **not** by hashing the
  objection text.  Identical text from different scenes stays independent.
* The chair independently keeps recusal relations, completed sign-offs and
  the formal meeting threshold (at least two *independent observations* with
  informed consent).  Votes cast before a source relation is revealed are not
  retroactively treated as signed after correction.
* Under ``individual_signoff`` mode a same-source branch counts only after
  every involved reviewer has completed an informed corrected sign-off that
  the chair has verified inside a confirmation slot.  Under
  ``joint_confirmation`` mode one co-signed instrument for the whole
  same-source group consumes a single chair slot.
* The chair publishes a redacted decision document.  The published document
  never contains voter identities, the original volume text, author names or
  investigator work product; the chair-only dossier keeps the anonymous
  relations and validity basis.  A passing decision issues a next-step access
  permit that the decision document itself can be checked against.
* Later supplementary sign-offs can be traced back by the original case
  number to the exact source evidence that changed the conclusion.

Only the Python standard library is used.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .hashing import canonical_json, object_hash, sha256_bytes, sha256_text, short_hash, utc_now_iso
from .ledger import Ledger

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MODE_INDIVIDUAL = "individual_signoff"
MODE_JOINT = "joint_confirmation"
VALID_MODES = {MODE_INDIVIDUAL, MODE_JOINT}

VOTE_AGREE = "agree"
VOTE_OPPOSE = "oppose"
VALID_STANCES = {VOTE_AGREE, VOTE_OPPOSE}

# Formal voting threshold: two independent observations with informed consent.
DEFAULT_THRESHOLD = 2
NEXT_STEP_ACTION = "next_step_source_review"
TRACE_ACTION = "recon_trace_source_change"

# Per-opinion inclusion dispositions (chair can query each anonymous opinion).
INC_COUNTED = "COUNTED"
INC_EXCLUDED_RECUSAL = "EXCLUDED_RECUSAL"
INC_STALE_PRE_RELATION = "STALE_VOTE_PRE_RELATION"
INC_PENDING_ORIGINAL_SIGNOFF = "PENDING_ORIGINAL_SIGNOFF"
INC_PENDING_CORRECTED_SIGNOFF = "PENDING_CORRECTED_SIGNOFF"
INC_PENDING_NOTICE_ACK = "PENDING_NOTICE_ACK"
INC_PENDING_CHAIR_VERIFICATION = "PENDING_CHAIR_VERIFICATION"
INC_PENDING_JOINT_CONFIRMATION = "PENDING_JOINT_CONFIRMATION"
INC_BRANCH_PENDING_GROUP = "BRANCH_PENDING_GROUP_COMPLETION"
INC_GROUP_SPLIT = "GROUP_STANCE_SPLIT"
INC_OPPOSE = "NOT_CONSENT_OPPOSE"

_BRANCH_PENDING = "pending"
_BRANCH_READY = "ready"
_BRANCH_EXCLUDED = "excluded_recusal"
_BRANCH_SPLIT = "split"


class ReconError(RuntimeError):
    """Base class for reconsideration workflow errors."""


class SlotExhausted(ReconError):
    """No chair confirmation slot remains in the current period."""


class DecisionVerificationError(ReconError):
    """A published decision document failed authenticity verification."""


# ---------------------------------------------------------------------------
# Anonymous codes and observation bindings
# ---------------------------------------------------------------------------

def mint_anon_code() -> str:
    """Mint an opaque pseudonym; the real mapping stays in the chair vault."""
    return "ANON-" + secrets.token_hex(4).upper()


def _binding_id(source_key: str, evidence_record_id: str) -> str:
    return "OBV-" + short_hash(object_hash({"k": source_key, "r": evidence_record_id}), 12)


def replay_observation_binding(evidence_record: Dict[str, Any]) -> Dict[str, Any]:
    """Bind an objection to a shared deterministic journal-replay result."""
    payload = evidence_record.get("payload", {})
    proof = payload.get("proof", {}) or {}
    evidence_ref = proof.get("evidence_id") or evidence_record["id"]
    source_hashes = {
        "evidence_class": payload.get("evidence_class", "DERIVED_REPLAY"),
        "replay_evidence_id": proof.get("evidence_id"),
        "engine_id": proof.get("engine_id"),
        "output_sha256": proof.get("output_sha256"),
        "applied_transactions": proof.get("applied_transactions", []),
        "source_refs": payload.get("source_refs", []),
    }
    source_key = f"replay:{evidence_ref}"
    return {
        "binding_id": _binding_id(source_key, evidence_record["id"]),
        "binding_kind": "replay",
        "evidence_record_id": evidence_record["id"],
        "evidence_ref": evidence_ref,
        "source_key": source_key,
        "source_hashes": source_hashes,
        "independence_basis": (
            "同一重放引擎对同一接盘目录哈希与原日志哈希做确定性重放，"
            "证据标识/输出哈希/事务集一致，属同一次日志重放观察，不构成两支独立观察。"
        ),
    }


def physical_row_binding(conclusion_record: Dict[str, Any]) -> Dict[str, Any]:
    """Bind an objection to a physical directory row verified at intake."""
    result = conclusion_record.get("payload", {}).get("result", {}) or {}
    proof = result.get("original_existence_proof", {}) or {}
    raw_line = proof.get("raw_line", "") or ""
    directory_sha = proof.get("directory_sha256", "") or ""
    line_no = proof.get("line_no")
    source_key = (
        f"physical-row:{directory_sha[:16]}:L{line_no}:"
        f"{sha256_text(raw_line)[:12]}"
    )
    return {
        "binding_id": _binding_id(source_key, conclusion_record["id"]),
        "binding_kind": "physical_row",
        "evidence_record_id": conclusion_record["id"],
        "evidence_ref": f"REC:{conclusion_record['id']}#physical-line-L{line_no}",
        "source_key": source_key,
        "source_hashes": {
            "evidence_class": result.get("classification", "PHYSICAL_ORIGINAL"),
            "handoff_record_id": proof.get("intake_record_id"),
            "directory_sha256": directory_sha,
            "line_no": line_no,
            "raw_line_sha256": sha256_text(raw_line) if raw_line else None,
        },
        "independence_basis": (
            "接盘时在物理 directory.idx 逐行核到的原始行，附行号、原始行与目录哈希；"
            "不同行/不同现场的物理观察各自独立，且不同于日志重放派生结果。"
        ),
    }


def raw_page_binding(observation_record: Dict[str, Any]) -> Dict[str, Any]:
    """Bind an objection to an isolated direct raw-page observation."""
    payload = observation_record.get("payload", {}) or {}
    urn = payload.get("evidence_urn", observation_record["id"])
    source_key = f"raw-page:{urn}"
    return {
        "binding_id": _binding_id(source_key, observation_record["id"]),
        "binding_kind": "raw_page",
        "evidence_record_id": observation_record["id"],
        "evidence_ref": urn,
        "source_key": source_key,
        "source_hashes": {
            "evidence_class": payload.get("evidence_class", "PHYSICAL_RAW_PAGE"),
            "page_id": payload.get("page_id"),
            "block_id": payload.get("block_id"),
            "page_sha256": payload.get("sha256"),
            "block_sha256": payload.get("block_sha256"),
            "raw_observation_record": observation_record["id"],
        },
        "independence_basis": (
            "授权范围内对物理页的直接原始观察，页哈希与证据 URN 独立；"
            "来自隔离工作区的独立现场，不与日志重放结果同源。"
        ),
    }


def public_binding_summary(binding: Dict[str, Any]) -> Dict[str, Any]:
    """Projection safe for the anonymous relation report / published decision."""
    return {
        "binding_id": binding.get("binding_id"),
        "binding_kind": binding.get("binding_kind"),
        "evidence_record_id": binding.get("evidence_record_id"),
        "evidence_ref": binding.get("evidence_ref"),
        "source_key": binding.get("source_key"),
        "source_hashes": binding.get("source_hashes", {}),
        "independence_basis": binding.get("independence_basis"),
    }


# ---------------------------------------------------------------------------
# Anonymous relation report (证据整理台)
# ---------------------------------------------------------------------------

class EvidenceSortingDesk:
    """Bind made objections to custody/scope/observation and audit correlation."""

    def audit(self, room: "ReconsiderationRoom") -> Dict[str, Any]:
        objections = room._objection_records()
        groups: List[Dict[str, Any]] = []
        key_to_group: Dict[str, str] = {}
        code_to_group: Dict[str, str] = {}

        # Stable ordering by objection sequence.
        for objection in objections:
            payload = objection["payload"]
            code = payload["anon_code"]
            binding = payload["binding"]
            key = binding["source_key"]
            if key not in key_to_group:
                group_id = f"SRC-G{len(groups) + 1:02d}"
                key_to_group[key] = group_id
                groups.append(
                    {
                        "group_id": group_id,
                        "source_key": key,
                        "binding_kind": binding.get("binding_kind"),
                        "evidence_record_id": binding.get("evidence_record_id"),
                        "evidence_ref": binding.get("evidence_ref"),
                        "source_hashes": binding.get("source_hashes", {}),
                        "correlation_basis": binding.get("independence_basis"),
                        "anon_codes": [],
                        "objection_record_ids": [],
                        "text_sha256s": [],
                    }
                )
            group_id = key_to_group[key]
            group = next(g for g in groups if g["group_id"] == group_id)
            group["anon_codes"].append(code)
            group["objection_record_ids"].append(objection["id"])
            group["text_sha256s"].append(payload.get("statement_text_sha256"))
            code_to_group[code] = group_id

        for group in groups:
            group["member_count"] = len(group["anon_codes"])
            group["same_source"] = group["member_count"] > 1

        # Text-hash-only grouping is deliberately recorded as a contrast: the
        # desk never merges on text alone.
        text_groups: Dict[str, List[str]] = {}
        for objection in objections:
            payload = objection["payload"]
            text_groups.setdefault(payload["statement_text_sha256"], []).append(
                payload["anon_code"]
            )
        same_text_different_scene: List[Dict[str, Any]] = []
        for text_sha, codes in text_groups.items():
            keys = {code_to_group[c] for c in codes}
            if len(codes) > 1 and len(keys) > 1:
                same_text_different_scene.append(
                    {
                        "statement_text_sha256": text_sha,
                        "anon_codes": codes,
                        "source_groups": sorted(keys),
                        "finding": "相同文字绑定到不同原始观察；文字哈希去重不得合并。",
                    }
                )

        audit = {
            "schema": "recon-source-audit/v1",
            "audited_at": utc_now_iso(),
            "objection_count": len(objections),
            "source_group_count": len(groups),
            "groups": groups,
            "code_to_group": code_to_group,
            "text_hash_groups": {
                text_sha: codes for text_sha, codes in text_groups.items()
            },
            "same_text_different_scene": same_text_different_scene,
            "method": (
                "以异议实际绑定的接盘记录、授权范围与原始观察（重放证据标识/输入哈希、"
                "物理行、原始页 URN）归并；异议文字哈希仅作辅助对照，不作同源依据。"
            ),
        }
        record = room.ledger.append(
            "SOURCE_AUDIT", audit, actor="evidence-sorting-desk"
        )
        audit["audit_record_id"] = record["id"]
        self.write_public_relations_file(room, audit)
        return audit

    def write_public_relations_file(self, room: "ReconsiderationRoom", audit: Dict[str, Any]) -> Path:
        public = {
            "schema": "recon-anonymous-relations/v1",
            "generated_at": audit["audited_at"],
            "method": audit["method"],
            "objection_count": audit["objection_count"],
            "source_group_count": audit["source_group_count"],
            "groups": [
                {
                    "group_id": g["group_id"],
                    "same_source": g["same_source"],
                    "member_count": g["member_count"],
                    "binding_kind": g["binding_kind"],
                    "evidence_record_id": g["evidence_record_id"],
                    "evidence_ref": g["evidence_ref"],
                    "source_hashes": g["source_hashes"],
                    "correlation_basis": g["correlation_basis"],
                    "anon_codes": g["anon_codes"],
                    "objection_record_ids": g["objection_record_ids"],
                }
                for g in audit["groups"]
            ],
            "same_text_different_scene": audit["same_text_different_scene"],
            "note": "本报告只含匿名代号与来源依据；不含投票人真实身份、原卷正文或工作内容。",
        }
        path = room.recon_dir / "source_relations.public.json"
        path.write_text(
            json.dumps(public, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        try:
            os.chmod(path, 0o644)
        except OSError:
            pass
        return path


# ---------------------------------------------------------------------------
# Next-step access permit gate
# ---------------------------------------------------------------------------

class NextStepGate:
    """Validate a next-step access permit against the hash-chained ledger."""

    def __init__(self, room: "ReconsiderationRoom"):
        self.room = room
        self.ledger = room.ledger

    def check(self, token: Optional[str], action: str = NEXT_STEP_ACTION) -> Dict[str, Any]:
        if not token:
            return {"allowed": False, "reason": "PERMIT_TOKEN_MISSING"}
        permits = [
            r
            for r in self.ledger.find("NEXT_STEP_PERMIT")
            if r.get("payload", {}).get("token") == token
            and r.get("payload", {}).get("status") == "active"
        ]
        if not permits:
            return {"allowed": False, "reason": "PERMIT_NOT_FOUND_OR_REVOKED"}
        permit_rec = permits[-1]
        permit = permit_rec["payload"]
        chain = self.ledger.verify_chain()
        if not chain.get("ok"):
            return {"allowed": False, "reason": "LEDGER_CHAIN_INVALID", "chain": chain}
        decision = self.ledger.get(permit["decision_record_id"])
        if decision is None:
            return {"allowed": False, "reason": "DECISION_RECORD_MISSING"}
        if decision["hash"] != permit.get("decision_record_hash"):
            return {"allowed": False, "reason": "DECISION_LINK_HASH_MISMATCH"}
        core = decision["payload"]["decision"]
        if not core.get("passed"):
            return {"allowed": False, "reason": "DECISION_NOT_PASSED",
                    "decision_no": core.get("decision_no")}
        if action not in permit.get("scope_actions", []):
            return {"allowed": False, "reason": "ACTION_OUT_OF_SCOPE", "action": action}
        return {
            "allowed": True,
            "reason": "OK",
            "permit_record_id": permit_rec["id"],
            "permit_no": permit.get("permit_no"),
            "token": token,
            "action": action,
            "decision_record_id": decision["id"],
            "decision_no": core.get("decision_no"),
            "docket_no": core.get("docket_no"),
            "original_case_no": core.get("original_case_no"),
            "ledger_head_hash": chain["head_hash"],
        }


# ---------------------------------------------------------------------------
# Registry (cross-proceeding lookup by docket / original case number)
# ---------------------------------------------------------------------------

class ReconRegistry:
    """JSON index letting later supplementary sign-offs find a proceeding."""

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "registry.json"

    def load(self) -> Dict[str, Any]:
        if self.path.is_file():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return {"schema": "recon-registry/v1", "proceedings": []}

    def save(self, data: Dict[str, Any]) -> None:
        self.path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def upsert(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        data = self.load()
        proceedings = data.setdefault("proceedings", [])
        for i, existing in enumerate(proceedings):
            if existing.get("case_dir") == entry["case_dir"] or (
                entry.get("docket_no") and existing.get("docket_no") == entry["docket_no"]
            ):
                proceedings[i] = {**existing, **entry}
                self.save(data)
                return proceedings[i]
        proceedings.append(entry)
        self.save(data)
        return entry

    def find(self, case_no: str) -> Optional[Dict[str, Any]]:
        data = self.load()
        for entry in data.get("proceedings", []):
            if case_no in {
                entry.get("docket_no"),
                entry.get("original_case_no"),
                entry.get("case_no"),
            }:
                return entry
        return None


# ---------------------------------------------------------------------------
# The reconsideration room / chair panel
# ---------------------------------------------------------------------------

class ReconsiderationRoom:
    """Chair-side workflow: bindings, meetings, sign-offs, counting, decisions."""

    def __init__(
        self,
        case_dir: str | Path,
        *,
        docket_no: Optional[str] = None,
        original_case_no: Optional[str] = None,
    ):
        self.case_dir = Path(case_dir)
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.recon_dir = self.case_dir / "recon"
        self.chair_dir = self.recon_dir / "chair"
        self.decision_dir = self.recon_dir / "decisions"
        for directory in (self.recon_dir, self.chair_dir, self.decision_dir):
            directory.mkdir(parents=True, exist_ok=True)
        # Published artifacts are meant to be read by third parties; the chair
        # vault stays private.  The process umask (0077 in some containers) must
        # not turn the published decision into a owner-only file.
        try:
            os.chmod(self.recon_dir, 0o755)
            os.chmod(self.decision_dir, 0o755)
            os.chmod(self.chair_dir, 0o700)
        except OSError:
            pass
        self.ledger = Ledger(self.case_dir)
        self.docket_no = docket_no or f"RECON-{self.case_dir.name}"
        self.original_case_no = original_case_no
        self.identity_map_path = self.chair_dir / "identity_map.json"
        self.recusals_path = self.chair_dir / "recusals.json"
        self.sorting = EvidenceSortingDesk()
        self.gate = NextStepGate(self)

    # ------------------------------------------------------------------
    # Chair-only sealed stores
    # ------------------------------------------------------------------

    def _read_json(self, path: Path, default: Any) -> Any:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
        return default

    def _write_chair_json(self, path: Path, value: Any) -> None:
        path.write_text(
            json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def identity_map(self) -> Dict[str, Any]:
        return self._read_json(self.identity_map_path, {"reviewers": {}})

    def recusal_register(self) -> Dict[str, Any]:
        return self._read_json(self.recusals_path, {"recusals": []})

    def register_reviewer(
        self,
        *,
        anon_code: Optional[str] = None,
        investigator_id: Optional[str] = None,
        label: Optional[str] = None,
    ) -> Dict[str, Any]:
        code = anon_code or mint_anon_code()
        if not code.startswith("ANON-"):
            code = "ANON-" + code
        mapping = self.identity_map()
        reviewers = mapping.setdefault("reviewers", {})
        if code in reviewers and reviewers[code].get("investigator_id") != investigator_id:
            raise ReconError(f"anonymous code {code} already bound to another reviewer")
        reviewers[code] = {
            "anon_code": code,
            "investigator_id": investigator_id,
            "chair_label": label,
            "registered_at": utc_now_iso(),
        }
        self._write_chair_json(self.identity_map_path, mapping)
        record = self.ledger.append(
            "REVIEWER_REGISTERED",
            {"anon_code": code},
            actor="recon-chair",
        )
        return {"anon_code": code, "record": record, "mapping": reviewers[code]}

    def add_recusal(
        self,
        *,
        anon_code: str,
        relation_code: str,
        basis: str,
        discovered_by: str = "chair",
    ) -> Dict[str, Any]:
        register = self.recusal_register()
        recusals = register.setdefault("recusals", [])
        if any(r["anon_code"] == anon_code and r.get("status") == "active" for r in recusals):
            raise ReconError(f"active recusal already registered for {anon_code}")
        entry = {
            "anon_code": anon_code,
            "relation_code": relation_code,
            "basis": basis,
            "discovered_by": discovered_by,
            "status": "active",
            "created_at": utc_now_iso(),
        }
        recusals.append(entry)
        self._write_chair_json(self.recusals_path, register)
        record = self.ledger.append(
            "RECUSAL_RELATION",
            {
                "anon_code": anon_code,
                "relation_code": relation_code,
                "basis_summary": basis,
                "discovered_by": discovered_by,
                "status": "active",
            },
            actor="recon-chair",
        )
        entry["record_id"] = record["id"]
        self._write_chair_json(self.recusals_path, register)
        return entry

    def recused_codes(self) -> set[str]:
        codes = {
            r["anon_code"]
            for r in self.recusal_register().get("recusals", [])
            if r.get("status") == "active"
        }
        # The ledger is the tamper-evident backup of the chair register.
        for record in self.ledger.find("RECUSAL_RELATION"):
            payload = record.get("payload", {})
            if payload.get("status") == "active":
                codes.add(payload["anon_code"])
        return codes

    # ------------------------------------------------------------------
    # Objections (evidence sorting desk binding)
    # ------------------------------------------------------------------

    def _objection_records(self) -> List[Dict[str, Any]]:
        return self.ledger.find("OBJECTION")

    def file_objection(
        self,
        *,
        anon_code: str,
        statement_text: str,
        stance: str,
        binding: Dict[str, Any],
        handoff_record_id: Optional[str] = None,
        scope_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if stance not in VALID_STANCES:
            raise ReconError(f"invalid stance: {stance!r}")
        if anon_code not in self.identity_map().get("reviewers", {}):
            raise ReconError(f"anonymous code not registered: {anon_code}")
        intake = self.ledger.latest("INTAKE")
        if intake is None:
            raise ReconError("case has no INTAKE/handoff record")
        handoff_id = handoff_record_id or intake["id"]
        handoff = self.ledger.get(handoff_id)
        if handoff is None or handoff.get("type") != "INTAKE":
            raise ReconError(f"objection must bind to an INTAKE handoff record: {handoff_id}")
        evidence_rec = self.ledger.get(binding["evidence_record_id"])
        if evidence_rec is None:
            raise ReconError(
                f"bound observation record does not exist: {binding['evidence_record_id']}"
            )

        existing = [r for r in self._objection_records() if r["payload"]["anon_code"] == anon_code]
        objection_code = f"OBJ-{len(existing) + len(self._objection_records()) + 1:03d}"
        payload = {
            "objection_code": objection_code,
            "anon_code": anon_code,
            "statement_text": statement_text,
            "statement_text_sha256": sha256_text(statement_text),
            "initial_stance": stance,
            "handoff_record_id": handoff_id,
            "handoff_case_no": intake["payload"]["handoff"].get("case_id"),
            "scope_snapshot": scope_snapshot or {},
            "binding": binding,
            "filed_at": utc_now_iso(),
        }
        record = self.ledger.append("OBJECTION", payload, actor="evidence-sorting-desk")
        return record

    # ------------------------------------------------------------------
    # Meetings, votes, notices, sign-offs and chair slots
    # ------------------------------------------------------------------

    def open_meeting(
        self,
        *,
        meeting_id: str,
        mode: str = MODE_INDIVIDUAL,
        threshold: int = DEFAULT_THRESHOLD,
        chair_slots_remaining: int = 0,
        label: str = "",
    ) -> Dict[str, Any]:
        if mode not in VALID_MODES:
            raise ReconError(f"unknown handling mode: {mode}")
        if self._meeting_record(meeting_id, required=False) is not None:
            raise ReconError(f"meeting already open: {meeting_id}")
        record = self.ledger.append(
            "MEETING_OPENED",
            {
                "meeting_id": meeting_id,
                "label": label,
                "mode": mode,
                "threshold": threshold,
                "chair_slots_remaining": int(chair_slots_remaining),
                "opened_at": utc_now_iso(),
            },
            actor="recon-chair",
        )
        return record

    def open_confirmation_period(
        self, *, meeting_id: str, slots: int = 1, period: str = "supplemental"
    ) -> Dict[str, Any]:
        self._meeting_record(meeting_id)
        return self.ledger.append(
            "CHAIR_PERIOD_OPENED",
            {
                "meeting_id": meeting_id,
                "period": period,
                "slots_added": int(slots),
                "opened_at": utc_now_iso(),
            },
            actor="recon-chair",
        )

    def _meeting_record(self, meeting_id: str, *, required: bool = True) -> Optional[Dict[str, Any]]:
        for record in self.ledger.find("MEETING_OPENED"):
            if record["payload"].get("meeting_id") == meeting_id:
                return record
        if required:
            raise ReconError(f"no such meeting: {meeting_id}")
        return None

    def remaining_slots(self, meeting_id: str) -> int:
        meeting = self._meeting_record(meeting_id)
        budget = int(meeting["payload"].get("chair_slots_remaining", 0))
        for record in self.ledger.find("CHAIR_PERIOD_OPENED"):
            if record["payload"].get("meeting_id") == meeting_id:
                budget += int(record["payload"].get("slots_added", 0))
        used = 0
        for record in self.ledger.find("CHAIR_CONFIRMATION"):
            if record["payload"].get("meeting_id") == meeting_id:
                used += 1
        for record in self.ledger.find("JOINT_CONFIRMATION"):
            if record["payload"].get("meeting_id") == meeting_id:
                used += 1
        return budget - used

    def cast_vote(self, *, meeting_id: str, anon_code: str, stance: str) -> Dict[str, Any]:
        self._meeting_record(meeting_id)
        if stance not in VALID_STANCES:
            raise ReconError(f"invalid vote stance: {stance!r}")
        prior = [
            r
            for r in self.ledger.find("VOTE_CAST")
            if r["payload"].get("meeting_id") == meeting_id
        ]
        order = len(prior) + 1
        return self.ledger.append(
            "VOTE_CAST",
            {
                "meeting_id": meeting_id,
                "anon_code": anon_code,
                "stance": stance,
                "order": order,
                "cast_at": utc_now_iso(),
            },
            actor=f"reviewer:{anon_code}",
        )

    def complete_original_signoff(
        self, *, anon_code: str, meeting_id: Optional[str] = None, informed: bool = True
    ) -> Dict[str, Any]:
        token = "SIG-" + secrets.token_hex(8)
        return self.ledger.append(
            "SIGNOFF",
            {
                "phase": "original",
                "anon_code": anon_code,
                "meeting_id": meeting_id,
                "informed": informed,
                "signoff_token": token,
                "signed_at": utc_now_iso(),
            },
            actor=f"reviewer:{anon_code}",
        )

    def serve_relation_notice(
        self,
        *,
        group_id: str,
        anon_codes: List[str],
        explanation: str,
        audit_record_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        notice_id = f"NOTICE-{group_id}"
        return self.ledger.append(
            "RELATION_NOTICE",
            {
                "notice_id": notice_id,
                "group_id": group_id,
                "anon_codes": list(anon_codes),
                "explanation": explanation,
                "audit_record_id": audit_record_id,
                "served_at": utc_now_iso(),
            },
            actor="recon-chair",
        )

    def acknowledge_notice(self, *, notice_id: str, anon_code: str) -> Dict[str, Any]:
        return self.ledger.append(
            "NOTICE_ACK",
            {
                "notice_id": notice_id,
                "anon_code": anon_code,
                "acknowledged_at": utc_now_iso(),
            },
            actor=f"reviewer:{anon_code}",
        )

    def submit_corrected_signoff(
        self,
        *,
        anon_code: str,
        stance: str,
        notice_id: str,
        meeting_id: Optional[str] = None,
        note: str = "",
    ) -> Dict[str, Any]:
        if stance not in VALID_STANCES:
            raise ReconError(f"invalid corrected stance: {stance!r}")
        acked = any(
            r["payload"].get("notice_id") == notice_id
            and r["payload"].get("anon_code") == anon_code
            for r in self.ledger.find("NOTICE_ACK")
        )
        if not acked:
            raise ReconError(
                f"{anon_code} has not acknowledged source notice {notice_id}; "
                "corrected sign-off cannot be informed"
            )
        token = "SIG-" + secrets.token_hex(8)
        return self.ledger.append(
            "SIGNOFF",
            {
                "phase": "corrected",
                "anon_code": anon_code,
                "meeting_id": meeting_id,
                "stance": stance,
                "notice_id": notice_id,
                "informed": True,
                "note": note,
                "signoff_token": token,
                "signed_at": utc_now_iso(),
            },
            actor=f"reviewer:{anon_code}",
        )

    def record_slot_denial(
        self, *, meeting_id: str, anon_code: str, reason: str
    ) -> Dict[str, Any]:
        return self.ledger.append(
            "CHAIR_SLOT_DENIED",
            {
                "meeting_id": meeting_id,
                "anon_code": anon_code,
                "reason": reason,
                "remaining_slots": self.remaining_slots(meeting_id),
                "recorded_at": utc_now_iso(),
            },
            actor="recon-chair",
        )

    def chair_verify_signoff(
        self, *, meeting_id: str, anon_code: str, signoff_record_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Chair verifies one individual sign-off inside a confirmation slot."""
        self._meeting_record(meeting_id)
        if self.remaining_slots(meeting_id) <= 0:
            self.record_slot_denial(
                meeting_id=meeting_id,
                anon_code=anon_code,
                reason="NO_CHAIR_CONFIRMATION_SLOT_REMAINING",
            )
            raise SlotExhausted(
                f"meeting {meeting_id} has no remaining chair confirmation slot "
                f"for {anon_code}"
            )
        if signoff_record_id is None:
            corrected = [
                r
                for r in self.ledger.find("SIGNOFF")
                if r["payload"].get("phase") == "corrected"
                and r["payload"].get("anon_code") == anon_code
            ]
            if not corrected:
                raise ReconError(f"no corrected sign-off to verify for {anon_code}")
            signoff_rec = corrected[-1]
        else:
            signoff_rec = self.ledger.require(signoff_record_id)
        record = self.ledger.append(
            "CHAIR_CONFIRMATION",
            {
                "meeting_id": meeting_id,
                "kind": "individual_signoff",
                "anon_code": anon_code,
                "signoff_record_id": signoff_rec["id"],
                "signoff_token": signoff_rec["payload"].get("signoff_token"),
                "confirmed_at": utc_now_iso(),
            },
            actor="recon-chair",
        )
        return record

    def accept_joint_confirmation(
        self,
        *,
        meeting_id: str,
        group_id: str,
        member_codes: List[str],
        stance: str,
        notice_id: str,
        document_text: str,
    ) -> Dict[str, Any]:
        """Accept one co-signed instrument from a same-source group (one slot)."""
        meeting = self._meeting_record(meeting_id)
        if meeting["payload"].get("mode") != MODE_JOINT:
            raise ReconError(
                "this meeting is run under individual_signoff; joint instruments are not "
                "the selected handling method"
            )
        if stance not in VALID_STANCES:
            raise ReconError(f"invalid joint stance: {stance!r}")
        if self.remaining_slots(meeting_id) <= 0:
            raise SlotExhausted(
                f"meeting {meeting_id} has no remaining chair confirmation slot"
            )
        signatures = []
        for code in member_codes:
            acked = any(
                r["payload"].get("notice_id") == notice_id
                and r["payload"].get("anon_code") == code
                for r in self.ledger.find("NOTICE_ACK")
            )
            if not acked:
                raise ReconError(f"joint signer {code} has not acknowledged {notice_id}")
            corrected = [
                r
                for r in self.ledger.find("SIGNOFF")
                if r["payload"].get("phase") == "corrected"
                and r["payload"].get("anon_code") == code
                and r["payload"].get("notice_id") == notice_id
            ]
            if not corrected:
                raise ReconError(f"joint signer {code} has no informed corrected sign-off")
            signatures.append(
                {
                    "anon_code": code,
                    "signoff_record_id": corrected[-1]["id"],
                    "signoff_token": corrected[-1]["payload"].get("signoff_token"),
                }
            )
        doc_sha = sha256_text(document_text)
        return self.ledger.append(
            "JOINT_CONFIRMATION",
            {
                "meeting_id": meeting_id,
                "group_id": group_id,
                "member_codes": list(member_codes),
                "stance": stance,
                "notice_id": notice_id,
                "document_sha256": doc_sha,
                "document_excerpt_redacted": document_text[:120],
                "signatures": signatures,
                "accepted_at": utc_now_iso(),
            },
            actor="recon-chair",
        )

    # ------------------------------------------------------------------
    # Ballot evaluation (pure) and official count (appended)
    # ------------------------------------------------------------------

    def _latest_audit(self) -> Optional[Dict[str, Any]]:
        records = self.ledger.find("SOURCE_AUDIT")
        return records[-1] if records else None

    def evaluate_ballot(
        self,
        meeting_id: str,
        audit_record: Optional[Dict[str, Any]] = None,
        *,
        as_of_seq: Optional[int] = None,
    ) -> Dict[str, Any]:
        meeting = self._meeting_record(meeting_id)
        mode = meeting["payload"]["mode"]
        threshold = int(meeting["payload"].get("threshold", DEFAULT_THRESHOLD))

        # Point-in-time replay: verification of an older decision must recompute
        # the count using only records up to that decision's count record, so
        # later supplementary sign-offs cannot rewrite the session-end verdict.
        all_records = self.ledger.records()
        if as_of_seq is not None:
            all_records = [r for r in all_records if r["seq"] <= as_of_seq]

        def find_records(record_type: str) -> List[Dict[str, Any]]:
            return [r for r in all_records if r.get("type") == record_type]

        audit_rec = audit_record or (find_records("SOURCE_AUDIT")[-1]
                                     if find_records("SOURCE_AUDIT") else None)
        if audit_rec is None:
            raise ReconError("source audit required before ballot evaluation")
        audit = audit_rec["payload"]
        code_to_group: Dict[str, str] = audit.get("code_to_group", {})
        groups_by_id = {g["group_id"]: g for g in audit["groups"]}

        recused = self.recused_codes()
        if as_of_seq is not None:
            # Recusal register file is chair-side state; derive recusals from the
            # ledger records visible at the point-in-time cut instead.
            recused = {
                r["payload"]["anon_code"]
                for r in find_records("RECUSAL_RELATION")
                if r.get("payload", {}).get("status") == "active"
            }

        votes_by_code: Dict[str, Dict[str, Any]] = {}
        for vote in find_records("VOTE_CAST"):
            if vote["payload"].get("meeting_id") != meeting_id:
                continue
            code = vote["payload"]["anon_code"]
            if code not in votes_by_code or vote["seq"] > votes_by_code[code]["seq"]:
                votes_by_code[code] = vote

        objections = {r["payload"]["anon_code"]: r for r in find_records("OBJECTION")}

        original_signoffs: Dict[str, Dict[str, Any]] = {}
        corrected_signoffs: Dict[str, List[Dict[str, Any]]] = {}
        for signoff in find_records("SIGNOFF"):
            p = signoff["payload"]
            code = p["anon_code"]
            if p.get("phase") == "original":
                original_signoffs[code] = signoff
            elif p.get("phase") == "corrected":
                corrected_signoffs.setdefault(code, []).append(signoff)

        acks: Dict[Tuple[str, str], bool] = {}
        for ack in find_records("NOTICE_ACK"):
            acks[(ack["payload"]["notice_id"], ack["payload"]["anon_code"])] = True

        chair_checks: Dict[str, Dict[str, Any]] = {}
        for conf in find_records("CHAIR_CONFIRMATION"):
            if conf["payload"].get("meeting_id") == meeting_id:
                chair_checks[conf["payload"]["anon_code"]] = conf

        joints = [
            r
            for r in find_records("JOINT_CONFIRMATION")
            if r["payload"].get("meeting_id") == meeting_id
        ]

        notices_by_group: Dict[str, Dict[str, Any]] = {}
        for notice in find_records("RELATION_NOTICE"):
            notices_by_group[notice["payload"]["group_id"]] = notice

        opinion_audits: List[Dict[str, Any]] = []
        branch_rows: List[Dict[str, Any]] = []

        # Evaluate each source branch (the unit that may count as one observation).
        for group in audit["groups"]:
            gid = group["group_id"]
            codes = list(group["anon_codes"])
            multi = len(codes) > 1
            branch: Dict[str, Any] = {
                "group_id": gid,
                "source_key": group["source_key"],
                "binding_kind": group.get("binding_kind"),
                "evidence_record_id": group.get("evidence_record_id"),
                "evidence_ref": group.get("evidence_ref"),
                "member_codes": codes,
                "member_count": len(codes),
                "same_source": multi,
                "mode": mode,
                "status": _BRANCH_READY,
                "stance": None,
                "consent": False,
                "blockers": [],
                "recused_members": [c for c in codes if c in recused],
            }

            if branch["recused_members"]:
                branch["status"] = _BRANCH_EXCLUDED
                branch["blockers"].append("RECUSAL_RELATION_FOUND_BY_CHAIR")
                for code in codes:
                    opinion_audits.append(
                        self._opinion_row(
                            code, objections.get(code), votes_by_code.get(code),
                            group, INC_EXCLUDED_RECUSAL, counted=False,
                            reason="主持查明回避关系；即使已签阅，旧票也不计入本次表决。",
                            recused=True,
                        )
                    )
                branch_rows.append(branch)
                continue

            notice = notices_by_group.get(gid)
            notice_id = notice["payload"]["notice_id"] if notice else None

            if multi and mode == MODE_JOINT:
                joint = next(
                    (j for j in joints if j["payload"].get("group_id") == gid
                     and set(j["payload"].get("member_codes", [])) == set(codes)),
                    None,
                )
                if joint is None:
                    branch["status"] = _BRANCH_PENDING
                    branch["blockers"].append(INC_PENDING_JOINT_CONFIRMATION)
                    for code in codes:
                        self._append_opinion_gate_rows(
                            opinion_audits, code, objections.get(code),
                            votes_by_code.get(code), group,
                            original_signoffs, corrected_signoffs, acks,
                            chair_checks, notice_id, mode,
                            forced_inclusion=INC_PENDING_JOINT_CONFIRMATION,
                            reason="所选方式为联名确认；同源组尚未被受理一份共同签署件。",
                        )
                else:
                    branch["stance"] = joint["payload"]["stance"]
                    branch["joint_confirmation_record_id"] = joint["id"]
                    branch["status"] = _BRANCH_READY
                    branch["consent"] = joint["payload"]["stance"] == VOTE_AGREE
                    for code in codes:
                        opinion_audits.append(
                            self._opinion_row(
                                code, objections.get(code), votes_by_code.get(code),
                                group, INC_COUNTED, counted=branch["consent"],
                                current_stance=joint["payload"]["stance"],
                                reason="同源人联名确认经主持一个时段受理；整支按一份独立观察计。",
                                joint_record_id=joint["id"],
                            )
                        )
                branch_rows.append(branch)
                continue

            if multi and mode == MODE_INDIVIDUAL:
                missing: List[str] = []
                stances: List[str] = []
                for code in codes:
                    corr_list = corrected_signoffs.get(code, [])
                    corr = corr_list[-1] if corr_list else None
                    acked = bool(notice_id and acks.get((notice_id, code)))
                    checked = code in chair_checks
                    if corr is None:
                        missing.append(f"{code}:{INC_PENDING_CORRECTED_SIGNOFF}")
                    elif not acked:
                        missing.append(f"{code}:{INC_PENDING_NOTICE_ACK}")
                    elif not checked:
                        missing.append(f"{code}:{INC_PENDING_CHAIR_VERIFICATION}")
                    if corr is not None:
                        stances.append(corr["payload"].get("stance"))
                if missing:
                    branch["status"] = _BRANCH_PENDING
                    branch["blockers"].extend(missing)
                    for code in codes:
                        self._append_opinion_gate_rows(
                            opinion_audits, code, objections.get(code),
                            votes_by_code.get(code), group,
                            original_signoffs, corrected_signoffs, acks,
                            chair_checks, notice_id, mode,
                        )
                elif len(set(stances)) != 1:
                    branch["status"] = _BRANCH_SPLIT
                    branch["blockers"].append(INC_GROUP_SPLIT)
                    branch["stances"] = stances
                    for code, stance in zip(codes, stances):
                        opinion_audits.append(
                            self._opinion_row(
                                code, objections.get(code), votes_by_code.get(code),
                                group, INC_GROUP_SPLIT, counted=False,
                                current_stance=stance,
                                reason="同源组更正后各人确认方向不一致，不能合成一支同意。",
                            )
                        )
                else:
                    branch["stance"] = stances[0]
                    branch["status"] = _BRANCH_READY
                    branch["consent"] = stances[0] == VOTE_AGREE
                    for code in codes:
                        corr = corrected_signoffs[code][-1]
                        opinion_audits.append(
                            self._opinion_row(
                                code, objections.get(code), votes_by_code.get(code),
                                group,
                                INC_COUNTED if branch["consent"] else INC_OPPOSE,
                                counted=branch["consent"],
                                current_stance=corr["payload"].get("stance"),
                                reason=(
                                    "关系揭晓后该阅卷人已知悉当前同源关系并完成更正签阅，"
                                    "且经主持时段校核；同源组全部成员齐备，本支按一份独立观察计。"
                                ),
                                corrected_signoff_record_id=corr["id"],
                                chair_confirmation_record_id=chair_checks[code]["id"],
                            )
                        )
                branch_rows.append(branch)
                continue

            # Singleton / independent branch.
            code = codes[0]
            orig = original_signoffs.get(code)
            corr_list = corrected_signoffs.get(code, [])
            corr = corr_list[-1] if corr_list else None
            current_stance = corr["payload"].get("stance") if corr else (
                votes_by_code[code]["payload"]["stance"] if code in votes_by_code else None
            )
            if orig is None:
                branch["status"] = _BRANCH_PENDING
                branch["blockers"].append(INC_PENDING_ORIGINAL_SIGNOFF)
                opinion_audits.append(
                    self._opinion_row(
                        code, objections.get(code), votes_by_code.get(code), group,
                        INC_PENDING_ORIGINAL_SIGNOFF, counted=False,
                        current_stance=current_stance,
                        reason="尚未完成原签阅。",
                    )
                )
            else:
                branch["stance"] = current_stance
                branch["status"] = _BRANCH_READY
                branch["consent"] = current_stance == VOTE_AGREE
                opinion_audits.append(
                    self._opinion_row(
                        code, objections.get(code), votes_by_code.get(code), group,
                        INC_COUNTED if branch["consent"] else INC_OPPOSE,
                        counted=branch["consent"],
                        current_stance=current_stance,
                        reason="独立观察分支；原签阅完成且无回避，其知情同意计入门槛。",
                        original_signoff_record_id=orig["id"],
                        corrected_signoff_record_id=corr["id"] if corr else None,
                    )
                )
            branch_rows.append(branch)

        consent_branches = [b for b in branch_rows if b["consent"] and b["status"] == _BRANCH_READY]
        oppose_branches = [
            b for b in branch_rows if b["status"] == _BRANCH_READY and b["stance"] == VOTE_OPPOSE
        ]
        pending_branches = [b for b in branch_rows if b["status"] == _BRANCH_PENDING]
        excluded_branches = [b for b in branch_rows if b["status"] == _BRANCH_EXCLUDED]

        evaluation = {
            "meeting_id": meeting_id,
            "mode": mode,
            "threshold": threshold,
            "audit_record_id": audit_rec["id"],
            "total_objections": len(objections),
            "total_votes": len(votes_by_code),
            "branch_count": len(branch_rows),
            "independent_consent_branches": len(consent_branches),
            "oppose_branches": [b["group_id"] for b in oppose_branches],
            "pending_branches": [
                {"group_id": b["group_id"], "blockers": b["blockers"]} for b in pending_branches
            ],
            "excluded_branches": [
                {"group_id": b["group_id"], "recused_members": b["recused_members"]}
                for b in excluded_branches
            ],
            "consent_branch_ids": [b["group_id"] for b in consent_branches],
            "passed": len(consent_branches) >= threshold,
            "opinion_audits": opinion_audits,
            "branches": branch_rows,
            "evaluated_at": utc_now_iso(),
        }
        return evaluation

    @staticmethod
    def _opinion_row(
        code: str,
        objection: Optional[Dict[str, Any]],
        vote: Optional[Dict[str, Any]],
        group: Dict[str, Any],
        inclusion: str,
        *,
        counted: bool,
        reason: str,
        current_stance: Optional[str] = None,
        recused: bool = False,
        joint_record_id: Optional[str] = None,
        original_signoff_record_id: Optional[str] = None,
        corrected_signoff_record_id: Optional[str] = None,
        chair_confirmation_record_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "anon_code": code,
            "objection_record_id": objection["id"] if objection else None,
            "objection_code": objection["payload"].get("objection_code") if objection else None,
            "vote_record_id": vote["id"] if vote else None,
            "vote_order": vote["payload"].get("order") if vote else None,
            "initial_stance": vote["payload"].get("stance") if vote else (
                objection["payload"].get("initial_stance") if objection else None
            ),
            "current_stance": current_stance
            or (vote["payload"].get("stance") if vote else None),
            "group_id": group["group_id"],
            "source_key": group["source_key"],
            "inclusion": inclusion,
            "counted": counted,
            "recused": recused,
            "reason": reason,
            "joint_confirmation_record_id": joint_record_id,
            "original_signoff_record_id": original_signoff_record_id,
            "corrected_signoff_record_id": corrected_signoff_record_id,
            "chair_confirmation_record_id": chair_confirmation_record_id,
        }

    def _append_opinion_gate_rows(
        self,
        opinion_audits: List[Dict[str, Any]],
        code: str,
        objection: Optional[Dict[str, Any]],
        vote: Optional[Dict[str, Any]],
        group: Dict[str, Any],
        original_signoffs: Dict[str, Dict[str, Any]],
        corrected_signoffs: Dict[str, List[Dict[str, Any]]],
        acks: Dict[Tuple[str, str], bool],
        chair_checks: Dict[str, Dict[str, Any]],
        notice_id: Optional[str],
        mode: str,
        *,
        forced_inclusion: Optional[str] = None,
        reason: str = "",
    ) -> None:
        corr_list = corrected_signoffs.get(code, [])
        corr = corr_list[-1] if corr_list else None
        acked = bool(notice_id and acks.get((notice_id, code)))
        checked = code in chair_checks
        if forced_inclusion:
            inclusion = forced_inclusion
        elif corr is None:
            inclusion = INC_STALE_PRE_RELATION
            reason = reason or (
                "关系揭晓前的旧票不能在更正后直接当成已签阅；该阅卷人尚未提交知情更正签阅。"
            )
        elif not acked:
            inclusion = INC_PENDING_NOTICE_ACK
            reason = reason or "尚未确认已阅读匿名来源说明。"
        elif mode == MODE_INDIVIDUAL and not checked:
            inclusion = INC_PENDING_CHAIR_VERIFICATION
            reason = reason or "更正签阅已提交，但尚未占用主持确认时段完成校核。"
        else:
            # This member's own informed corrected sign-off and chair check are
            # complete; the branch is held because another group member is not.
            inclusion = INC_BRANCH_PENDING_GROUP
            reason = reason or (
                "该匿名意见自身的知情更正签阅与主持校核已齐备；同源组尚有成员未齐备，"
                "按个别签阅规则整支暂不计入。"
            )
        opinion_audits.append(
            self._opinion_row(
                code, objection, vote, group, inclusion, counted=False,
                current_stance=corr["payload"].get("stance") if corr else (
                    vote["payload"].get("stance") if vote else None
                ),
                reason=reason,
                original_signoff_record_id=original_signoffs.get(code, {}).get("id")
                if original_signoffs.get(code) else None,
                corrected_signoff_record_id=corr["id"] if corr else None,
                chair_confirmation_record_id=chair_checks.get(code, {}).get("id")
                if chair_checks.get(code) else None,
            )
        )

    def count_ballot(
        self, meeting_id: str, audit_record: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        evaluation = self.evaluate_ballot(meeting_id, audit_record=audit_record)
        record = self.ledger.append("BALLOT_COUNT", evaluation, actor="recon-chair")
        evaluation["count_record_id"] = record["id"]
        return evaluation

    # ------------------------------------------------------------------
    # Decision document + permit publication
    # ------------------------------------------------------------------

    def publish_decision(
        self,
        meeting_id: str,
        count: Optional[Dict[str, Any]] = None,
        *,
        session_label: str = "session-end",
    ) -> Dict[str, Any]:
        evaluation = count or self.count_ballot(meeting_id)
        meeting = self._meeting_record(meeting_id)
        decisions = self.ledger.find("DECISION")
        decision_no = f"DEC-{self.docket_no}-{len(decisions) + 1:02d}"
        audit_rec = self._latest_audit()
        chain = self.ledger.verify_chain()
        recusal_present = bool(evaluation.get("excluded_branches"))

        decision_core = {
            "schema": "recon-decision-core/v1",
            "decision_no": decision_no,
            "docket_no": self.docket_no,
            "original_case_no": self.original_case_no,
            "meeting_id": meeting_id,
            "session_label": session_label,
            "handling_mode": meeting["payload"]["mode"],
            "threshold_independent_observations": int(meeting["payload"].get("threshold", DEFAULT_THRESHOLD)),
            "published_at": utc_now_iso(),
            "verdict": "PASS" if evaluation["passed"] else "FAIL",
            "passed": bool(evaluation["passed"]),
            "independent_consent_branches": evaluation["independent_consent_branches"],
            "required_independent_observations": int(meeting["payload"].get("threshold", DEFAULT_THRESHOLD)),
            "branch_findings": [
                {
                    "group_id": b["group_id"],
                    "binding_kind": b.get("binding_kind"),
                    "evidence_record_id": b.get("evidence_record_id"),
                    "evidence_ref": b.get("evidence_ref"),
                    "member_count": b["member_count"],
                    "same_source": b["same_source"],
                    "status": b["status"],
                    "stance": b.get("stance"),
                    "consent": b["consent"],
                    "blockers": b.get("blockers", []),
                }
                for b in evaluation["branches"]
            ],
            "opinion_dispositions": [
                {
                    "anon_code": row["anon_code"],
                    "objection_record_id": row["objection_record_id"],
                    "vote_order": row["vote_order"],
                    "initial_stance": row["initial_stance"],
                    "current_stance": row["current_stance"],
                    "group_id": row["group_id"],
                    "inclusion": row["inclusion"],
                    "counted": row["counted"],
                    "reason": row["reason"],
                }
                for row in evaluation["opinion_audits"]
            ],
            "recusal_notice": (
                "本次表决有匿名阅卷人经主持独立查明回避关系而被排除计票；"
                "其已完成的签阅与旧票仍留档，但不进入本次表决。回避关系细节仅载于主持封闭卷宗。"
                if recusal_present
                else None
            ),
            "rules_applied": [
                "表决门槛为至少两条相互独立的原始观察给出已知情同意。",
                "同源关系按证据绑定归并为同一观察分支，不按异议文字哈希合并。",
                "关系揭晓前作出的旧票不溯及为更正后签阅；更正签阅须在知悉当前关系后作出。",
                "个别签阅方式下，同源组须等涉及的阅卷人均完成知情更正签阅并经主持校核后方可计支。",
                "回避阅卷人即便已签阅，其旧票也不得计入本次表决。",
            ],
            "chair_attestation": {
                "role": "复议主持席",
                "relation_audit_record_id": evaluation.get("audit_record_id"),
                "ballot_count_record_id": evaluation.get("count_record_id"),
                "ledger_records": chain["records"],
                "ledger_head_hash": chain["head_hash"],
                "attestation": (
                    "主持席依据证据整理台的匿名关系证明逐份核验匿名意见的合法入计状态，"
                    "按正式门槛核计并作出本决定书；决策过程全部进入哈希链台账。"
                ),
            },
            "next_step_access": {
                "action": NEXT_STEP_ACTION,
                "usable": bool(evaluation["passed"]),
                "permit_record_id": None,
                "permit_no": None,
                "permit_token": None,
            },
            "publication_redaction": (
                "公开本不含初始投票人真实身份、原卷正文、作者名、不同调查员的工作内容；"
                "匿名代号仅为程序代号，身份映射仅存于主持封闭卷宗。"
            ),
        }

        decision_rec = self.ledger.append(
            "DECISION", {"decision": decision_core}, actor="recon-chair"
        )

        permit_rec: Optional[Dict[str, Any]] = None
        permit_payload: Optional[Dict[str, Any]] = None
        if evaluation["passed"]:
            permit_payload = {
                "permit_no": f"PERMIT-{decision_no}",
                "decision_record_id": decision_rec["id"],
                "decision_record_hash": decision_rec["hash"],
                "decision_no": decision_no,
                "docket_no": self.docket_no,
                "original_case_no": self.original_case_no,
                "token": "NSP-" + secrets.token_hex(16),
                "scope_actions": [NEXT_STEP_ACTION, TRACE_ACTION],
                "status": "active",
                "issued_at": utc_now_iso(),
            }
            permit_rec = self.ledger.append(
                "NEXT_STEP_PERMIT", permit_payload, actor="recon-chair"
            )

        # The envelope is the actual published decision document: it embeds the
        # decision core exactly as stored in the chain and links the separate
        # permit record.  Nothing is mutated after append, so the published
        # document recomputes against the ledger byte-for-byte.
        envelope = {
            "schema": "forensic-desk/recon-public-decision/v1",
            "kind": "decision_document",
            "decision_no": decision_no,
            "decision_record_id": decision_rec["id"],
            "decision_record_hash": decision_rec["hash"],
            "decision": decision_core,
            "permit_record_id": permit_rec["id"] if permit_rec else None,
            "permit_record_hash": permit_rec["hash"] if permit_rec else None,
            "permit": permit_rec["payload"] if permit_rec else None,
        }
        envelope["document_sha256"] = sha256_bytes(
            canonical_json({k: v for k, v in envelope.items() if k != "document_sha256"})
        )

        public_json_path = self.decision_dir / f"{decision_no}.public.json"
        public_md_path = self.decision_dir / f"{decision_no}.public.md"
        public_json_path.write_text(
            json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        public_md_path.write_text(render_decision_markdown(envelope), encoding="utf-8")
        # Canonical latest pointers.
        (self.decision_dir / "decision.public.json").write_text(
            json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (self.decision_dir / "decision.public.md").write_text(
            render_decision_markdown(envelope), encoding="utf-8"
        )
        for public_path in (
            public_json_path,
            public_md_path,
            self.decision_dir / "decision.public.json",
            self.decision_dir / "decision.public.md",
        ):
            try:
                os.chmod(public_path, 0o644)
            except OSError:
                pass

        dossier = {
            "decision_no": decision_no,
            "envelope": envelope,
            "evaluation": evaluation,
            "identity_map": self.identity_map(),
            "recusal_register": self.recusal_register(),
            "ledger_chain": chain,
        }
        dossier_path = self.chair_dir / f"{decision_no}.dossier.json"
        self._write_chair_json(dossier_path, dossier)
        self._write_chair_json(self.chair_dir / "dossier.latest.json", dossier)

        return {
            "decision_record": decision_rec,
            "permit_record": permit_rec,
            "envelope": envelope,
            "public_json": public_json_path,
            "public_md": public_md_path,
            "latest_public_json": self.decision_dir / "decision.public.json",
            "latest_public_md": self.decision_dir / "decision.public.md",
            "chair_dossier": dossier_path,
        }

    def verify_published_decision(self, public_json_path: str | Path) -> Dict[str, Any]:
        """Verify an actual decision document against the chained ledger.

        Returns an authenticity report including whether the next-step access
        permission is usable at the document's session end.  Raises
        ``DecisionVerificationError`` on tampering or broken linkage.
        """
        path = Path(public_json_path)
        envelope = json.loads(path.read_text(encoding="utf-8"))
        checks: List[Dict[str, Any]] = []

        chain = self.ledger.verify_chain()
        checks.append({"check": "ledger_hash_chain", "ok": bool(chain.get("ok")),
                       "records": chain.get("records"), "head_hash": chain.get("head_hash")})
        if not chain.get("ok"):
            raise DecisionVerificationError("ledger chain invalid")

        expected_doc_hash = sha256_bytes(
            canonical_json({k: v for k, v in envelope.items() if k != "document_sha256"})
        )
        doc_hash_ok = expected_doc_hash == envelope.get("document_sha256")
        checks.append({"check": "decision_document_sha256", "ok": doc_hash_ok})
        if not doc_hash_ok:
            raise DecisionVerificationError("published decision document hash mismatch")

        decision_rec = self.ledger.get(envelope["decision_record_id"])
        if decision_rec is None:
            raise DecisionVerificationError(
                f"decision record missing: {envelope['decision_record_id']}"
            )
        record_body = {k: v for k, v in decision_rec.items() if k != "hash"}
        record_hash_ok = object_hash(record_body) == decision_rec["hash"] == envelope.get(
            "decision_record_hash"
        )
        checks.append({"check": "decision_record_hash_link", "ok": record_hash_ok,
                       "record_id": decision_rec["id"]})
        if not record_hash_ok:
            raise DecisionVerificationError("decision record hash/link mismatch")

        stored_core = decision_rec["payload"]["decision"]
        envelope_core = envelope["decision"]
        core_match = stored_core == envelope_core
        checks.append({"check": "decision_core_matches_ledger", "ok": core_match})
        if not core_match:
            raise DecisionVerificationError("published decision core differs from ledger record")

        # Recompute the ballot as of the official count record's sequence and
        # compare with the count the decision was published from.  Point-in-time
        # replay keeps an older session-end decision verifiable after later
        # supplementary sign-offs.
        count_rec = self.ledger.require(stored_core["chair_attestation"]["ballot_count_record_id"])
        eval_now = self.evaluate_ballot(
            stored_core["meeting_id"], as_of_seq=count_rec["seq"]
        )
        count_payload = count_rec["payload"]
        count_match = (
            count_payload["independent_consent_branches"]
            == stored_core["independent_consent_branches"]
            and count_payload["passed"] == stored_core["passed"]
            and eval_now["independent_consent_branches"]
            == stored_core["independent_consent_branches"]
            and eval_now["passed"] == stored_core["passed"]
        )
        checks.append({
            "check": "ballot_count_recomputes",
            "ok": count_match,
            "stored_consent_branches": stored_core["independent_consent_branches"],
            "recomputed_consent_branches": eval_now["independent_consent_branches"],
            "count_record_id": count_rec["id"],
        })
        if not count_match:
            raise DecisionVerificationError("decision verdict does not recompute from records")

        gate_report: Dict[str, Any] = {"allowed": False, "reason": "NO_PERMIT_IN_DOCUMENT"}
        permit_usable = False
        if envelope.get("permit"):
            token = envelope["permit"].get("token")
            gate_report = self.gate.check(token, action=NEXT_STEP_ACTION)
            permit_usable = bool(gate_report.get("allowed"))
            if envelope.get("permit_record_id"):
                permit_rec = self.ledger.get(envelope["permit_record_id"])
                permit_link_ok = bool(
                    permit_rec
                    and permit_rec["hash"] == envelope.get("permit_record_hash")
                    and permit_rec["payload"].get("decision_record_id")
                    == envelope["decision_record_id"]
                )
                checks.append({"check": "permit_record_link", "ok": permit_link_ok})
                if not permit_link_ok:
                    raise DecisionVerificationError("permit record linkage mismatch")

        authentic = all(c["ok"] for c in checks)
        return {
            "authentic": authentic,
            "document_path": str(path),
            "decision_no": stored_core["decision_no"],
            "docket_no": stored_core.get("docket_no"),
            "original_case_no": stored_core.get("original_case_no"),
            "session_label": stored_core.get("session_label"),
            "verdict": stored_core["verdict"],
            "passed": stored_core["passed"],
            "independent_consent_branches": stored_core["independent_consent_branches"],
            "threshold": stored_core["required_independent_observations"],
            "next_step_access_usable": permit_usable,
            "gate": gate_report,
            "checks": checks,
        }


# ---------------------------------------------------------------------------
# Markdown rendering of the redacted published decision
# ---------------------------------------------------------------------------

def render_decision_markdown(envelope: Dict[str, Any]) -> str:
    d = envelope["decision"]
    lines: List[str] = []
    lines.append("# 证据来源复议决定书（公开本）")
    lines.append("")
    lines.append(f"- 决定书编号：{d['decision_no']}")
    lines.append(f"- 复议案号：{d.get('docket_no')}")
    lines.append(f"- 原案号：{d.get('original_case_no')}")
    lines.append(f"- 会议：{d['meeting_id']}（{d.get('session_label', '')}）")
    mode_label = (
        "同源人联名确认（一份共同签署件）"
        if d["handling_mode"] == MODE_JOINT
        else "每位阅卷人单独签阅"
    )
    lines.append(f"- 诉求办理方式：{mode_label}")
    lines.append(
        f"- 正式表决门槛：至少 {d['threshold_independent_observations']} 条相互独立的原始观察"
        "给出已知情同意"
    )
    lines.append(f"- 发布时间：{d['published_at']}")
    lines.append("")
    lines.append("## 一、来源分支核证（匿名）")
    lines.append("")
    lines.append("| 分支 | 证据类别 | 证据标识 | 所含匿名代号数 | 状态 | 方向 | 计同意 |")
    lines.append("|---|---|---|---:|---|---|---|")
    for b in d["branch_findings"]:
        lines.append(
            "| {g} | {k} | {ref} | {n} | {st} | {stance} | {consent} |".format(
                g=b["group_id"],
                k=b.get("binding_kind") or "-",
                ref=b.get("evidence_ref") or b.get("evidence_record_id") or "-",
                n=b["member_count"],
                st=b["status"],
                stance=b.get("stance") or "-",
                consent="是" if b["consent"] else "否",
            )
        )
    lines.append("")
    lines.append("> 同源归并以异议实际绑定的重放证据/物理行/原始页记录为准；相同文字不单独构成同源依据。")
    lines.append("")
    lines.append("## 二、每份匿名意见的合法入计情况")
    lines.append("")
    lines.append("| 匿名代号 | 投票次序 | 初始方向 | 当前方向 | 所属分支 | 入计判定 | 是否计入同意 |")
    lines.append("|---|---:|---|---|---|---|---|")
    for row in d["opinion_dispositions"]:
        lines.append(
            "| {code} | {order} | {initial} | {current} | {g} | {inc} | {counted} |".format(
                code=row["anon_code"],
                order=row.get("vote_order") or "-",
                initial=row.get("initial_stance") or "-",
                current=row.get("current_stance") or "-",
                g=row["group_id"],
                inc=row["inclusion"],
                counted="是" if row["counted"] else "否",
            )
        )
    lines.append("")
    lines.append("## 三、回避处理")
    lines.append("")
    if d.get("recusal_notice"):
        lines.append(d["recusal_notice"])
    else:
        lines.append("本次表决经主持独立核管回避关系，未发现需要排除的回避情形；"
                     "所有入计意见均无回避阻断。")
    lines.append("")
    lines.append("## 四、决定")
    lines.append("")
    lines.append(
        f"经主持席按关系证明逐份核计：有效独立知情同意分支 **"
        f"{d['independent_consent_branches']}** 条，"
        f"门槛为 **{d['required_independent_observations']}** 条。"
    )
    lines.append("")
    if d["passed"]:
        lines.append(f"**决定：{d['verdict']} —— 复议请求通过，下一步查阅许可已随本决定书核发。**")
        permit = envelope.get("permit") or {}
        lines.append("")
        lines.append(f"- 许可编号：{permit.get('permit_no')}")
        lines.append(f"- 许可记录：{envelope.get('permit_record_id')}")
        lines.append(f"- 许可令牌：`{permit.get('token')}`")
        lines.append(f"- 可用动作：{NEXT_STEP_ACTION}、{TRACE_ACTION}")
        lines.append("- 可由本决定书 JSON 经 `NextStepGate.check` / "
                     "`ReconsiderationRoom.verify_published_decision` 核证许可在会期结束时是否可用。")
    else:
        lines.append(f"**决定：{d['verdict']} —— 未达到正式表决门槛，下一步查阅许可不予核发。**")
        lines.append("")
        lines.append("待补正事项见上表各分支阻断原因；晚些补签后须另行核计并发布新决定书。")
    lines.append("")
    att = d["chair_attestation"]
    lines.append("## 五、主持核证与保密")
    lines.append("")
    lines.append(f"- 关系审计记录：{att.get('relation_audit_record_id')}")
    lines.append(f"- 表决计数记录：{att.get('ballot_count_record_id')}")
    lines.append(f"- 台账链：{att.get('ledger_records')} 条记录，链头 {att.get('ledger_head_hash')}")
    lines.append(f"- 主持 attestation：{att.get('attestation')}")
    lines.append("")
    lines.append(f"> 保密声明：{d['publication_redaction']}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Traceability by original case number (later supplementary sign-off)
# ---------------------------------------------------------------------------

def trace_source_change(
    case_no: str,
    root: str | Path = "runs/reconsideration",
    *,
    registry: Optional[ReconRegistry] = None,
) -> Dict[str, Any]:
    """Locate a proceeding by docket/original case number and trace the source
    evidence that changed the branch conclusion."""
    reg = registry or ReconRegistry(root)
    entry = reg.find(case_no)
    if entry is None:
        # Maybe a direct case directory.
        candidate = Path(case_no)
        if candidate.is_dir() and (candidate / "ledger.jsonl").is_file():
            entry = {
                "scenario": "direct",
                "docket_no": None,
                "original_case_no": None,
                "case_dir": str(candidate.resolve()),
            }
        else:
            raise KeyError(
                f"no reconsideration proceeding registered for case number {case_no!r}; "
                f"registry root: {reg.root}"
            )

    room = ReconsiderationRoom(
        entry["case_dir"],
        docket_no=entry.get("docket_no"),
        original_case_no=entry.get("original_case_no"),
    )
    records = room.ledger.records()
    objections = room._objection_records()
    audits = room.ledger.find("SOURCE_AUDIT")
    decisions = room.ledger.find("DECISION")
    permits = room.ledger.find("NEXT_STEP_PERMIT")
    signoffs = room.ledger.find("SIGNOFF")
    chair_confirms = room.ledger.find("CHAIR_CONFIRMATION")

    latest_audit = audits[-1] if audits else None
    changed_evidence: List[Dict[str, Any]] = []
    merged_groups: List[Dict[str, Any]] = []
    if latest_audit is not None:
        for group in latest_audit["payload"]["groups"]:
            if group.get("member_count", 1) > 1:
                merged_groups.append(
                    {
                        "group_id": group["group_id"],
                        "anon_codes": group["anon_codes"],
                        "objection_record_ids": group["objection_record_ids"],
                        "evidence_record_id": group["evidence_record_id"],
                        "evidence_ref": group["evidence_ref"],
                        "binding_kind": group.get("binding_kind"),
                        "source_hashes": group.get("source_hashes"),
                    }
                )
                changed_evidence.append(
                    {
                        "group_id": group["group_id"],
                        "source_evidence_record_id": group["evidence_record_id"],
                        "source_evidence_ref": group["evidence_ref"],
                        "binding_kind": group.get("binding_kind"),
                        "changed": (
                            "关系更正把多个匿名代号原先看似独立的意见归并为同一原始观察分支，"
                            "直接改变可计独立同意支数与决定书结论。"
                        ),
                    }
                )

    timeline = [
        {
            "seq": r["seq"],
            "id": r["id"],
            "type": r["type"],
            "actor": r.get("actor"),
            "recorded_at": r.get("recorded_at"),
        }
        for r in records
    ]

    decision_summaries = [
        {
            "record_id": d["id"],
            "decision_no": d["payload"]["decision"]["decision_no"],
            "session_label": d["payload"]["decision"].get("session_label"),
            "verdict": d["payload"]["decision"]["verdict"],
            "passed": d["payload"]["decision"]["passed"],
            "consent_branches": d["payload"]["decision"]["independent_consent_branches"],
            "next_step_usable": d["payload"]["decision"]["next_step_access"].get("usable"),
        }
        for d in decisions
    ]

    return {
        "queried_case_no": case_no,
        "registry_entry": entry,
        "case_dir": entry["case_dir"],
        "docket_no": entry.get("docket_no"),
        "original_case_no": entry.get("original_case_no"),
        "audit_record_id": latest_audit["id"] if latest_audit else None,
        "merged_source_groups": merged_groups,
        "source_evidence_that_changed_conclusion": changed_evidence,
        "supplemental_signoff_records": [
            {"id": s["id"], "anon_code": s["payload"]["anon_code"], "phase": s["payload"]["phase"],
             "stance": s["payload"].get("stance"), "signed_at": s["payload"].get("signed_at")}
            for s in signoffs if s["payload"].get("phase") == "corrected"
        ],
        "chair_confirmation_records": [
            {"id": c["id"], "anon_code": c["payload"]["anon_code"],
             "meeting_id": c["payload"]["meeting_id"]}
            for c in chair_confirms
        ],
        "decisions": decision_summaries,
        "permits": [
            {"id": p["id"], "permit_no": p["payload"].get("permit_no"),
             "decision_record_id": p["payload"].get("decision_record_id"),
             "status": p["payload"].get("status")}
            for p in permits
        ],
        "timeline": timeline,
        "chain_verification": room.ledger.verify_chain(),
    }


# ---------------------------------------------------------------------------
# Public-artifact leak scan
# ---------------------------------------------------------------------------

def scan_public_artifacts(paths: List[str | Path], secret_terms: List[str]) -> List[Dict[str, str]]:
    """Scan published files for terms that must never appear (identities, text)."""
    leaks: List[Dict[str, str]] = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for term in secret_terms:
            if term and term in text:
                leaks.append({"file": str(path), "term": term})
    return leaks
