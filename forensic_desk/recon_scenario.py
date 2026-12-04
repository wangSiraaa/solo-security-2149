"""End-to-end reconsideration scenarios built on the delivered fictional disk.

The security officer delivered ``disks/case-1401`` plus per-investigator
isolated COW workspaces.  This module drives real ``IntakeDesk`` /
``ReviewDesk`` observations and then the reconsideration room so every
anonymous objection is bound to an actual handoff record, authorization scope
and original observation.

Four proceedings are enacted:

* ``run_core``      — the narrated meeting: 甲 agree / 乙 oppose / 丙 agree;
                      post-sign-off audit merges 甲+乙 onto one replay; the single
                      remaining chair slot verifies only 甲; the session-end
                      decision is FAIL with the next-step permit unusable; a
                      later supplementary sign-off of 乙 completes the branch
                      and a final PASS decision is traced by the original case
                      number to the shared replay evidence.
* ``run_clean``     — a newly filled case number with two text-identical but
                      source-independent informed consents; PASS and the
                      next-step permission is genuinely usable.
* ``run_same_replay`` — the same two opinions with only their sources changed to
                      one and the same log replay; they collapse to one branch
                      and cannot count as two.
* ``run_recusal``    — independent observations restored, but the chair alone
                      finds 丙 recused; the already-signed old vote is excluded.
"""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .authz import READ_RAW_CONTENT
from .fixtures import write_all_fixtures
from .hashing import sha256_text
from .intake import IntakeDesk, make_tree_writable
from .reconsideration import (
    MODE_INDIVIDUAL,
    MODE_JOINT,
    NEXT_STEP_ACTION,
    ReconRegistry,
    ReconsiderationRoom,
    SlotExhausted,
    VOTE_AGREE,
    VOTE_OPPOSE,
    physical_row_binding,
    raw_page_binding,
    replay_observation_binding,
    scan_public_artifacts,
    trace_source_change,
)
from .review import ReviewDesk

# The two clean/same-replay redo opinions deliberately carry identical text so
# that the binding-based audit is the only thing that can separate them.
SHARED_OBJECTION_TEXT = (
    "缺证异议：两份意见文字完全相同；请按各自实际作出的观察绑定来源，"
    "不得仅凭文字哈希去重或合并。"
)

CORE_NOTICE_TEXT = (
    "匿名来源说明：经证据整理台绑定核验，你们两份异议所据为同一次确定性日志重放"
    "结果（同一重放证据标识、同一接盘目录哈希与原日志哈希、同一输出哈希），"
    "在表决中归并为同一个独立观察分支；请在知悉当前关系后重新确认本支方向。"
)

# Terms that must never appear in the published decision / relation files.
VOLUME_SECRET_TERMS = [
    "未重放改名-旧名",
    "日志重放-新名",
    "Q-开卷即写行",
    "旧名对应的短文本块",
    "P301 原始块观察",
    "接盘目录原行",
    "稳定条目",
    "P301 原始页",
    "SN-FD-1401",
]


def new_run_id() -> str:
    return uuid.uuid4().hex[:6].upper()


def prepare_disk(root: str | Path) -> Path:
    root = Path(root)
    disks = write_all_fixtures(root / "disks")
    return disks["case1401"]


def fresh_case_dir(root: str | Path, name: str) -> Path:
    case_dir = Path(root) / name
    if case_dir.exists():
        make_tree_writable(case_dir)
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)
    return case_dir


def intake_recon_case(
    case_dir: Path,
    disk_path: Path,
    *,
    case_id: str,
    signed_by: str = "保全员甲；委托人签署唯一交接书",
    pages: Optional[List[str]] = None,
) -> IntakeDesk:
    intake = IntakeDesk(case_dir)
    intake.receive(
        disk_path,
        case_id=case_id,
        source="虚构卷宗盘 SN-FD-1401（证据来源复议演练）",
        generation="G1 / 接盘快照",
        signed_by=signed_by,
        collection_mode="custodian_cow",
        readable_blocks=["DIRECTORY", "JOURNAL", "LAYOUT", "BLK100", "BLK200", "BLK300"],
        page_ranges=pages if pages is not None else ["P100", "P201", "P301"],
        notes="证据来源复议演练：异议绑定接盘记录、授权范围与所据原始观察。",
    )
    return intake


def scope_snapshot(response: Dict[str, Any]) -> Dict[str, Any]:
    return response["conclusion"]["payload"].get("grant_snapshot", {})


def make_replay_binding(
    case_dir: Path, investigator: str, *, name: str = "日志重放-新名.txt"
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Run the legacy device in the investigator's isolated COW and bind the
    shared deterministic replay evidence record."""
    desk = ReviewDesk(case_dir, investigator)
    desk.open_legacy()
    response = desk.request_entry(name=name)
    status = response["conclusion"]["payload"]["status"]
    if status != "REPLAYED_PRESENT":
        raise RuntimeError(f"expected REPLAYED_PRESENT for {name}, got {status}")
    evidence_rec = None
    for record_id in response["conclusion"]["payload"].get("evidence_refs", []):
        record = desk.ledger.get(record_id)
        if record is not None and record.get("type") == "DERIVED_EVIDENCE":
            evidence_rec = record
            break
    if evidence_rec is None:
        evidence_rec = desk.ledger.find("DERIVED_EVIDENCE")[-1]
    return replay_observation_binding(evidence_rec), response


def make_physical_binding(
    case_dir: Path, investigator: str, name: str
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    desk = ReviewDesk(case_dir, investigator)
    response = desk.request_entry(name=name)
    status = response["conclusion"]["payload"]["status"]
    if status != "PHYSICAL_PRESENT_AT_INTAKE":
        raise RuntimeError(f"expected PHYSICAL_PRESENT_AT_INTAKE for {name}, got {status}")
    return physical_row_binding(response["conclusion"]), response


def make_page_binding(
    case_dir: Path, investigator: str, page_id: str = "P301"
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Grant raw page content to one isolated workspace and observe a page."""
    intake = IntakeDesk(case_dir)
    intake.amend_authorization(
        target_investigator=investigator,
        authorized_by="保全员甲",
        reason="复议来源核证：准许在授权页范围内直接观察原始页，但不外带块正文",
        add_permissions=[READ_RAW_CONTENT],
    )
    desk = ReviewDesk(case_dir, investigator)
    response = desk.request_page(page_id)
    status = response["conclusion"]["payload"]["status"]
    if status != "RAW_PAGE_OBSERVED":
        raise RuntimeError(f"expected RAW_PAGE_OBSERVED for {page_id}, got {status}")
    obs_id = response["conclusion"]["payload"]["result"]["raw_observation_record"]
    observation = desk.ledger.require(obs_id)
    return raw_page_binding(observation), response


def public_artifact_paths(room: ReconsiderationRoom) -> List[Path]:
    paths = [room.recon_dir / "source_relations.public.json"]
    paths.extend(sorted(room.decision_dir.glob("*.public.json")))
    paths.extend(sorted(room.decision_dir.glob("*.public.md")))
    return [p for p in paths if p.is_file()]


def leak_scan(room: ReconsiderationRoom, extra_terms: List[str]) -> List[Dict[str, str]]:
    return scan_public_artifacts(public_artifact_paths(room), VOLUME_SECRET_TERMS + extra_terms)


def _latest_verification(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the verification report of the latest decision in a scenario."""
    if isinstance(result.get("final_decision"), dict):
        return result["final_decision"].get("verification")
    if isinstance(result.get("decision"), dict):
        return result["decision"].get("verification")
    return result.get("verification")


def _registry_entry(
    *, scenario: str, room: ReconsiderationRoom, label: str, result: Dict[str, Any]
) -> Dict[str, Any]:
    latest = _latest_verification(result)
    return {
        "scenario": scenario,
        "label": label,
        "docket_no": room.docket_no,
        "original_case_no": room.original_case_no,
        "case_no": room.original_case_no or room.docket_no,
        "case_dir": str(room.case_dir.resolve()),
        "mode": result.get("mode", MODE_INDIVIDUAL),
        "latest_decision_no": latest.get("decision_no") if latest else None,
        "verdict": latest.get("verdict") if latest else None,
        "passed": latest.get("passed") if latest else None,
        "next_step_usable": latest.get("next_step_access_usable") if latest else None,
    }


def normalize_run_permissions(root: str | Path) -> None:
    """Make the operator report/registry and published tree traversable/readable.

    The chair vault (``recon/chair``) is deliberately left 0700/0600; read-only
    vault media permissions are left as the intake simulation set them.
    """
    root = Path(root)
    try:
        root.chmod(0o755)
    except OSError:
        pass
    for top_file in root.iterdir() if root.is_dir() else []:
        if top_file.is_file():
            try:
                top_file.chmod(0o644)
            except OSError:
                pass
        elif top_file.is_dir() and top_file.name != "disks":
            # Case directories: public decision tree must be reachable; the
            # chair subdirectory keeps its own 0700 mode.
            try:
                top_file.chmod(0o755)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Scenario 0: the narrated core meeting with the slot constraint and late sign-off
# ---------------------------------------------------------------------------

def run_core(root: str | Path, registry: Optional[ReconRegistry] = None) -> Dict[str, Any]:
    root = Path(root)
    disk = prepare_disk(root)
    case_dir = fresh_case_dir(root, "core-case-1401")
    docket = "RECON-2026-0001"
    original_case_no = "CASE-1401"
    intake_recon_case(case_dir, disk, case_id=original_case_no)

    # Real observations through the delivered isolated workspaces / old device.
    bind_jia, resp_jia = make_replay_binding(case_dir, "reviewer-jia")
    bind_yi, resp_yi = make_replay_binding(case_dir, "reviewer-yi")
    bind_bing, resp_bing = make_page_binding(case_dir, "reviewer-bing", "P301")

    same_replay = (
        bind_jia["evidence_record_id"] == bind_yi["evidence_record_id"]
        and bind_jia["source_key"] == bind_yi["source_key"]
        and bind_jia["evidence_ref"] == bind_yi["evidence_ref"]
    )

    room = ReconsiderationRoom(
        case_dir, docket_no=docket, original_case_no=original_case_no
    )
    reg = registry or ReconRegistry(root)
    # Register before the later trace lookup so the original case number resolves
    # even mid-proceeding; the final summary entry upserts over this stub.
    reg.upsert(
        {
            "scenario": "core_meeting",
            "label": "主场会议（进行中）",
            "docket_no": docket,
            "original_case_no": original_case_no,
            "case_no": original_case_no,
            "case_dir": str(case_dir.resolve()),
            "mode": MODE_INDIVIDUAL,
        }
    )
    code_jia = room.register_reviewer(investigator_id="reviewer-jia", label="甲")["anon_code"]
    code_yi = room.register_reviewer(investigator_id="reviewer-yi", label="乙")["anon_code"]
    code_bing = room.register_reviewer(investigator_id="reviewer-bing", label="丙")["anon_code"]

    room.file_objection(
        anon_code=code_jia,
        statement_text="甲的缺证异议：旧阅卷设备重放所见是其意见依据，请核验来源独立性。",
        stance=VOTE_AGREE,
        binding=bind_jia,
        scope_snapshot=scope_snapshot(resp_jia),
    )
    room.file_objection(
        anon_code=code_yi,
        statement_text="乙的缺证异议：与甲文字相近，但我主张按我自己的阅卷结果反对本支同意。",
        stance=VOTE_OPPOSE,
        binding=bind_yi,
        scope_snapshot=scope_snapshot(resp_yi),
    )
    room.file_objection(
        anon_code=code_bing,
        statement_text="丙的缺证异议：我在隔离工作区直接观察授权原始页，来源独立，同意。",
        stance=VOTE_AGREE,
        binding=bind_bing,
        scope_snapshot=scope_snapshot(resp_bing),
    )

    meeting_id = "MTG-CORE-01"
    room.open_meeting(
        meeting_id=meeting_id,
        mode=MODE_INDIVIDUAL,
        threshold=2,
        chair_slots_remaining=1,
        label="证据来源复议主场会议（会期收尾仅剩一个主持确认时段）",
    )

    # Same meeting, fixed collection order: 甲 agree, 乙 oppose, 丙 agree.
    room.cast_vote(meeting_id=meeting_id, anon_code=code_jia, stance=VOTE_AGREE)
    room.cast_vote(meeting_id=meeting_id, anon_code=code_yi, stance=VOTE_OPPOSE)
    room.cast_vote(meeting_id=meeting_id, anon_code=code_bing, stance=VOTE_AGREE)

    # Original sign-offs are completed before the source audit correction.
    for code in (code_jia, code_yi, code_bing):
        room.complete_original_signoff(anon_code=code, meeting_id=meeting_id)

    audit = room.sorting.audit(room)
    group_ab = next(
        g for g in audit["groups"]
        if code_jia in g["anon_codes"] and code_yi in g["anon_codes"]
    )
    group_bing = next(g for g in audit["groups"] if code_bing in g["anon_codes"])
    assert group_ab["same_source"] and group_ab["member_count"] == 2
    assert not group_bing["same_source"]

    notice = room.serve_relation_notice(
        group_id=group_ab["group_id"],
        anon_codes=[code_jia, code_yi],
        explanation=CORE_NOTICE_TEXT,
        audit_record_id=audit["audit_record_id"],
    )
    notice_id = notice["payload"]["notice_id"]
    room.acknowledge_notice(notice_id=notice_id, anon_code=code_jia)
    room.acknowledge_notice(notice_id=notice_id, anon_code=code_yi)

    # Both, having read the source explanation, confirm the branch's consent.
    room.submit_corrected_signoff(
        anon_code=code_jia, stance=VOTE_AGREE, notice_id=notice_id,
        meeting_id=meeting_id, note="已读来源说明，确认与乙同属一次重放；确认本支同意。",
    )
    room.submit_corrected_signoff(
        anon_code=code_yi, stance=VOTE_AGREE, notice_id=notice_id,
        meeting_id=meeting_id,
        note="已读来源说明，认清与甲同一次日志重放；撤回原反对，确认本支同意。",
    )

    # The single remaining chair slot can verify exactly one individual sign-off.
    chair_jia = room.chair_verify_signoff(
        meeting_id=meeting_id, anon_code=code_jia
    )
    slot_blocked: Optional[str] = None
    try:
        room.chair_verify_signoff(meeting_id=meeting_id, anon_code=code_yi)
    except SlotExhausted as exc:
        slot_blocked = str(exc)

    count_session = room.count_ballot(meeting_id)
    decision_session = room.publish_decision(
        meeting_id, count_session, session_label="session-end"
    )
    verify_session = room.verify_published_decision(decision_session["public_json"])
    gate_without_permit = room.gate.check(None)

    # Later supplementary sign-off period: the chair verifies 乙's sign-off.
    room.open_confirmation_period(
        meeting_id=meeting_id, slots=1, period="later-supplemental-signoff"
    )
    chair_yi = room.chair_verify_signoff(
        meeting_id=meeting_id, anon_code=code_yi
    )

    trace = trace_source_change(
        original_case_no, registry=reg
    )

    count_final = room.count_ballot(meeting_id)
    decision_final = room.publish_decision(
        meeting_id, count_final, session_label="post-supplemental-signoff"
    )
    verify_final = room.verify_published_decision(decision_final["public_json"])
    permit_token = decision_final["envelope"]["permit"]["token"]
    gate_final = room.gate.check(permit_token, NEXT_STEP_ACTION)

    # The issued permit is actually usable for a next-step provenance lookup.
    chair_desk = ReviewDesk(case_dir, "recon-chair")
    provenance = chair_desk.review_provenance(bind_jia["evidence_record_id"])
    next_step_lookup_records = len(provenance["related_records"])

    leaks = leak_scan(room, extra_terms=["reviewer-jia", "reviewer-yi", "reviewer-bing", "甲", "乙", "丙"])

    result: Dict[str, Any] = {
        "scenario": "core_meeting",
        "title": "主场会议：同源更正 + 单时段约束 + 晚些补签追溯",
        "root": str(root),
        "case_dir": str(case_dir),
        "docket_no": docket,
        "original_case_no": original_case_no,
        "mode": MODE_INDIVIDUAL,
        "anonymous_map": {
            "甲": code_jia, "乙": code_yi, "丙": code_bing,
        },
        "same_replay_binding": same_replay,
        "shared_source_evidence_record_id": bind_jia["evidence_record_id"],
        "shared_source_evidence_ref": bind_jia["evidence_ref"],
        "bing_independent_evidence_ref": bind_bing["evidence_ref"],
        "vote_order": [
            {"label": "甲", "stance": VOTE_AGREE, "anon": code_jia},
            {"label": "乙", "stance": VOTE_OPPOSE, "anon": code_yi},
            {"label": "丙", "stance": VOTE_AGREE, "anon": code_bing},
        ],
        "slot_blocked_for": "乙" if slot_blocked else None,
        "slot_blocked_reason": slot_blocked,
        "session_end_count": {
            "consent_branches": count_session["independent_consent_branches"],
            "passed": count_session["passed"],
            "pending": count_session["pending_branches"],
        },
        "session_end_decision": {
            "path": str(decision_session["public_json"]),
            "md": str(decision_session["public_md"]),
            "decision_no": decision_session["envelope"]["decision_no"],
            "verification": verify_session,
            "access_usable": verify_session["next_step_access_usable"],
            "gate_without_permit": gate_without_permit,
        },
        "supplemental": {
            "chair_confirmation_yi_record": chair_yi["id"],
            "trace": trace,
        },
        "final_count": {
            "consent_branches": count_final["independent_consent_branches"],
            "passed": count_final["passed"],
            "consent_branch_ids": count_final["consent_branch_ids"],
        },
        "final_decision": {
            "path": str(decision_final["public_json"]),
            "md": str(decision_final["public_md"]),
            "decision_no": decision_final["envelope"]["decision_no"],
            "verification": verify_final,
            "access_usable": verify_final["next_step_access_usable"],
            "gate": gate_final,
            "permit_token": permit_token,
            "next_step_provenance_related_records": next_step_lookup_records,
        },
        "public_leaks": leaks,
        "ledger_chain": room.ledger.verify_chain(),
        "checks": [],
    }
    result["checks"] = _core_checks(result)

    entry = _registry_entry(
        scenario="core_meeting", room=room, label=result["title"], result=result
    )
    reg.upsert(entry)
    return result


def _core_checks(r: Dict[str, Any]) -> List[Dict[str, Any]]:
    checks = [
        ("甲/乙绑定同一重放证据", r["same_replay_binding"] is True),
        ("丙绑定独立原始页", r["bing_independent_evidence_ref"].startswith("urn:forensic:page:")),
        ("单时段耗尽后乙的校核被阻止", r["slot_blocked_for"] == "乙"),
        ("会期结束时仅 1 条独立同意分支", r["session_end_count"]["consent_branches"] == 1),
        ("会期结束决定书为 FAIL", r["session_end_decision"]["verification"]["verdict"] == "FAIL"),
        ("从实际决定书核证会期结束许可不可用", r["session_end_decision"]["access_usable"] is False),
        ("补签后乙校核成功", r["supplemental"]["chair_confirmation_yi_record"].startswith("REC-")),
        ("补签追溯定位到改变结论的重放证据",
         bool(r["supplemental"]["trace"]["source_evidence_that_changed_conclusion"])),
        ("补签后达 2 条独立同意分支", r["final_count"]["consent_branches"] == 2),
        ("补签后决定书 PASS", r["final_decision"]["verification"]["verdict"] == "PASS"),
        ("最终决定书核证许可可用", r["final_decision"]["access_usable"] is True),
        ("许可门控放行下一步查阅", r["final_decision"]["gate"].get("allowed") is True),
        ("凭许可完成下一步来源查阅", r["final_decision"]["next_step_provenance_related_records"] >= 2),
        ("公开决定书无身份/原卷泄漏", r["public_leaks"] == []),
        ("台账哈希链完整", r["ledger_chain"]["ok"] is True),
    ]
    return [{"check": name, "ok": bool(ok)} for name, ok in checks]


# ---------------------------------------------------------------------------
# Shared two-opinion redo builder
# ---------------------------------------------------------------------------

def _run_two_opinion_case(
    root: str | Path,
    *,
    scenario: str,
    dir_name: str,
    docket_prefix: str,
    investigator_a: str,
    investigator_b: str,
    source_mode: str,  # "independent" | "same_replay"
    registry: Optional[ReconRegistry],
    label: str,
) -> Dict[str, Any]:
    root = Path(root)
    disk = prepare_disk(root)
    run_id = new_run_id()
    fresh_case_no = f"CASE-{docket_prefix}-{run_id}"
    docket_no = f"RECON-{docket_prefix}-{run_id}"
    case_dir = fresh_case_dir(root, f"{dir_name}-{run_id}")
    intake_recon_case(case_dir, disk, case_id=fresh_case_no)

    if source_mode == "independent":
        # Same text, two genuinely different physical scenes/rows.
        bind_a, resp_a = make_physical_binding(case_dir, investigator_a, "接盘目录原行.txt")
        bind_b, resp_b = make_physical_binding(case_dir, investigator_b, "稳定条目.txt")
        expected_groups = 2
    else:
        # ONLY the sources change: both opinions now rely on one replay result.
        bind_a, resp_a = make_replay_binding(case_dir, investigator_a)
        bind_b, resp_b = make_replay_binding(case_dir, investigator_b)
        expected_groups = 1

    room = ReconsiderationRoom(case_dir, docket_no=docket_no, original_case_no=fresh_case_no)
    code_a = room.register_reviewer(investigator_id=investigator_a)["anon_code"]
    code_b = room.register_reviewer(investigator_id=investigator_b)["anon_code"]

    room.file_objection(
        anon_code=code_a, statement_text=SHARED_OBJECTION_TEXT, stance=VOTE_AGREE,
        binding=bind_a, scope_snapshot=scope_snapshot(resp_a),
    )
    room.file_objection(
        anon_code=code_b, statement_text=SHARED_OBJECTION_TEXT, stance=VOTE_AGREE,
        binding=bind_b, scope_snapshot=scope_snapshot(resp_b),
    )

    meeting_id = f"MTG-{docket_prefix}-{run_id}"
    room.open_meeting(
        meeting_id=meeting_id, mode=MODE_INDIVIDUAL, threshold=2,
        chair_slots_remaining=4, label=label,
    )
    room.cast_vote(meeting_id=meeting_id, anon_code=code_a, stance=VOTE_AGREE)
    room.cast_vote(meeting_id=meeting_id, anon_code=code_b, stance=VOTE_AGREE)

    if source_mode == "independent":
        # No source dispute: original informed sign-offs are the valid sign-offs.
        room.complete_original_signoff(anon_code=code_a, meeting_id=meeting_id)
        room.complete_original_signoff(anon_code=code_b, meeting_id=meeting_id)
        audit = room.sorting.audit(room)
    else:
        # Relationship is audited before counting; serve notice and obtain
        # informed corrected individual sign-offs with chair verification.
        room.complete_original_signoff(anon_code=code_a, meeting_id=meeting_id)
        room.complete_original_signoff(anon_code=code_b, meeting_id=meeting_id)
        audit = room.sorting.audit(room)
        group = audit["groups"][0]
        notice = room.serve_relation_notice(
            group_id=group["group_id"], anon_codes=[code_a, code_b],
            explanation=CORE_NOTICE_TEXT, audit_record_id=audit["audit_record_id"],
        )
        nid = notice["payload"]["notice_id"]
        room.acknowledge_notice(notice_id=nid, anon_code=code_a)
        room.acknowledge_notice(notice_id=nid, anon_code=code_b)
        room.submit_corrected_signoff(
            anon_code=code_a, stance=VOTE_AGREE, notice_id=nid, meeting_id=meeting_id,
            note="知悉同源关系后仍确认同意。",
        )
        room.submit_corrected_signoff(
            anon_code=code_b, stance=VOTE_AGREE, notice_id=nid, meeting_id=meeting_id,
            note="知悉同源关系后仍确认同意。",
        )
        room.chair_verify_signoff(meeting_id=meeting_id, anon_code=code_a)
        room.chair_verify_signoff(meeting_id=meeting_id, anon_code=code_b)

    count = room.count_ballot(meeting_id)
    decision = room.publish_decision(meeting_id, count, session_label="session-end")
    verification = room.verify_published_decision(decision["public_json"])

    gate_report: Dict[str, Any] = {"allowed": False, "reason": "NO_PERMIT"}
    next_step_records: Optional[int] = None
    if verification["next_step_access_usable"]:
        token = decision["envelope"]["permit"]["token"]
        gate_report = room.gate.check(token, NEXT_STEP_ACTION)
        chair_desk = ReviewDesk(case_dir, "recon-chair")
        provenance = chair_desk.review_provenance(bind_a["evidence_record_id"])
        next_step_records = len(provenance["related_records"])

    leaks = leak_scan(
        room,
        extra_terms=[investigator_a, investigator_b, "甲", "乙", "丙"],
    )

    result: Dict[str, Any] = {
        "scenario": scenario,
        "title": label,
        "root": str(root),
        "case_dir": str(case_dir),
        "docket_no": docket_no,
        "original_case_no": fresh_case_no,
        "mode": MODE_INDIVIDUAL,
        "anon_codes": {"a": code_a, "b": code_b},
        "source_mode": source_mode,
        "text_identical": True,
        "text_hash": sha256_text(SHARED_OBJECTION_TEXT),
        "binding_a": {k: bind_a[k] for k in ("binding_kind", "evidence_record_id", "evidence_ref", "source_key")},
        "binding_b": {k: bind_b[k] for k in ("binding_kind", "evidence_record_id", "evidence_ref", "source_key")},
        "audit_group_count": len(audit["groups"]),
        "same_text_different_scene": audit.get("same_text_different_scene", []),
        "count": {
            "consent_branches": count["independent_consent_branches"],
            "passed": count["passed"],
            "opinion_audits": count["opinion_audits"],
        },
        "decision": {
            "path": str(decision["public_json"]),
            "md": str(decision["public_md"]),
            "decision_no": decision["envelope"]["decision_no"],
            "verification": verification,
            "access_usable": verification["next_step_access_usable"],
            "gate": gate_report,
            "next_step_provenance_records": next_step_records,
        },
        "public_leaks": leaks,
        "ledger_chain": room.ledger.verify_chain(),
        "checks": [],
    }
    result["checks"] = _two_opinion_checks(result, expected_groups=expected_groups)

    entry = _registry_entry(scenario=scenario, room=room, label=label, result=result)
    (registry or ReconRegistry(root)).upsert(entry)
    return result


def _two_opinion_checks(r: Dict[str, Any], *, expected_groups: int) -> List[Dict[str, Any]]:
    if r["source_mode"] == "independent":
        checks = [
            ("新案号已新填且与原 CASE-1401 不同", r["original_case_no"].startswith("CASE-CLEAN-")),
            ("相同文字绑定到两个不同来源分支", r["audit_group_count"] == 2),
            ("文字相同但现场不同被显式记录", len(r["same_text_different_scene"]) == 1),
            ("两条独立知情同意", r["count"]["consent_branches"] == 2),
            ("决定 PASS", r["decision"]["verification"]["verdict"] == "PASS"),
            ("决定书核证下一步许可可用", r["decision"]["access_usable"] is True),
            ("许可门控实际放行", r["decision"]["gate"].get("allowed") is True),
            ("凭许可完成下一步查阅", (r["decision"]["next_step_provenance_records"] or 0) >= 2),
            ("公开件无泄漏", r["public_leaks"] == []),
            ("台账链完整", r["ledger_chain"]["ok"] is True),
        ]
    else:
        checks = [
            ("两份意见绑定同一次重放证据",
             r["binding_a"]["evidence_record_id"] == r["binding_b"]["evidence_record_id"]
             and r["binding_a"]["source_key"] == r["binding_b"]["source_key"]),
            ("审计只归并出 1 个来源分支", r["audit_group_count"] == 1),
            ("不能当两支：独立同意分支为 1", r["count"]["consent_branches"] == 1),
            ("未达 2 支门槛，决定 FAIL", r["decision"]["verification"]["verdict"] == "FAIL"),
            ("下一步许可不可用", r["decision"]["access_usable"] is False),
            ("门控拒绝无许可访问", r["decision"]["gate"].get("allowed") is False),
            ("公开件无泄漏", r["public_leaks"] == []),
            ("台账链完整", r["ledger_chain"]["ok"] is True),
        ]
    return [{"check": name, "ok": bool(ok)} for name, ok in checks]


def run_clean(root: str | Path, registry: Optional[ReconRegistry] = None) -> Dict[str, Any]:
    return _run_two_opinion_case(
        root,
        scenario="clean_redo",
        dir_name="clean",
        docket_prefix="CLEAN",
        investigator_a="clean-alpha",
        investigator_b="clean-beta",
        source_mode="independent",
        registry=registry,
        label="新案号重办：两条均合格、无来源争议的同意",
    )


def run_same_replay(root: str | Path, registry: Optional[ReconRegistry] = None) -> Dict[str, Any]:
    return _run_two_opinion_case(
        root,
        scenario="same_replay",
        dir_name="same-replay",
        docket_prefix="SAMERPLAY",
        investigator_a="same-alpha",
        investigator_b="same-beta",
        source_mode="same_replay",
        registry=registry,
        label="只改来源：两份意见同一次日志重放，重新核计能否当两支",
    )


# ---------------------------------------------------------------------------
# Scenario 3: independent topology restored, chair-only recusal of 丙
# ---------------------------------------------------------------------------

def run_recusal(root: str | Path, registry: Optional[ReconRegistry] = None) -> Dict[str, Any]:
    root = Path(root)
    disk = prepare_disk(root)
    run_id = new_run_id()
    fresh_case_no = f"CASE-RECUSAL-{run_id}"
    docket_no = f"RECON-RECUSAL-{run_id}"
    case_dir = fresh_case_dir(root, f"recusal-{run_id}")
    intake_recon_case(case_dir, disk, case_id=fresh_case_no)

    # Independent observations restored: three distinct source bindings.
    bind_jia, resp_jia = make_physical_binding(case_dir, "rec-a", "接盘目录原行.txt")
    bind_yi, resp_yi = make_physical_binding(case_dir, "rec-b", "稳定条目.txt")
    bind_bing, resp_bing = make_page_binding(case_dir, "rec-c", "P301")

    room = ReconsiderationRoom(case_dir, docket_no=docket_no, original_case_no=fresh_case_no)
    code_jia = room.register_reviewer(investigator_id="rec-a", label="甲")["anon_code"]
    code_yi = room.register_reviewer(investigator_id="rec-b", label="乙")["anon_code"]
    code_bing = room.register_reviewer(investigator_id="rec-c", label="丙")["anon_code"]

    room.file_objection(
        anon_code=code_jia, statement_text="甲：独立物理行观察，同意。",
        stance=VOTE_AGREE, binding=bind_jia, scope_snapshot=scope_snapshot(resp_jia),
    )
    room.file_objection(
        anon_code=code_yi, statement_text="乙：另一物理行观察，反对。",
        stance=VOTE_OPPOSE, binding=bind_yi, scope_snapshot=scope_snapshot(resp_yi),
    )
    room.file_objection(
        anon_code=code_bing, statement_text="丙：独立原始页观察，已签阅，同意。",
        stance=VOTE_AGREE, binding=bind_bing, scope_snapshot=scope_snapshot(resp_bing),
    )

    meeting_id = f"MTG-RECUSAL-{run_id}"
    room.open_meeting(
        meeting_id=meeting_id, mode=MODE_INDIVIDUAL, threshold=2,
        chair_slots_remaining=4, label="独立观察恢复后的复核会议",
    )
    room.cast_vote(meeting_id=meeting_id, anon_code=code_jia, stance=VOTE_AGREE)
    room.cast_vote(meeting_id=meeting_id, anon_code=code_yi, stance=VOTE_OPPOSE)
    room.cast_vote(meeting_id=meeting_id, anon_code=code_bing, stance=VOTE_AGREE)
    for code in (code_jia, code_yi, code_bing):
        room.complete_original_signoff(anon_code=code, meeting_id=meeting_id)

    audit = room.sorting.audit(room)
    independent_topology = audit["source_group_count"] == 3

    # The chair alone discovers 丙's recusal relation (not visible to the desk).
    recusal = room.add_recusal(
        anon_code=code_bing,
        relation_code="RECUSAL-CUSTODY-CHAIN-01",
        basis=(
            "主持独立回避登记：丙的隔离阅卷工作区由本卷接盘封存值班链上的同一保全员开通，"
            "与来源封存存在职务关联；主持裁定丙在本次复核表决中回避。"
        ),
        discovered_by="recon-chair",
    )

    count = room.count_ballot(meeting_id)
    bing_row = next(r for r in count["opinion_audits"] if r["anon_code"] == code_bing)
    decision = room.publish_decision(meeting_id, count, session_label="session-end")
    verification = room.verify_published_decision(decision["public_json"])
    gate_report = room.gate.check(decision["envelope"]["permit"]["token"]
                                   if decision["envelope"].get("permit") else None)

    # The signed vote and sign-off remain immutable records in the chain.
    bing_vote_records = [
        r for r in room.ledger.find("VOTE_CAST")
        if r["payload"].get("anon_code") == code_bing
    ]
    bing_signoff_records = [
        r for r in room.ledger.find("SIGNOFF")
        if r["payload"].get("anon_code") == code_bing and r["payload"].get("phase") == "original"
    ]

    leaks = leak_scan(
        room,
        extra_terms=["rec-a", "rec-b", "rec-c", "甲", "乙", "丙",
                     "RECUSAL-CUSTODY-CHAIN-01", "封存值班链", "职务关联"],
    )

    result: Dict[str, Any] = {
        "scenario": "recusal",
        "title": "独立观察恢复，主持发现丙须回避：已签旧票不计入",
        "root": str(root),
        "case_dir": str(case_dir),
        "docket_no": docket_no,
        "original_case_no": fresh_case_no,
        "mode": MODE_INDIVIDUAL,
        "anon_map": {"甲": code_jia, "乙": code_yi, "丙": code_bing},
        "independent_topology": independent_topology,
        "recusal_record_id": recusal["record_id"],
        "recused_code": code_bing,
        "vote_order": [
            {"label": "甲", "stance": VOTE_AGREE},
            {"label": "乙", "stance": VOTE_OPPOSE},
            {"label": "丙", "stance": VOTE_AGREE},
        ],
        "bing_inclusion": bing_row["inclusion"],
        "bing_counted": bing_row["counted"],
        "bing_signed_records_preserved": len(bing_signoff_records) == 1
        and len(bing_vote_records) == 1,
        "count": {
            "consent_branches": count["independent_consent_branches"],
            "passed": count["passed"],
            "excluded_branches": count["excluded_branches"],
            "opinion_audits": count["opinion_audits"],
        },
        "decision": {
            "path": str(decision["public_json"]),
            "md": str(decision["public_md"]),
            "decision_no": decision["envelope"]["decision_no"],
            "verification": verification,
            "access_usable": verification["next_step_access_usable"],
            "gate": gate_report,
        },
        "public_leaks": leaks,
        "ledger_chain": room.ledger.verify_chain(),
        "checks": [],
    }
    result["checks"] = [
        {"check": "三个来源均恢复为独立分支", "ok": independent_topology is True},
        {"check": "主持登记丙回避", "ok": bool(recusal["record_id"].startswith("REC-"))},
        {"check": "丙的旧票判定为回避排除", "ok": bing_row["inclusion"] == "EXCLUDED_RECUSAL"},
        {"check": "丙虽已签阅但 counted=False", "ok": bing_row["counted"] is False},
        {"check": "丙的投票与签阅记录仍留档", "ok": result["bing_signed_records_preserved"] is True},
        {"check": "仅甲一支独立同意（乙反对、丙排除）",
         "ok": count["independent_consent_branches"] == 1},
        {"check": "未达门槛，决定 FAIL", "ok": verification["verdict"] == "FAIL"},
        {"check": "下一步许可不可用", "ok": verification["next_step_access_usable"] is False},
        {"check": "公开件不暴露回避细节/身份/原卷", "ok": leaks == []},
        {"check": "台账链完整", "ok": room.ledger.verify_chain()["ok"] is True},
    ]

    entry = _registry_entry(
        scenario="recusal",
        room=room,
        label="独立观察恢复，主持发现丙须回避：已签旧票不计入",
        result=result,
    )
    (registry or ReconRegistry(root)).upsert(entry)
    return result


# ---------------------------------------------------------------------------
# Joint-mode demonstration (alternative handling method, covered by tests too)
# ---------------------------------------------------------------------------

def run_joint_mode_demo(root: str | Path, registry: Optional[ReconRegistry] = None) -> Dict[str, Any]:
    """Same core topology but the room selected joint_confirmation: the single
    remaining slot accepts one co-signed document for 甲+乙 and the session-end
    decision already passes."""
    root = Path(root)
    disk = prepare_disk(root)
    run_id = new_run_id()
    case_no = f"CASE-JOINT-{run_id}"
    docket = f"RECON-JOINT-{run_id}"
    case_dir = fresh_case_dir(root, f"joint-{run_id}")
    intake_recon_case(case_dir, disk, case_id=case_no)

    bind_a, resp_a = make_replay_binding(case_dir, "joint-a")
    bind_b, resp_b = make_replay_binding(case_dir, "joint-b")
    bind_c, resp_c = make_page_binding(case_dir, "joint-c", "P301")

    room = ReconsiderationRoom(case_dir, docket_no=docket, original_case_no=case_no)
    code_a = room.register_reviewer(investigator_id="joint-a")["anon_code"]
    code_b = room.register_reviewer(investigator_id="joint-b")["anon_code"]
    code_c = room.register_reviewer(investigator_id="joint-c")["anon_code"]

    room.file_objection(anon_code=code_a, statement_text="联名场景甲", stance=VOTE_AGREE,
                        binding=bind_a, scope_snapshot=scope_snapshot(resp_a))
    room.file_objection(anon_code=code_b, statement_text="联名场景乙", stance=VOTE_AGREE,
                        binding=bind_b, scope_snapshot=scope_snapshot(resp_b))
    room.file_objection(anon_code=code_c, statement_text="联名场景丙（独立）", stance=VOTE_AGREE,
                        binding=bind_c, scope_snapshot=scope_snapshot(resp_c))

    meeting_id = f"MTG-JOINT-{run_id}"
    room.open_meeting(
        meeting_id=meeting_id, mode=MODE_JOINT, threshold=2,
        chair_slots_remaining=1, label="联名确认方式会议（仅剩一个时段）",
    )
    room.cast_vote(meeting_id=meeting_id, anon_code=code_a, stance=VOTE_AGREE)
    room.cast_vote(meeting_id=meeting_id, anon_code=code_b, stance=VOTE_AGREE)
    room.cast_vote(meeting_id=meeting_id, anon_code=code_c, stance=VOTE_AGREE)
    for code in (code_a, code_b, code_c):
        room.complete_original_signoff(anon_code=code, meeting_id=meeting_id)

    audit = room.sorting.audit(room)
    group_ab = next(g for g in audit["groups"] if code_a in g["anon_codes"] and code_b in g["anon_codes"])
    notice = room.serve_relation_notice(
        group_id=group_ab["group_id"], anon_codes=[code_a, code_b],
        explanation=CORE_NOTICE_TEXT, audit_record_id=audit["audit_record_id"],
    )
    nid = notice["payload"]["notice_id"]
    room.acknowledge_notice(notice_id=nid, anon_code=code_a)
    room.acknowledge_notice(notice_id=nid, anon_code=code_b)
    room.submit_corrected_signoff(anon_code=code_a, stance=VOTE_AGREE, notice_id=nid, meeting_id=meeting_id)
    room.submit_corrected_signoff(anon_code=code_b, stance=VOTE_AGREE, notice_id=nid, meeting_id=meeting_id)

    joint_doc = "同源人共同签署确认件：ANON-A 与 ANON-B 确认同一次日志重放分支同意（共同签署）。"
    joint_rec = room.accept_joint_confirmation(
        meeting_id=meeting_id, group_id=group_ab["group_id"],
        member_codes=[code_a, code_b], stance=VOTE_AGREE, notice_id=nid,
        document_text=joint_doc,
    )
    # The one slot is now consumed; a second instrument must be rejected.
    second_slot_blocked = False
    try:
        room.accept_joint_confirmation(
            meeting_id=meeting_id, group_id=group_ab["group_id"],
            member_codes=[code_a, code_b], stance=VOTE_AGREE, notice_id=nid,
            document_text=joint_doc + "（重复）",
        )
    except SlotExhausted:
        second_slot_blocked = True

    count = room.count_ballot(meeting_id)
    decision = room.publish_decision(meeting_id, count, session_label="session-end")
    verification = room.verify_published_decision(decision["public_json"])
    gate = room.gate.check(decision["envelope"]["permit"]["token"], NEXT_STEP_ACTION)

    leaks = leak_scan(room, extra_terms=["joint-a", "joint-b", "joint-c", "甲", "乙", "丙"])
    result = {
        "scenario": "joint_mode_demo",
        "title": "对照方式：同源人联名一份确认，一个时段受理即通过",
        "case_dir": str(case_dir),
        "docket_no": docket,
        "original_case_no": case_no,
        "mode": MODE_JOINT,
        "joint_record_id": joint_rec["id"],
        "second_slot_blocked": second_slot_blocked,
        "consent_branches": count["independent_consent_branches"],
        "passed": count["passed"],
        "decision_path": str(decision["public_json"]),
        "verification": verification,
        "access_usable": verification["next_step_access_usable"],
        "gate_allowed": gate.get("allowed"),
        "public_leaks": leaks,
        "ledger_chain": room.ledger.verify_chain(),
        "checks": [
            {"check": "联名件被受理（消耗唯一年段）", "ok": bool(joint_rec["id"].startswith("REC-"))},
            {"check": "第二个联名件因无时段被拒", "ok": second_slot_blocked is True},
            {"check": "联名支+独立丙=2 支同意", "ok": count["independent_consent_branches"] == 2},
            {"check": "会期结束即 PASS 且许可可用",
             "ok": verification["verdict"] == "PASS" and verification["next_step_access_usable"]},
            {"check": "门控放行", "ok": gate.get("allowed") is True},
            {"check": "公开件无泄漏", "ok": leaks == []},
            {"check": "台账链完整", "ok": room.ledger.verify_chain()["ok"] is True},
        ],
    }
    (registry or ReconRegistry(root)).upsert(_registry_entry(
        scenario="joint_mode_demo", room=room, label=result["title"], result=result
    ))
    return result


def run_all(root: str | Path) -> Dict[str, Any]:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    registry = ReconRegistry(root)
    core = run_core(root, registry)
    clean = run_clean(root, registry)
    same = run_same_replay(root, registry)
    recusal = run_recusal(root, registry)
    joint = run_joint_mode_demo(root, registry)
    return {
        "root": str(root),
        "registry": str(registry.path),
        "scenarios": {
            "core_meeting": core,
            "clean_redo": clean,
            "same_replay": same,
            "recusal": recusal,
            "joint_mode_demo": joint,
        },
    }
