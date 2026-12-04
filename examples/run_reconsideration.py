#!/usr/bin/env python3
"""Evidence-source reconsideration full walkthrough.

Runs the narrated review-room story and the three required re-runs against the
delivered fictional disk and isolated investigator workspaces:

  0. core_meeting  : 甲同意 / 乙反对 / 丙同意; audit merges 甲+乙 onto one
                     replay; one remaining chair slot verifies only 甲; the
                     session-end decision is FAIL and the next-step permit is
                     unusable from the actual decision document; a later
                     supplementary sign-off of 乙 completes the branch, a final
                     PASS decision is published, and the original case number
                     traces the exact replay evidence that changed the result.
  1. clean_redo    : a newly filled case number, two text-identical but
                     source-independent informed consents -> PASS, permit live.
  2. same_replay   : only the two sources changed to one shared log replay ->
                     one branch, cannot count as two -> FAIL.
  3. recusal       : independent observations restored; the chair alone finds 丙
                     recused; the signed old vote is excluded -> FAIL.
  + joint demo     : the alternative handling method (one co-signed instrument
                     per same-source group) is also exercised and tested.

Artifacts land in ``runs/reconsideration/`` (git-ignored).  The script exits
non-zero if any built-in invariant check fails.

Run:  python3 examples/run_reconsideration.py
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from forensic_desk.recon_scenario import normalize_run_permissions, run_all  # noqa: E402
from forensic_desk.intake import make_tree_writable  # noqa: E402


def line(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def check_icon(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def write_summary(bundle: Dict[str, Any], out_root: Path) -> Path:
    summary_path = out_root / "summary.json"
    summary_path.write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    return summary_path


def _check_table(checks: List[Dict[str, Any]]) -> List[str]:
    rows = ["", "| 检查 | 结果 |", "|---|---|"]
    for check in checks:
        rows.append(f"| {check['check']} | {check_icon(check['ok'])} |")
    return rows


def build_report(bundle: Dict[str, Any]) -> str:
    scenarios = bundle["scenarios"]
    core = scenarios["core_meeting"]
    clean = scenarios["clean_redo"]
    same = scenarios["same_replay"]
    recusal = scenarios["recusal"]
    joint = scenarios["joint_mode_demo"]

    all_checks = [c for s in scenarios.values() for c in s.get("checks", [])]
    failed = [c for c in all_checks if not c["ok"]]

    lines: List[str] = []
    lines.append("# 证据来源复议演练报告（主持/操作侧）")
    lines.append("")
    lines.append(
        "本报告是主持席与证据整理台的操作侧汇总，含匿名代号↔调查员工作区映射、"
        "匿名关系与有效性依据；**随决定书公布的公开本不含这些映射、原卷正文、作者名"
        "与调查员工作内容**，公开文件位于各案件 `recon/decisions/*.public.md|json`。"
    )
    lines.append("")
    lines.append(f"- 演练根目录：`{bundle['root']}`")
    lines.append(f"- 跨案登记册：`{bundle['registry']}`（可按案号追溯）")
    lines.append(f"- 内置检查：{len(all_checks)} 项，失败 {len(failed)} 项")
    lines.append("")

    lines.append("## 一、任务要点结论")
    lines.append("")
    se = core["session_end_decision"]
    final = core["final_decision"]
    final_v = final["verification"]
    trace = core["supplemental"]["trace"]
    changed = trace["source_evidence_that_changed_conclusion"]
    lines.append(
        f"1. **主场会议会期结束时下一步查阅许可是否已能用**："
        f"**{'能用' if se['access_usable'] else '不能用'}**。"
        f" 会期结束决定书 `{se['decision_no']}` 核证（authentic={se['verification']['authentic']}）："
        f"独立知情同意分支 {core['session_end_count']['consent_branches']} 条（门槛 2），"
        f"判定 {se['verification']['verdict']}；甲/乙同源支因唯一个主持时段只校核了甲，"
        f"乙的单独签阅待补，该支在会期结束时不计。"
    )
    if changed:
        ev = changed[0]
        lines.append(
            f"2. **晚些补签按原案号 `{core['original_case_no']}` 追溯改变结论的来源证据**："
            f"定位到合并分支 `{ev['group_id']}` 所绑记录 "
            f"`{ev['source_evidence_record_id']}`（{ev['source_evidence_ref']}，"
            f"类别 {ev['binding_kind']}）——甲、乙的异议同源于这一次日志重放；"
            f"乙补签经主持校核后，同源支齐备，最终决定书 `{final['decision_no']}` 转为 PASS"
            f"（文书核证 authentic={final_v['authentic']}，许可可用={final_v['next_step_access_usable']}，"
            f"门控 allowed={final['gate'].get('allowed')}）。"
        )
    lines.append(
        f"3. **用可新填案号重办两条合格同意**：新案号 `{clean['original_case_no']}`，"
        f"两份意见文字相同但分别绑定物理行 `{clean['binding_a']['evidence_record_id']}` 与 "
        f"`{clean['binding_b']['evidence_record_id']}`（不同来源分支），"
        f"独立同意 {clean['count']['consent_branches']} 条，"
        f"决定 {clean['decision']['verification']['verdict']}，"
        f"决定书核证许可可用={clean['decision']['access_usable']}，"
        f"门控放行={clean['decision']['gate'].get('allowed')}。"
    )
    lines.append(
        f"4. **只把两份意见来源改为同一次日志重放**：两意见绑定同一证据 "
        f"`{same['binding_a']['evidence_ref']}`，审计仅 {same['audit_group_count']} 个来源分支，"
        f"重新核计独立同意仅 {same['count']['consent_branches']} 支，"
        f"**不能当两支使用**，决定 {same['decision']['verification']['verdict']}，许可不可用。"
    )
    lines.append(
        f"5. **恢复独立观察但主持发现丙须回避**：审计恢复为 "
        f"{3 if recusal['independent_topology'] else '未恢复'} 个独立分支；"
        f"丙（`{recusal['recused_code']}`）虽已签阅，入计判定为 "
        f"`{recusal['bing_inclusion']}`、counted={recusal['bing_counted']}，"
        f"其投票/签阅记录仍留档；有效同意仅甲 1 支（乙反对），"
        f"决定 {recusal['decision']['verification']['verdict']}，许可不可用。"
    )
    lines.append("")

    lines.append("## 二、主场会议（核心叙事）")
    lines.append("")
    lines.append(f"- 复议案号 `{core['docket_no']}` / 原案号 `{core['original_case_no']}`")
    lines.append("- 匿名映射（仅主持侧）：" +
                 "；".join(f"{label}→`{code}`（工作区 {ws}）"
                           for label, code, ws in [
                               ("甲", core["anonymous_map"]["甲"], "reviewer-jia"),
                               ("乙", core["anonymous_map"]["乙"], "reviewer-yi"),
                               ("丙", core["anonymous_map"]["丙"], "reviewer-bing"),
                           ]))
    lines.append(f"- 甲/乙共享重放证据：`{core['shared_source_evidence_record_id']}` "
                 f"`{core['shared_source_evidence_ref']}`；丙独立证据：`{core['bing_independent_evidence_ref']}`")
    lines.append("- 收票顺序：甲同意 → 乙反对 → 丙同意（同一场会议）。")
    lines.append(f"- 剩余唯一个主持时段用于校核甲的更正签阅；乙的校核被阻止：{core['slot_blocked_reason']}")
    lines.append(f"- 会期结束决定书：`{se['decision_no']}` → {se['verification']['verdict']}，"
                 f"许可可用={se['access_usable']}")
    lines.append(f"- 补签后决定书：`{final['decision_no']}` → {final['verification']['verdict']}，"
                 f"许可可用={final['access_usable']}，门控 allowed={final['gate'].get('allowed')}，"
                 f"凭许可完成下一步来源查阅相关记录数={final['next_step_provenance_related_records']}")
    lines.append(f"- 公开件泄漏扫描：{core['public_leaks'] or '无'}")
    lines.append("")
    lines.extend(_check_table(core["checks"]))
    lines.append("")

    lines.append("## 三、新案号干净重办（两条合格、无来源争议）")
    lines.append("")
    lines.append(f"- 新案号 `{clean['original_case_no']}` / 复议案号 `{clean['docket_no']}`")
    lines.append(f"- 匿名代号：甲侧 `{clean['anon_codes']['a']}`、乙侧 `{clean['anon_codes']['b']}`")
    lines.append(f"- 来源 A：{clean['binding_a']['binding_kind']} / `{clean['binding_a']['evidence_ref']}`")
    lines.append(f"- 来源 B：{clean['binding_b']['binding_kind']} / `{clean['binding_b']['evidence_ref']}`")
    lines.append(f"- 相同文字不同现场记录：{len(clean['same_text_different_scene'])} 条（文字哈希不去重）")
    lines.append(f"- 决定书：`{clean['decision']['decision_no']}` → "
                 f"{clean['decision']['verification']['verdict']}；"
                 f"公开本 `{clean['decision']['md']}`")
    lines.extend(_check_table(clean["checks"]))
    lines.append("")

    lines.append("## 四、同源重放重核计（只改两份意见来源）")
    lines.append("")
    lines.append(f"- 案号 `{same['original_case_no']}`")
    lines.append(f"- 两绑定证据记录相同：`{same['binding_a']['evidence_record_id']}` = "
                 f"`{same['binding_b']['evidence_record_id']}`；source_key 相同。")
    lines.append(f"- 审计来源分支数：{same['audit_group_count']}；"
                 f"独立同意分支：{same['count']['consent_branches']}（门槛 2）")
    lines.append(f"- 决定书：`{same['decision']['decision_no']}` → "
                 f"{same['decision']['verification']['verdict']}")
    lines.extend(_check_table(same["checks"]))
    lines.append("")

    lines.append("## 五、回避（独立观察恢复，丙须回避）")
    lines.append("")
    lines.append(f"- 案号 `{recusal['original_case_no']}`；被回避匿名代号 `{recusal['recused_code']}`（叙事标签丙）")
    lines.append(f"- 丙入计判定：`{recusal['bing_inclusion']}`，counted={recusal['bing_counted']}；"
                 f"投票与签阅记录保留={recusal['bing_signed_records_preserved']}")
    lines.append(f"- 计数：独立同意分支 {recusal['count']['consent_branches']}；"
                 f"排除分支 {json.dumps(recusal['count']['excluded_branches'], ensure_ascii=False)}")
    lines.append(f"- 决定书：`{recusal['decision']['decision_no']}` → "
                 f"{recusal['decision']['verification']['verdict']}")
    lines.extend(_check_table(recusal["checks"]))
    lines.append("")

    lines.append("## 六、对照方式：同源人联名一份确认")
    lines.append("")
    lines.append(f"- 案号 `{joint['original_case_no']}`，方式 `{joint['mode']}`；"
                 f"联名记录 `{joint['joint_record_id']}`；第二个联名件被时段拒绝={joint['second_slot_blocked']}")
    lines.append(f"- 结果：{joint['verification']['verdict']}，同意分支 {joint['consent_branches']}，"
                 f"许可可用={joint['access_usable']}，门控={joint['gate_allowed']}")
    lines.extend(_check_table(joint["checks"]))
    lines.append("")

    lines.append("## 七、产物与复核入口")
    lines.append("")
    lines.append("每个案件目录下：")
    lines.append("")
    lines.append("- `ledger.jsonl`：接盘、观察、异议、审计、投票、签阅、回避、计数、决定书、许可的哈希链。")
    lines.append("- `recon/source_relations.public.json`：匿名相关关系与独立性依据（证据整理台）。")
    lines.append("- `recon/decisions/DEC-*.public.json|md`：公布的决定书（脱敏，可程序化核证）。")
    lines.append("- `recon/chair/identity_map.json`、`recusals.json`、`DEC-*.dossier.json`：主持封闭卷宗（0600/0700）。")
    lines.append("")
    lines.append("命令行追溯与核证：")
    lines.append("")
    lines.append("```bash")
    lines.append("python3 -m forensic_desk recon-trace --case-no CASE-1401 --root runs/reconsideration")
    lines.append("python3 -m forensic_desk recon-verify "
                 f"--decision '{core['session_end_decision']['path']}'")
    lines.append("python3 -m unittest discover -s tests -v")
    lines.append("```")
    lines.append("")
    if failed:
        lines.append(f"## 结论：存在 {len(failed)} 项失败检查，演练未通过。")
    else:
        lines.append("## 结论：全部内置检查通过；四种诉求处置均与规则一致，公开决定书脱敏且可从实际文书核证许可状态。")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    out_root = ROOT / "runs" / "reconsideration"
    if out_root.exists():
        make_tree_writable(out_root)
        shutil.rmtree(out_root)
    out_root.mkdir(parents=True, exist_ok=True)

    line("证据来源复议演练：生成虚构卷隔离工作区并办理五个程序场景")
    bundle = run_all(out_root)

    summary_path = write_summary(bundle, out_root)
    report_path = out_root / "RECONSIDERATION_REPORT.md"
    report_path.write_text(build_report(bundle), encoding="utf-8")
    normalize_run_permissions(out_root)

    # Console walkthrough of the headline answers.
    core = bundle["scenarios"]["core_meeting"]
    clean = bundle["scenarios"]["clean_redo"]
    same = bundle["scenarios"]["same_replay"]
    recusal = bundle["scenarios"]["recusal"]

    line("核心会议：会期结束决定书核证")
    se = core["session_end_decision"]
    print(f"  会期结束决定书 {se['decision_no']}: {se['verification']['verdict']} "
          f"同意分支={core['session_end_count']['consent_branches']} "
          f"下一步许可可用={se['access_usable']}")
    print(f"  单时段只能校核甲；乙被阻止: {core['slot_blocked_for']}")
    tr = core["supplemental"]["trace"]
    for ev in tr["source_evidence_that_changed_conclusion"]:
        print(f"  原案号 {core['original_case_no']} 追溯到改变结论的来源证据: "
              f"{ev['source_evidence_record_id']} {ev['source_evidence_ref']}")
    fin = core["final_decision"]
    print(f"  晚些补签后决定书 {fin['decision_no']}: {fin['verification']['verdict']} "
          f"许可可用={fin['access_usable']} 门控={fin['gate'].get('allowed')}")

    line("三条指定重办/核计")
    print(f"  [1] 干净重办 新案号 {clean['original_case_no']}: "
          f"{clean['decision']['verification']['verdict']} "
          f"独立同意={clean['count']['consent_branches']} 许可可用={clean['decision']['access_usable']}")
    print(f"  [2] 同源重放 {same['original_case_no']}: "
          f"来源分支={same['audit_group_count']} 独立同意={same['count']['consent_branches']} "
          f"-> 不能当两支; {same['decision']['verification']['verdict']}")
    print(f"  [3] 丙回避 {recusal['original_case_no']}: "
          f"丙入计={recusal['bing_inclusion']} counted={recusal['bing_counted']} "
          f"独立同意={recusal['count']['consent_branches']} -> "
          f"{recusal['decision']['verification']['verdict']}")

    all_checks = [c for s in bundle["scenarios"].values() for c in s.get("checks", [])]
    failed = [c for c in all_checks if not c["ok"]]
    line("产物")
    print("  summary :", summary_path)
    print("  report  :", report_path)
    print(f"  检查合计 {len(all_checks)} 项，失败 {len(failed)} 项")
    if failed:
        for c in failed:
            print("  FAILED:", c["check"])
        return 1
    print("  全部通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
