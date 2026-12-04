# 数字卷宗受理与阅卷台（取证来源模拟）

这是一个零第三方依赖的 Python 标准库实现，用短文本块、文本目录和 JSONL 操作日志模拟卷宗盘。它把“受理端”和“阅卷端”分开：

- `forensic_desk/intake.py`：保全员/受理端。接收卷宗、计算物理清单哈希、绑定来源/卷代/可读范围/派生权限、生成唯一交接记录、构建写保护阅盘台或委托方 COW 层。
- `forensic_desk/review.py`：调查员/阅卷端。提出查件请求，返回原始块/页观察、日志重放条目、缺证结论和出处。
- `forensic_desk/ledger.py`：两端共用的只追加、哈希链记录簿。结论只新增，不覆盖。
- `forensic_desk/station.py`：第三方离线复核写保护阅盘台。
- `forensic_desk/cow.py`：每名调查员独立的一次性写时复制层。
- `forensic_desk/server.py`：可选的本地 JSON HTTP 两端接口。

## 先回答核心问题

看见一行时，不能只凭“阅卷器现在显示它”判断来源。本系统把结论分成不同证据类别：

| 状态/标识 | 含义 | 能否称为接盘原始行 |
|---|---|---|
| `PHYSICAL_PRESENT_AT_INTAKE` / `PHYSICAL_ORIGINAL` | 在接盘时的物理 `directory.idx` 中逐行核到，附行号、原始行和哈希 | 可以 |
| `REPLAYED_PRESENT` / `DERIVED_FROM_PHYSICAL_JOURNAL_REPLAY` | 由原始目录加未合并日志确定性重放得到，标识为 `DRV-REPLAY-<hash>` | 不可以；只能称旧应用重放/写回后可见 |
| `INVESTIGATOR_WORK_PRODUCT` | 只出现在某调查员私有 COW 上层，且不能由原始日志重放解释 | 不可以 |
| `INVESTIGATOR_FIRST_WRITE_PROVENANCED` | 已追加一条真实来源记录，证明是该调查员首次写入 | 不可以沿用原始存在证明 |
| `ABSENT_IN_AUTHORIZED_SCOPE` | 在当前授权块/页范围、物理目录和日志重放内未找到 | 只能作范围内缺证，不能断言范围外不存在 |
| `AUTHORIZATION_REQUIRED` | 范围或派生权限不足；不返回请求内容 | 需补授权 |

## 运行测试和完整故事

```bash
python3 -m unittest discover -s tests -v
python3 examples/run_story.py
```

测试覆盖：

1. 写保护阅盘台可被第三方重复核验，老阅卷器直接写回被阻止。
2. 未重放改名、日志重放名、调查员再次改名；旧结论记录不被后续写入覆盖。
3. 另一卷中先证明原始行存在，再为调查员首次写入补唯一来源记录。
4. 页范围收窄后，同一块/同一证据不交出邻页文本；旧台账记录也不保存可泄漏的页正文。
5. Alice/Bob 各自 COW 目录互不可见，写入不进原件。

示例盘已生成在 `disks/`：

```bash
python3 -m forensic_desk init-fixtures --out disks
```

## 受理时绑定了什么

一次收件只允许一条 `INTAKE` 交接书记录（案例内 ID 通常为 `REC-000001`），内容包括：

- `source`：来源/封存盘标识；
- `generation`：卷代和接盘快照；
- `signed_by`：保全员和签署交接书的委托人；
- `readable_blocks` / `all_blocks`：可读物理件和块范围，含 `DIRECTORY`、`JOURNAL`、`LAYOUT`、`BLK...`；
- `page_ranges`：可调页范围，`null` 表示不按页限制，`[]` 表示无页；
- `permissions`：准许的派生操作；
- 全部物理文件的路径、大小、SHA-256 清单及 `manifest_sha256`。

交接记录本身进入哈希链台账。之后扩权或缩小页范围只追加 `AUTHORIZATION_AMENDMENT`，并记录其引用的 `source_manifest_sha256`；来源和接盘清单不变。

## 两种采集方式

### A. 准许原始块外移：写保护阅盘台

受理时使用 `--mode write_protected_station`。系统只复制授权块和物理目录/日志到 `write_protected_station/`，随后将文件置为 `0444`、目录置为 `0555`，并生成：

- `handoff.record.json`：唯一交接书/无争议记录；
- `station-manifest.json`：导出件哈希；
- `directory.idx`、`operation_log.jsonl`：供第三方重复核验物理目录和原日志。

第三方不需要本系统的阅卷结论，可直接运行：

```bash
python3 -m forensic_desk verify-station runs/story/cases/1401-station/write_protected_station
# 或不用本项目代码，在阅盘台目录中独立执行：
sha256sum -c SHA256SUMS
```

要求实际写回 `directory.idx` 的老阅卷器不能直接在该台开盘：策略和只读权限都会返回
`LEGACY_DIRECT_OPEN_BLOCKED_WRITE_PROTECTED`。

### B. 卷留委托方：一次性 COW

受理时使用 `--mode custodian_cow`。原始卷复制到委托方侧 `vault/` 并置只读；调查员通过 `ReviewDesk` 或 HTTP API 请求。每名调查员得到：

```text
work/<investigator>/upper/
work/<investigator>/layer.json
```

老阅卷器只把 `directory.idx` 复制到该私有上层并重放、写回。每次写入留下：

- 写入路径；
- 复制上层前的下层哈希；
- 写入前/后哈希；
- 对应日志事务和重放结果哈希；
- 操作人、时间和台账记录 ID。

此模式默认不给 `read_raw_content` / `export_raw_blocks`，因此不向调查员交出原始块正文，也不承诺异地复验盘的物理布局；物理哈希核验结果会明确给出
`offsite_physical_reverification=false`。

## 哪些请求必须补授权

以下情况返回 `AUTHORIZATION_REQUIRED`，由保全员追加授权，而不是自动放行：

- 请求不在 `readable_blocks` 中的块或 `page_ranges` 外的页；
- COW 模式中请求原始块/页正文或外带原始块；
- 调查员再次改名、新增行等新的写入操作：需要 `write_work_copy`；
- 在写保护台直接执行写回，或未选择 COW 通道却要求受管写回；
- 没有 `replay_journal` 权限却要出具完整缺证结论；
- 页范围变更后访问邻页；可追加 replacement page scope，但不能改接盘来源。

日志重放和老阅卷器首次在 COW 中重放写回属于受理时可预授的派生操作；调查员后续主动改名/写行被建模为新的写入，默认不授。

补授权示例：

```bash
python3 -m forensic_desk amend \
  --case-dir runs/story/cases/1401-cow \
  --target investigator-alice \
  --by 保全员甲 \
  --reason "委托人补准一次性 COW 改名" \
  --add-permission write_work_copy
```

## 常用 CLI

```bash
# 受理：COW，授权目录、日志和三个块，页范围 P100/P201/P301
python3 -m forensic_desk intake \
  --case-dir /tmp/case-1401 \
  --disk disks/case-1401 \
  --case-id CASE-1401 \
  --source "虚构盘 SN-1401" \
  --generation "G1" \
  --signed-by "保全员甲/委托人乙" \
  --mode custodian_cow \
  --blocks DIRECTORY,JOURNAL,LAYOUT,BLK100,BLK200,BLK300 \
  --pages P100,P201,P301

# 查物理旧名 / 日志重放名 / 缺证
python3 -m forensic_desk entry --case-dir /tmp/case-1401 --as alice \
  --name 未重放改名-旧名.txt
python3 -m forensic_desk entry --case-dir /tmp/case-1401 --as alice \
  --name 日志重放-新名.txt
python3 -m forensic_desk absence --case-dir /tmp/case-1401 --as alice \
  --name 不存在.txt

# 老阅卷器在私有 COW 层开盘
python3 -m forensic_desk open-legacy --case-dir /tmp/case-1401 --as alice

# 补 write_work_copy 后再次改名
python3 -m forensic_desk rename --case-dir /tmp/case-1401 --as alice \
  E100 调查员再次改名.txt

# 取旧结论/出处并验证哈希链
python3 -m forensic_desk record --case-dir /tmp/case-1401 REC-000004
python3 -m forensic_desk provenance --case-dir /tmp/case-1401 --as alice REC-000004
python3 -m forensic_desk verify-ledger --case-dir /tmp/case-1401
```

## HTTP 两端

启动本地服务：

```bash
python3 -m forensic_desk serve --cases-root runs/http-cases --port 8765
```

受理端：

```bash
curl -sS -X POST http://127.0.0.1:8765/intake/cases/demo \
  -H 'Content-Type: application/json' \
  -d '{
    "disk_path": "/workspace/disks/second-volume",
    "source": "SN-2",
    "generation": "G3",
    "signed_by": "委托人丙",
    "collection_mode": "custodian_cow",
    "readable_blocks": ["DIRECTORY","JOURNAL","LAYOUT","BLK001"],
    "page_ranges": ["P001","P002"]
  }'
```

补原始页读取授权（COW 默认只给逻辑结果，不给原始正文）：

```bash
curl -sS -X POST http://127.0.0.1:8765/intake/cases/demo/amendments \
  -H 'Content-Type: application/json' \
  -d '{
    "target_investigator": "reviewer-d",
    "authorized_by": "委托人丙/保全员",
    "reason": "准许在委托方屏前观察 P001 原始页，但不外带块",
    "add_permissions": ["read_raw_content"]
  }'
```

阅卷端：

```bash
curl -sS -X POST http://127.0.0.1:8765/review/cases/demo/requests \
  -H 'Content-Type: application/json' \
  -H 'X-Investigator: reviewer-d' \
  -d '{"kind":"page","page_id":"P001"}'
```

共享记录：

```text
GET /cases/demo/records/REC-000001
GET /review/cases/demo/provenance/<record-or-urn>?as=reviewer-d
GET /verify-station?path=<bundle-dir>
```

HTTP 响应中的 `disclosure.text` 是当前授权下可显示的原始正文；`conclusion` 会入台账，但原始页/块正文刻意不写入台账，只写哈希和出处。这样页范围事后收窄时，旧结论不能通过台账副本继续交出邻页。

## 证据来源复议：匿名关系、签阅门槛与脱敏决定书

在受理/阅卷基座之上，`forensic_desk/reconsideration.py` 实现本轮“证据来源复议”：三份经旧阅卷设备提出的匿名异议，被证据整理台绑定到实际 `INTAKE` 接盘记录、当时授权范围与所据原始观察（共享 `DERIVED_EVIDENCE` 重放记录 / 物理目录行结论 / `RAW_OBSERVATION` 原始页），按**来源键**而非异议文字哈希归并；`forensic_desk/recon_scenario.py` 编排全部情节，`examples/run_reconsideration.py` 一键演练并产出 `runs/reconsideration/`（含 `summary.json` 与主持/操作侧 `RECONSIDERATION_REPORT.md`）。

```bash
python3 examples/run_reconsideration.py
python3 -m unittest discover -s tests -v   # 含 tests/test_reconsideration.py（12 个测试）

# 晚些补签后，按原案号查清是哪份来源证据改变了结论：
python3 -m forensic_desk recon-trace --case-no CASE-1401 --root runs/reconsideration

# 从“实际决定书”核证会期结束时下一步查阅许可是否已能用：
python3 -m forensic_desk recon-verify \
  --decision runs/reconsideration/core-case-1401/recon/decisions/DEC-RECON-2026-0001-01.public.json
```

规则与产物：

- 匿名代号 `ANON-xxxxxxxx` 与调查员工作区/叙事标签（甲/乙/丙）的映射只存主持封闭卷宗 `recon/chair/identity_map.json`（文件 0600、目录 0700）；`recon/source_relations.public.json` 只含匿名相关关系与独立性依据（公开件 0644）。
- 同源判定使用绑定的来源键：重放为 `replay:<DRV-REPLAY-...>`（引擎、目录哈希、日志哈希、输出哈希、事务集一致），物理行为 `physical-row:<目录哈希>:L行号:<原始行哈希>`，原始页为 `raw-page:<evidence_urn>`。相同异议文字绑定到不同现场时记入 `same_text_different_scene`，**绝不按文字哈希合并**。
- 诉求办理方式二选一：演练选定**每位阅卷人单独签阅**（`individual_signoff`）；引擎同时支持 `joint_confirmation`——同源人联名给出一份共同签署件，由一个主持确认时段受理。
- 正式门槛：至少两条**相互独立的原始观察**给出已知情同意。同源关系揭晓前作出的旧票，在关系更正后不溯及为已签阅；个别签阅方式下，同源组须等涉及的阅卷人均知悉当前关系、完成知情更正签阅并经主持时段校核，该支方可计。主持确认时段是稀缺资源（核心会议收尾只剩 1 个时段，只够校核甲的单独签阅或受理一个联名件）。
- 主持席独立管理回避关系（`RECUSAL_RELATION` 台账记录 + `chair/recusals.json`）：回避阅卷人即便已签阅，旧票也判 `EXCLUDED_RECUSAL` 不计入本次表决；其投票与签阅记录仍原样保留在哈希链。
- 每次核计追加 `BALLOT_COUNT`，发布 `DECISION` 决定书（`recon/decisions/DEC-*.public.json|md`）；通过时追加 `NEXT_STEP_PERMIT` 令牌。`NextStepGate.check` 与 `ReconsiderationRoom.verify_published_decision` 用哈希链、文书哈希、记录链接和**按计数记录序号的时点重放**核证文书真实性与许可可用性——补签之后仍能核验会期结束时那份旧决定书自身的结论。
- 公布的决定书只含匿名分支/代号、证据标识与入计判定码，不含初始投票人身份、原卷正文、作者名或不同调查员的工作内容；演练脚本对全部公开件做秘密词扫描，测试覆盖篡改决定书被拒、无许可门控拒绝等。

演练结论（每次运行新案号/代号随机，核心主场案号固定为 `RECON-2026-0001` / 原案号 `CASE-1401`）：

| 场景 | 案号 | 核证结果 |
|---|---|---|
| 主场会议：甲同意、乙反对、丙同意；原签阅后审计确认甲/乙同一次重放、丙独立；甲乙读来源说明后均确认本支同意；仅剩一个主持时段 | `RECON-2026-0001`（原案号 `CASE-1401`） | 会期结束决定书 `-01` 为 **FAIL、下一步许可不可用**（仅丙 1 支同意；乙的更正签阅未及校核）。乙晚些补签并经主持校核后，`-02` 为 **PASS、许可可用**；`recon-trace CASE-1401` 定位改变结论的共享证据 `REC-000006 / DRV-REPLAY-2a168eec15ec8adb` |
| 用可新填案号重办两条均合格、无来源争议的同意（两份意见文字相同、来源不同） | `CASE-CLEAN-<随机>` | **PASS**：2 个独立分支知情同意，决定书核证许可可用，门控放行并实际完成下一步来源查阅 |
| 只把两份意见的来源改为同一次日志重放 | `CASE-SAMERPLAY-<随机>` | 审计归并为 **1 个来源分支**，独立同意仅 1 支，**不能当两支使用**，**FAIL**、许可不核发 |
| 把独立观察恢复、只让主持发现丙须回避（丙已签阅） | `CASE-RECUSAL-<随机>` | 丙旧票 `EXCLUDED_RECUSAL` 不计入；有效同意仅甲 1 支（乙反对），**FAIL** |
| 对照方式：同源人联名一份确认 | `CASE-JOINT-<随机>` | 一个时段受理甲/乙联名件 + 丙独立支 = 2 支，会期结束即 **PASS**；第二个联名件因无时段被拒 |

## 不可变性

`ledger.jsonl` 的每条记录包含：

```json
{
  "seq": 4,
  "id": "REC-000004",
  "type": "CONCLUSION",
  "prev_hash": "...",
  "hash": "..."
}
```

修改任何旧结论都会破坏后续 `prev_hash` / 记录哈希校验。调查员再次改名后，旧的
`PHYSICAL_PRESENT_AT_INTAKE` 结论仍保存接盘时原始行；新事实产生新的 `WORK_WRITE` 和
`CONCLUSION` 记录。

## 模拟边界

这里的“签名交接书”“写保护”和“委托方/调查员隔离”是可运行的程序策略与文件权限模拟，不是真实 PKI、WORM 存储或操作系统用户隔离。真实取证部署应替换为：委托人/保全员数字签名、独立保管账户、WORM/对象锁、安全取证镜像、可信时间戳和正式鉴权服务。本项目证明的是来源分类、授权判定、COW 隔离和不可变结论的数据流。
