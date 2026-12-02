# E1/E2 插桩副本差异清单与证据效力分级标注（GPT-WB-20261202-18 / S4；GPT-WB-20261202-19 / E8 增补）

> **授权第 S4 点的落地文档**：E1/E2 必须明确区分故障窗口、`delay_hook` 必须是有效注入点。
> 本文件随 E1–E8 证据一并提交，供 Muse 复审核对被测副本与真实冻结模块的差异。
> **第三批增补（GPT-WB-20261202-19）**：新增 §8 E8 写失败三子用例的证据效力分级标注。

## 1. 证据效力分级总表

| 用例 | 被测对象 | evidence_grade | 效力声明 |
|---|---|---|---|
| E1（`BEGIN IMMEDIATE`→`INSERT` 窗口崩溃） | **插桩副本**（分叉路径 A） | `mechanism-simulation-instrumented-copy` | 只证明事务机制正确性：窗口内 kill -9 后无部分状态残留。**不是**生产宿主崩溃测试 |
| E2（`INSERT`→`COMMIT` 窗口崩溃） | **插桩副本**（分叉路径 B） | `mechanism-simulation-instrumented-copy` | 同上 |
| E3–E7、E8a、重建演练、Job B | **真实冻结模块**（`frozen_ref/review_auth_ed25519.py::PersistentStore`，SHA `61655d32…`） | `evidence-grade-real-module` | 直接导入真实模块，真实表 `nonces`/`idem`，`synchronous=FULL`（E8a 的只读故障为真实 SQLite `query_only` 路径） |
| E8b（ENOSPC 隔离模拟） | 真实冻结模块 + **模拟物理成因** | `mechanism-simulation-fault-injected` | 错误类别与失败语义是**真实 SQLite `SQLITE_FULL`**（`OperationalError: database or disk is full`）；仅物理成因（磁盘空间）以 `PRAGMA max_page_count` 在隔离的 ~20 KB 测试库内模拟，宿主磁盘从不填满。**R-B0（GPT-WB-20261202-20）**：已删除 `journal_mode=DELETE` 切换，E8b 全程保持与生产一致的 WAL 模式（Muse 19-A 分项 B P1/P7 与协调员独立探针证实 WAL 下同一封顶产生逐字相同的 SQLITE_FULL，扩展码 13）；**R-B1**：E8b 自身断言已补入多行事务原子性（SQLITE_FULL 后回滚无部分行）与恢复后重放拒绝 |

## 2. E1/E2 故障窗口区分（S4 核心）

Muse 裁定原脚本 E1/E2 走同一代码路径（子进程总在 `INSERT` 后写 marker），E1 窗口从未被行使、`delay_hook` 为死代码。本轮整改：

| 用例 | 窗口常量 | 子进程实际执行路径 | marker 位置 | 预期崩溃后状态 |
|---|---|---|---|---|
| E1 | `begin-insert` | `BEGIN IMMEDIATE` → **enter marker → sleep(delay) → armed marker → sleep(60)** →（到达才执行）`INSERT` → `COMMIT` | `BEGIN IMMEDIATE` 之后、`INSERT` 之前 | 事务回滚，nonce 不存在；重启后可重新提交 |
| E2 | `insert-commit` | `BEGIN IMMEDIATE` → `INSERT` → **enter marker → sleep(delay) → armed marker → sleep(60)** →（到达才执行）`COMMIT` | `INSERT` 之后、`COMMIT` 之前 | WAL 未提交，nonce 不存在；无半行残留 |

两窗口由 `CHILD_CRASH` 中 `if window == "..."` **显式分叉**，不再共用同一路径。父进程等待 **armed marker** 才 SIGKILL，确保崩溃发生在窗口内。

## 3. delay_hook 有效性证据（S4）

`register_nonce` 原 `delay_hook` 参数从未被调用。本轮整改后：

- 子进程在窗口入口写 `marker0`（含 `t0`），`time.sleep(delay)` 后写 `marker1`（含 `t1` 与 `delay`），再长睡眠等待 kill。
- 父进程读取两 marker，**实测 `t1 - t0 >= 0.8 × delay`** 才判定注入有效；否则用例失败。
- 证据 JSON 每例记录 `window`、`marker_enter`、`marker_armed`、`delay_hook_seconds`。

本地实测（合成数据，2026-12-02）：

| 用例 | window | t1-t0（秒） | 设定 delay | 判定 |
|---|---|---|---|---|
| E1 | `begin-insert` | 0.3019 | 0.30 | 有效 |
| E2 | `insert-commit` | 0.3016 | 0.30 | 有效 |

## 4. 插桩副本与真实冻结模块的差异清单（完整性声明）

插桩副本 = 真实冻结模块写路径 + **且仅**以下注入，其余逐字节引用同一 `PersistentStore` / 真实表 `nonces`：

| # | 注入点 | 注入内容 | 目的 |
|---|---|---|---|
| 1 | `BEGIN IMMEDIATE` 与 `INSERT` 之间（E1） | `time.sleep(delay)` + 双 marker + 父进程 SIGKILL | 制造 E1 窗口：事务已开始、行未写入 |
| 2 | `INSERT` 与 `COMMIT` 之间（E2） | 同上 | 制造 E2 窗口：行已写入但事务未提交 |

- 注入仅存在于 `sqlite_v1_inject.py` 的 `CHILD_CRASH` 子进程路径；E3–E8 与 Job B 直接调用真实 `PersistentStore`，**不经过任何注入代码**。
- 子进程通过 `sys.path.insert(0, frozen_ref)` 导入的是 SHA 锁定的真实模块，非重写仿造（S3）。
- 证据 JSON 中每个用例的 `evidence_grade` 字段与本表一一对应。

## 5. 与生产宿主验证的边界（不得混淆）

| 维度 | V1 验证了 | V1 **未**验证 |
|---|---|---|
| 崩溃窗口 | 事务原子性机制（插桩副本，E1/E2 已区分窗口） | 生产宿主进程崩溃/OOM/断电的真实时序 |
| 持久性 | `VACUUM INTO` 快照 + 恢复流程（真实模块） | 云磁盘/宿主的持久性与在线率 |
| 重放 | 真实 `PersistentStore` UNIQUE 约束拒绝 + fail-closed | 生产接收端端到端链路（联调属第 3 批） |
| 新鲜度 | E7 观测驱动的旧快照告警 | 24h 窗口在生产节拍下的实际暴露 |

「机制在云端隔离环境工作」≠「生产部署已验证」。生产部署批准属第 3 批（C-5/C-8），本轮不涉及。

## 6. 残余竞态标注（Muse §3.4）

接收端注册 idem 与审核方写 verdict 之间的秒级窗口内 DB 丢失 → 重建漏键。重建演练中：窗口内消息标记「未知」并**重新走验证流程而非默认接受**；该残余竞态的书面接受属 C-5（第 3 批），本轮仅标注。

## 7. 快照规范暂定声明

每小时 1 次、保留 31 份（24 小时 + 7 日）为 **C-4 暂定规范**，本轮授权明示**不代表批准生产部署或接受重放风险**。

**订正（GPT-WB-20261202-19 / M2、R-D3）**：本文件 §7 原文声称「证据 JSON 顶层 `snapshot_policy_note` 字段固化此声明」——该字段在 `evidence.json` 中**实际不存在**，属文档与实现不一致。订正后的事实：该暂定声明记录于暂存目录 `README.md` §4.1 末段与 workflow 文件头注释，证据 JSON 中无对应字段。本轮不新增该字段（避免为对齐文字而注入未验证元数据）；如需机器可读字段，列入后续维护清单。

## 8. E8 写失败三子用例的证据效力分级（GPT-WB-20261202-19 / R-E8a、R-E8b）

| 子用例 | 被测对象 | evidence_grade | 效力与边界 |
|---|---|---|---|
| E8a 只读写失败 | 真实 `register_nonce` + 真实 SQLite `query_only` | `evidence-grade-real-module` | 异常逃逸、无已接受状态、无部分提交；保留自第二批 |
| E8b ENOSPC 隔离模拟 | 真实 `register_nonce` + 真实 SQLite `SQLITE_FULL`（物理成因模拟） | `mechanism-simulation-fault-injected` | `OperationalError: database or disk is full` 为 SQLite 真实错误类别；填充写入与探测写入均被拒绝、种子行完好、完整性 ok、解除上限后可继续写入。**不是**真实宿主磁盘满。**R-B0（GPT-WB-20261202-20）订正**：原第三批版本的 `journal_mode=DELETE` 切换已删除（该前提「max_page_count 需回滘日志模式」经 Muse 19-A 实测不成立），现全程 WAL；R-B1 补入多行事务原子性与恢复后重放拒绝断言 |
| E8c 调用层 rejected 映射 | **测试调用层包装器** `harness_caller_register_nonce` | `test-harness-caller-contract` | 显式代码契约（非文字主张）：`True→accepted`；`False/IntegrityError→rejected(duplicate)`；**任何其他 `sqlite3.Error→rejected(write_failure_fail_closed)`**；4 场景（重复/新 nonce/只读/ENOSPC）实测映射匹配 |

**测试调用层契约 ≠ 生产调用层（不得混淆）**：E8c 的包装器是**测试专有代码**，仅证明「若调用方按此契约包装，则任何写失败都会映射为结构化 rejected」。**未来生产调用层**（生产接收端如何包装 `register_nonce`）是另一项尚未授权、尚未实现的工作（属第 3 批 C-5 范围）；本验证不以测试包装器冒充生产实现，生产调用层行为在本轮**未被验证**。
