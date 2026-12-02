# dir-retire — 引用安全的目录退役工具

输入**文件区间、共享块、活动快照、删除期限**四类信息，由**实际引用的并集**
决定哪些磁盘区间允许释放；生成人可读的退役计划与真实磁盘镜像文件，在真实
文件上完成写盘、短写重试与读回校验，并为**逐区间处理**和**整盘覆盖**两种
策略分别产出可独立验证的凭据（哈希链收据 / 整盘证书，可选 HMAC 签名）。

> 安全底线：任何仍被活文件、活动快照、外部持有者或“删除期限未成熟”的已删
> 文件引用的块，都不会出现在计划区间里；计划执行前重新校验输入指纹与磁盘
> 指纹，每个区间写入前再次核对当前引用与内容哈希。**快照仍在使用的区间在
> 任何路径下都不会被误删。**

- 纯 Python 3.11 标准库，无第三方依赖。
- 一键演示：`./run_demo.sh`（或 `python3 -m retire demo`）→ 38 项检查全部通过，
  产物在 `out/demo-<时间戳>/`，含 `DEMO_REPORT.md` 与 `demo-result.json`。
- 自动化测试：`./run_tests.sh`（22 个 unittest，含完整 demo 集成测试）。

---

## 1. 快速开始

```bash
# 1) 一键端到端演示（构建场景 → 计划 → 执行 → 三类失效实验 → 两种凭据）
./run_demo.sh

# 2) 或手工分步操作
python3 -m retire scenario --dir /tmp/scn --kind main     # 生成真实 disk.img + inputs.json
python3 -m retire plan     --inputs /tmp/scn/inputs.json  # 生成 plan.json + plan.md
python3 -m retire execute  --plan /tmp/scn/plan.json      # 逐区间擦除 + 收据
python3 -m retire verify   --plan /tmp/scn/plan.json \
    --receipts /tmp/scn/receipts.jsonl --disk /tmp/scn/disk.img
```

也可以用仓库根目录的启动器：`python3 /workspace/retire.py <命令>`。

故障注入与签名：

```bash
python3 -m retire execute --plan plan.json \
    --fault random-short:20261203:1:128 \
    --sign-key signing-key.bin
python3 -m retire verify --plan plan.json --receipts receipts.jsonl \
    --disk disk.img --sign-key signing-key.bin
```

`--fault` 取值：`none`（默认 os.pwrite）、`short:<每调用最多字节>`、
`random-short:<种子>:<最小>:<最大>`、`zero`（零进度写层）、`eio[:N]`。

---

## 2. 输入模型（`inputs.json`）

完整样例见 [`examples/inputs.main.json`](examples/inputs.main.json)。四个输入：

| 字段 | 含义 |
|---|---|
| `files[]` | 目录中的文件：`path`、`state`（`live`/`deleted`）、`deleted_at`、`extents[]`（`{start,length}` 块区间） |
| `shared_blocks[]` | 共享/去重块清单：`block`（或 `start/length`）、`holders[]`（`"file:/path"`、`"snapshot:id"`、`"external:id"` 或对象）、可选 `refcount` |
| `snapshots[]` | 活动快照：`id`、`active`（默认 true）、`pinned[]` 区间 / `pinned_blocks[]` |
| `deletion_deadline` | 删除期限（UTC ISO-8601）。已删文件只有满足 `deleted_at <= deletion_deadline` 才算“期限成熟”，其块才可释放 |

`disk` 描述真实磁盘文件：`path`（相对 manifest 目录解析）、`block_size`、
`size`（须为块大小整数倍）。

### 引用判定规则（fail-closed，取并集）

1. **文件 extent**：每个文件的每个块区间登记一个 `file:<path>` 持有者，
   生命周期状态取自 `files[]`。
2. **共享块表**：显式持有者并入同一引用图；其中 `file:` 持有者会**继承
   `files[]` 中的 live/deleted 与 `deleted_at`**（否则字符串引用会被误判为
   活引用）。声明的 `refcount` 与持有者列表不一致时产生 warning，但仍按
   列表并集判定（多引用只可能更保守）。
3. **活动快照**：钉住的块登记 `snapshot:<id>`，无论对应文件是否已删除。
4. **分类**：块只要存在任一下列引用即 **pinned（保护）**：
   - 活文件（或状态未知 / 已删但缺 `deleted_at`）；
   - `deleted_at > deletion_deadline` 的期限未成熟删除文件；
   - 活动快照；外部持有者。
   其余块为 **eligible**：要么无任何引用（空闲块），要么所有持有者都是
   期限成熟的已删文件。
5. 相邻 eligible 块合并为最大块对齐区间 `[start_lbn, end_lbn)`。

### 演示场景的块图（24 × 4096 B）

| LBN | 引用 | 判定 |
|---|---|---|
| 0,1,8 | 活文件 `/srv/app/bin/app` | 保护 |
| 2,3,12 | 活文件 `/srv/app/data.db`（12 同时在共享表与已删 export 共享） | 保护 |
| 4 | 活文件 `/etc/retire/retire.conf` | 保护 |
| 5,6 | 已删成熟 `/trash/old-audit.log`（2026-10-01 ≤ 期限 11-20） | **释放 I0 `[5,7)`** |
| 7 | 已删但 `deleted_at=2026-11-25 > 期限`（保留期未到） | 保护（期限闸门） |
| 9,10,11 | 已删成熟 `/trash/old-export.bin` | **释放 I1 `[9,12)`** |
| 13 | 共享表：两个均已删成熟的文件（audit + export） | **释放 I2 `[13,14)`** |
| 14 | 共享表：`snap-base` + 已删 audit；快照钉住 | 保护 |
| 15 | `snap-base` 与 `snap-weekly` 双快照 | 保护 |
| 16,17 | `snap-weekly` | 保护 |
| 18 | `snap-base` | 保护 |
| 19,20 | 已删成熟 `/trash/old-snap-like.dat` | **释放 I3 `[19,24)`** |
| 21,22,23 | 无引用空闲块 | （并入 I3） |

结果：4 个区间、11 块（45056 B）可释放；13 块受保护。

---

## 3. 可读的退役计划

`plan` 命令同时写出：

- `plan.json` — 机器可读的完整计划；
- `plan.md` — 人读 Markdown：元数据、指纹、引用汇总、区间表、保护块表、
  验证命令。

计划与执行前状态绑定三个指纹：

- `request.inputs_digest`：规范化 JSON（排序键、紧凑分隔）下整个 manifest
  的 SHA-256 —— 文件 / 共享块 / 快照 / 期限任一语义变化都会改变；
- `disk.disk_digest`：计划时全部块 SHA-256 叶子的 Merkle 根；
- 每个区间的 `before_hash`（区间原始字节的 SHA-256）与逐块 `block_hashes`。

`validate` / 执行前校验会：重算输入指纹；重读磁盘比对 Merkle 与逐块哈希
（定位变化 LBN）；用**当前**输入重跑引用分析并检查每个计划区间是否仍全部
可释放。报告给出机器码原因：`INPUTS_CHANGED`、`DISK_CONTENT_CHANGED`、
`NEW_SNAPSHOT_PIN` / `REFERENCE_SAFETY_VIOLATION`。

---

## 4. 执行与验证凭据

### 4.1 逐区间处理（`--strategy pointwise`，默认）

每个区间的执行序列：

1. 计划级新鲜度校验（不过则零写中止：`plan_invalid` / `refused`）；
2. 用当前 manifest 重算引用图，写前逐块再核对（最后一道引用闸门）；
3. 重读区间并比对 `before_hash`（内容绑定）；
4. `DiskImage.write_all_at` 循环 `os.pwrite`，**处理底层短写**（返回少于
   请求即继续推进；返回 0 / 错误则中止，绝不死循环或假成功）；
5. `fsync`，然后整区间读回逐字节比对填充模式；
6. 签发密封收据 `receipts/<Ixx>.json` 并追加 `receipts.jsonl`。

收据含：区间范围、写前/写后哈希与逐块哈希、写入统计（系统调用数、短写
次数、fsync、读回结果、写层名称）、当时引用依据、`prev_receipt_hash`
哈希链、`receipt_hash`（对除密封字段外全部字段的规范哈希），可选
HMAC-SHA256 `signature`。

执行报告 `execution-report.json` 还包含 `preservation.checks`：对计划中
**每个保护块**执行后重算哈希并与计划期指纹逐一比对——这就是“快照区间
未被误删”的直接凭据。

独立验证：

```bash
python3 -m retire verify --plan plan.json --receipts receipts.jsonl \
    --disk disk.img [--sign-key key.bin]
```

它重算收据自哈希与链链接 / HMAC、核对磁盘当前字节等于收据 `after_hash`
与填充模式、把收据 `before_hash` 与计划绑定、并复核全部保护块哈希。
任何篡改 / 不匹配 → `ok: false`、退出码 1。

### 4.2 整盘覆盖（`--strategy whole-disk`）

适用于整卷报废：manifest 中**零** pinned 块时计划才 `admissible=true`。
执行时记录整盘前 SHA-256/Merkle → 分块循环覆写（同样短写重试）→ fsync
→ 全文件读回校验 → 签发单张 `whole-disk-certificate.json`（前/后整盘
哈希、逐块后哈希、写入统计、证书自哈希 + 可选 HMAC）。

若磁盘仍有快照/活文件引用，引擎直接 **refused**，写出
`whole-disk-refusal.json` 且磁盘哈希前后不变（演示场景 06 实测）。

---

## 5. 三类失效与凭据演示（`demo` 实测，38/38 通过）

最新一次运行产物：`out/demo-<时间戳>/`（重跑会生成新时间戳目录；
下表数字为固定种子下的确定性结果）。

| 实验 | 注入/变更 | 工具行为与实测证据 |
|---|---|---|
| E0 标准逐区间 | 真实 os.pwrite | 4 区间全部完成，释放 11 块/45056 B；13 保护块全部哈希不变；收据链 + HMAC 验证通过；CLI `verify` 退出 0 |
| E1-1~3 底层短写 | 随机短写层（每次 pwrite 上限 1–128 B） | 746 次系统调用中 742 次短返回，重试后全部读回通过、保护块完好 |
| E1-4 零进度写层 | 底层始终返回 0 | 首个区间即在 `write` 阶段 `aborted`，不产生任何收据文件 |
| E1-5 朴素写对照 | 同一短写层上只发一次 `pwrite` | 只写入 128/8192 B，残留 8028 个非零字节——证明无重试+读回不能出凭据 |
| E1-6~8 短写致计划失效 | 把 E1-5 的部分短写视为崩溃/非重试写者造成的盘上变更 | 原计划校验报 `DISK_CONTENT_CHANGED` 并定位 LBN 5；执行 `plan_invalid` 拒绝追加写入；重计划后完成擦除与验证 |
| E2 块内容变更 | 计划后改写 LBN 10（计划区间 I1 内） | 校验报 `DISK_CONTENT_CHANGED: blocks [10]`；执行 `plan_invalid` 且尝试前后整盘 SHA-256 相同（零写）；重计划后执行+验证通过，LBN10 最终为全零 |
| E3 快照新增 | 计划后加入 `snap-new` 钉住 `[22,24)` | 校验同时报 `INPUTS_CHANGED` 与 `NEW_SNAPSHOT_PIN ... LBNs [22,23]`；执行 `refused`，22/23 与原始基线逐字节相同；重计划把末区间收缩为 `[19,22)`；执行后旧/新全部 15 个快照块 preservation 全通过 |
| E4 整盘覆盖 | 完全退役卷（8 块、无快照） | 证书绑定不同的 pre/post 整盘 SHA-256（pre `f053d5dc…` → post `c3502047…`，即全零），证书自哈希 + HMAC 与独立 `verify` 均通过 |
| E5 整盘拒绝 | 在含 13 保护块的主磁盘上请求 whole-disk | 计划 `admissible=false`；执行 `refused`，磁盘文件 SHA-256 前后一致；`whole-disk-refusal.json` 留痕 |

结构化结果见 `demo-result.json`（每条 check 的 id/名称/ok/detail），
叙述报告见 `DEMO_REPORT.md`，凭据对比见
`evidence/credential-comparison.md`。

---

## 6. 两种策略各自能给出的验证凭据

| 维度 | 整盘覆盖 Whole-disk | 逐区间 Pointwise |
|---|---|---|
| 作用范围 | 整个磁盘文件，无差别覆写 | 仅引用分析证明可释放的块区间 |
| 凭据产物 | 1 张 `whole-disk-certificate.json` | 每区间 1 张收据 + `receipts.jsonl` 哈希链（+ HMAC） |
| 凭据粒度 | 整盘前/后 SHA-256 + Merkle，一条全局凭据 | 每区间前/后哈希、逐块哈希、写入统计、引用依据、链上位置 |
| 快照/共享块并存 | 要求零引用，否则拒绝执行 | 天然跳过全部 pinned 区间，并对保护块逐一出“未变更”证据 |
| 短写/故障 | 重试 + 全文件读回后才发证 | 每区间重试 + 区间读回，成功一张签一张；故障区间不发证 |
| 计划失效 | 同一套输入/磁盘指纹校验 | 同一套校验 + 写前逐区间引用/内容二次核对 |
| 独立验证 | 重算当前整盘哈希比对证书 | 逐收据重算哈希/链/签名 + 磁盘后态 + 计划前绑 + 保护块比对 |
| 能证明 | 整卷在某时刻被整体覆写（合规退役留痕） | 哪些精确区间被擦、擦成什么、哪些区间被保留且未变 |
| 不能证明 | 各区间原有内容（只有聚合前指纹）；会摧毁快照数据 | 不提供“整盘每字节都被覆写”的单一全局声明（但“释放区间全擦 + 保护区间全留”的并集覆盖全部块） |

---

## 7. CLI 参考

```
python3 -m retire scenario --dir DIR [--kind main|decom]
python3 -m retire plan     --inputs inputs.json [--strategy pointwise|whole-disk]
                            [--plan plan.json] [--fill-byte 0]
python3 -m retire validate  --plan plan.json [--inputs inputs.json]   # 有效退出 0 / 失效 3
python3 -m retire execute   --plan plan.json [--inputs ...] [--disk ...]
                            [--artifacts-dir DIR] [--fault SPEC] [--sign-key KEY]
                            # 完成 0；计划失效/安全拒绝 2；执行中止 4；用法错误 1
python3 -m retire verify    --plan plan.json [--receipts receipts.jsonl]
                            [--certificate cert.json] [--disk ...] [--sign-key KEY]
python3 -m retire demo      [--out DIR]
```

## 8. 测试与代码结构

```bash
./run_tests.sh        # 22 tests：引用判定、期限闸门、共享块、重复条目拒绝、短写/零写、
                      # 内容变更、快照新增、整盘证书、篡改检测、CLI、完整 demo
```

```
retire/
  model.py        # 规范 JSON、SHA-256、时间解析、manifest/JSONL IO
  disk.py         # 真实磁盘文件 pread/pwrite/fsync；短写重试；故障写层
  references.py   # 引用图并集、期限闸门、区间合并、冲突检测
  plan.py         # 计划构建、指纹绑定、validate_plan 新鲜度校验
  credentials.py  # 收据/证书密封、哈希链、HMAC 验证
  execute.py      # pointwise / whole-disk 执行引擎 + verify_credentials
  report.py       # plan.md / validation Markdown 渲染
  scenario.py     # 确定性主场景与完全退役场景（真实 disk.img）
  demo.py         # 6 组实验 + 38 项断言 + DEMO_REPORT/凭据对比
  cli.py          # 命令行
tests/            # unittest 套件（_helpers.py + 4 个测试模块）
examples/         # inputs.main.json / inputs.decom.json 输入样例
run_demo.sh / run_tests.sh / retire.py
```

## 9. 安全设计要点与边界

- **真实磁盘文件**：所有读写都作用于普通文件（可 `ls -l`/`sha256sum` 检查），
  不是内存模拟；故障注入位于写系统调用边界（可配置短写/零写/EIO），
  数据仍落入真实文件并被读回。
- **纵深防御**：计划指纹 → 执行前全量校验 → 每区间写前引用重查 →
  写前内容哈希绑定 → 写后逐字节读回 → 执行后保护块哈希复核。
- **失败语义**：任何校验/写入/读回失败都中止后续写入，已完成区间保留
  收据，失败区间不签发成功凭据；不存在“静默短写导致假成功”。
- **时间语义**：`deletion_deadline` 是已删文件的保留成熟 cutoff
  （`deleted_at <= deadline` 才可释放）；`now` 仅作场景时钟记录，
  所有时间比较使用带时区的 UTC。
- **已知边界**：本工具的引用输入来自 manifest（文件 extent / 共享表 /
  快照清单），不直接扫描文件系统元数据；生产接入时应由真实 FS/快照
  子系统生成该 manifest。HMAC 密钥由调用方管理（demo 每次生成临时密钥）。
