# PRD: repo-harness v0.43 — “鲁大师”式架构体检台、OAR 异步闭环与核心域减法重构

> **Slug**: architecture-steward-oar-refactor
> **Created**: 2026-12-10 08:15
> **Updated**: 2026-12-10 08:15
> **Baseline**: `origin/main@615abe6`（`repo-harness@0.42.0`，接续 `2026-12-10` 控制台 5 页减法计划 `#4239`）
> **Upstream Dependency**: `archctx@0.21.0` / `archctx-contracts@0.21.0`
> **Source Spec**: `docs/spec.md`
> **Tier**: standard

## AI Quick-Read Card

- **Problem**: `repo-harness` 定位是开发者的“本机开发环境与架构健康配置管家（鲁大师）”，而非 IDE 或电路板监控台。当前 `main@615abe6` 存在四大偏离：(1) `desktop/app/features/architecture`（8,152 行）将 `map / layers / sequence / topology / modules / history / refactor` 7 个专业视图平铺为一级 Tab，默认全量渲染 84 节点与 277 条边，对普通 Vibe Coding 用户造成严重视觉过载；(2) `@botiverse/oar@0.140.0` 仅用于安装探测与评审宿主，架构页发现违规后未打通 OAR 一键抛给外部 Coding Agent 修复并自动灭红灯的闭环；(3) `src/*/architecture`（10,319 行）重复包装 `archctx` 校验且每次轮询连环派生子进程，三套边界检查并存并在 `#4237` 触发 `main` CI 故障；(4) 5 页减法计划（`#4239`）尚留有大量已砍页面的前后端死代码，`board` 域膨胀至 41,199 行。
- **Users**: 使用 Claude Code、Codex、Antigravity、Pi 等工具进行 Vibe/Agentic Coding 的个人开发者与小团队。
- **Platform**: Bun CLI（`rh`）、`operator serve`（`127.0.0.1:4318`）、NSH/React 桌面控制台、`@botiverse/oar@0.140.0`、`archctx@0.21.0` 本机全局单例守护进程。
- **P0 surface**: 三层渐进式架构体检页（天气预报首屏 + 病灶局部自动选图 + 自动灭灯）、`POST /api/v1/architecture/repairs`（经 OAR 唤醒外部 Agent）、`archctx@0.21.0` 全局单例客户端接入、单一声明式边界检查（根治 `#4237`）、5 页减法全栈收尾与 `board` 四子域拆分。
- **Core metric**: 用户打开架构页 `<= 3 秒` 即可看懂健康状态（晴天/黄灯/红灯）与问题归属；点击“交给 Agent 修复”后 `0` 手动终端粘贴即可经 OAR 投递修复包，修复完成后红灯 `100%` 自动熄灭；全仓生产源码从 ~22.1 万行净减至 `<= 16.5 万行`。
- **Hard constraint**: **严禁在 `repo-harness` 内置编码终端**；**严禁在 UI 上提供架构模型或规则配置编辑器**（一切架构治权留在代码库与外部 Agent PR 流）；所有新写入走带审计与幂等校验的有界通道。
- **Key risk**: OAR 唤醒外部 Agent 时需兼容两类现场——已有活跃任务会话（经任务 Inbox / OAR Session Steer 追加指令）与无活跃会话（经 OAR 默认编码运行时在受管 Worktree 拉起异步修复任务）。
- **Unknowns**: 无阻塞性未知项；上游契约在 `archctx@0.21.0` 冻结后即可并行推进。
- **Acceptance scenarios**: 切片 R1–R5 全部通过 `bun run check:ci`、`bun run check:archctx-integration` 与桌面端路由/写入边界测试。
- **Suggested next step**: 待上游 `archctx@0.21.0` 发布后立即执行 R1（升级契约 + 修复 `#4237`）与 R2（5 页减法后端清理 + 鲁大师架构体检页 + OAR 修复桥）。

## Problem

审计 `main@615abe6`（约 22.1 万行生产代码）并结合 2026-12-10 控制台减法计划（`#4239`），当前 `repo-harness` 在功能闭环、前端交互与内部代码结构上存在四处核心问题：

1. **架构可视化做成“Datadog 全量电路板”，违背“鲁大师体检”直觉**：
   - `desktop/app/features/architecture/` 已具备分层（`ArchitectureLayers.tsx`）、时序（`ArchitectureSequence.tsx`）、拓扑（`ArchitectureTopology.tsx`）、模块（`ArchitectureModules.tsx`）和历史（`ArchitectureHistory.tsx`）底层画布，但 `ArchitectureWorkspace.tsx` 把 7 个专业标签平铺在顶栏，首屏直接渲染全量节点连线、Git SHA 与内部版本号。
   - 不懂软件架构的开发者无法一眼获知“现在安全还是有风险”，面对满屏连线不知所措。
2. **发现问题与外部 Agent 执行脱节，OAR 只接了一半**：
   - 架构页发现违规时只能复制一段 CLI 提示词（`reviewPromptCommand`），而 `advisor-seat-route.ts` 强依赖预先手工启动的 `herdr` 终端 pane（缺失即报 HTTP 409）。
   - 虽然仓库已引入 `@botiverse/oar@0.140.0`（见 `agent-runtime-probe.ts` 与 `task-oar-host.ts`），但尚未与“环境”页的 G40（`POST /api/v1/setup/repairs`“让 agent 修”）拉齐，缺少在架构亮红灯时一键把增量破损包经 OAR 抛给外部 Coding Agent、并在修复验证后自动熄灭红灯的闭环。
3. **跨仓重复建设与三重边界检查器冲突**：
   - `src/effects/operator/architecture-map-worker.ts` 每次采集同步拉起多个 `archctx` 子进程（设 20s 预算上限），未复用本机常驻单例；`src/core/architecture` + `src/effects/architecture` 达 10,319 行，大量重复校验 `archctx` Schema；`capability-resolver.ts` 在 `src/effects/architecture/`（444 行）与 `assets/templates/helpers/`（2,320 行）双份维护。
   - 仓库内同时存在三套边界检查：`scripts/check-state-boundaries.ts`（2,615 行，依赖 `typescript/unstable/async`，当前已在 `main` 触发 `#4237` CI 失败）、`src/effects/rules/code-boundaries.ts`（1,075 行声明式 `CodeBoundaries`）与 `archctx` 依赖约束。
4. **减法计划未贯通后端，`board` 与宿主文件巨石化**：
   - `#4239` 已将控制台定为 5 页（首页、进度、架构、文档、环境），`#4241` / `#4242` 删除了部分前端页，但 `desktop/app/features/worktrees`（2,056 行）、独立 `settings`（1,026 行）及后端 `worktree-cleanup-*`（959 行）、`tests-collector.ts`（302 行）与多余路由仍留在 `server.ts`（1,281 行）。
   - `src/core/board` + `src/effects/board` 高达 41,199 行（其中 `core/board/review.ts` 单文件 2,571 行）；`src/effects/host-config/gate.ts`（2,955 行）、`src/cli/commands/global-runtime.ts`（2,157 行）、`src/cli/mcp/general-repo-access.ts`（2,103 行）均严重超载。

### Product Direction

- **Hard Constraints**:
  - **不内置开发终端**：`repo-harness` 绝不内嵌代码编辑器或交互式编码终端，编码现场保留在用户自己的外部 Agent Harness。
  - **不做 UI 配置编辑器**：`repo-harness` 前端绝不提供修改 `.archcontext/` 模型、分层规则或策略文件的表单；所有架构规则变更必须经代码库与 PR 走完证据闭环。
  - **自动灭灯只认确定性复验**：红灯只能在 `archctxd` 复验确认 `blockers === 0 && projectionFresh === true` 后自动熄灭，不设人工“忽略/手动关灯”按钮（合法例外必须由 Agent 提交带有效期的代码库 Waiver）。
- **Recommended Defaults**:
  - 架构页首屏默认采用“天气预报卡 + 5–8 个顶层域折叠卡片”；仅当用户点选具体风险项或主动点开某业务域时才渐进式展开局部关系图。
- **Freedoms**:
  - 保留并直接复用现有 `ArchitectureLayers`、`ArchitectureSequence`、`ArchitectureTopology` 与 `ArchitectureHistory` 的底层布局计算函数，聚焦重构外层容器与高亮过滤数据流。

### Feasibility Boundary

- **Confirmed**:
  - `@botiverse/oar@0.140.0` 已在 `desktop/package.json` 与根 `package.json` 锁定，支持 Claude、Codex、Antigravity、Pi、Cursor、OpenCode 等运行时探测与会话唤起。
  - `write-channel.ts` 与 `write-audit.ts` 已有完整的回环身份校验、幂等 `request_id` 与审计落盘基础设施，可直接承载 `POST /api/v1/architecture/repairs`。

## Users

### Primary Users

- **Vibe / Agentic Coding 开发者**:
  - Need: 像用“鲁大师”看电脑健康度一样，直观看到开发环境与项目架构有没有风险、哪里出了风险，点一下就能让自己的外部 Agent 把隐患修掉并更新架构文档。
  - Success signal: 不被全量架构图劝退，不再复制粘贴长串修复命令，架构漂移在日常开发中自动归零。

## Success Criteria

| Metric | Target | Measurement Method | Degradation Threshold |
|---|---:|---|---:|
| 架构页首屏默认渲染节点数 | `<= 10 个顶层域块` | 首屏 DOM / Scene 节点计数（基线 84 节点 + 277 边全开） | `15 个` |
| 控制台 HTTP 路由与写入口数量 | `<= 38 路由 / <= 14 写入` | `operator-write-boundary.test.ts` 路由注册表精确断言（基线 54 / 19） | `40 / 15` |
| 架构页刷新子进程派生数 | `0 个新进程` | 经本机全局单例 `archctxd` Socket 读取快照（基线每次轮询多进程） | `1 个（仅休眠自启时）` |
| `src/*/architecture` 包装层规模 | `<= 3,500 LOC` | `src/core/architecture` + `src/effects/architecture` 行数（基线 10,319 LOC） | `4,200 LOC` |
| 全仓生产源码总规模 | `<= 165,000 LOC` | `src/` + `desktop/` 非测试 TS/TSX 行数（基线 ~221,000 LOC） | `180,000 LOC` |

## Acceptance Scenarios

### Scenario 1: 架构页三层渐进式体检与病灶局部高亮

- **Given**: 目标仓库处于合规状态，随后某个 Worktree/PR 引入了一条违反 `cloudflare-serverless-low-cost` 意图或跨层反向调用的新增依赖。
- **When**: 用户打开 `repo-harness`“架构”页并点击顶部亮起的红灯风险卡。
- **Then**: 合规状态下首屏仅显示“晴天 · 契约合规”、当前架构意图徽章与折叠的顶层域卡片；出现破损后首屏置顶白话红灯卡片，点击卡片后根据 `ContractDriftPacketV1.visualLens` 自动打开对应局部视图（`ArchitectureTopology` 或 `ArchitectureLayers`），**仅高亮破损节点、红色违规边及一跳影响模块，其余无关健康节点全部折叠或置灰**。
- **Machine-checkable evidence**: `tests/desktop/architecture-progressive-triage.test.tsx` 验证首屏折叠态、红灯置顶态与 `visualLens` 自动选图聚焦过滤。

### Scenario 2: OAR 一键派发外部 Agent 修复与自动灭灯

- **Given**: 架构页显示 1 条红灯 `ContractDriftPacketV1`，用户在“环境”页已配置启用的 OAR 默认编码 Agent（如 Claude Code 或 Codex）。
- **When**: 用户点击红灯卡片上的“交给 Agent 修复”（调用 `POST /api/v1/architecture/repairs`）。
- **Then**: 服务端校验幂等 `request_id` 并写审计日志，通过 `@botiverse/oar` 将包含破损行 Diff、架构意图清单、受影响文档与 `archctx checkpoint --verify-green` 验收命令的任务包投递至外部 Agent（不打开内置终端）；外部 Agent 完成代码解耦与 `.archcontext/model` + 文档更新并通过复验后，全局 `archctxd` 状态翻转为 `green`，前端轮询/事件感知后红灯自动熄灭。
- **Machine-checkable evidence**: `tests/effects/operator-architecture-repairs-oar.test.ts` 使用 `@botiverse/oar/testing` 的 `scriptedRuntime` 验证派单载荷、审计记录与 `red -> repairing -> green` 状态自动收敛。

### Scenario 3 (negative): 严禁内置终端、严禁 UI 架构配置写入与严禁多套边界脚本并存

- **Given**: 控制台运行在 `127.0.0.1:4318`，仓库执行 `bun run check:ci`。
- **When**: 审计全部前端组件、HTTP 写入路由以及边界检查任务。
- **Then (must NOT)**: 前端不得包含任何终端模拟器（如 `xterm`）或直接写 `.archcontext/` 模型的 API；代码库中不得再保留 `scripts/check-state-boundaries.ts` 或已撤销的 `worktree-cleanup` / `tests-collector` 路由。
- **Machine-checkable evidence**: `tests/effects/operator-write-boundary.test.ts` 与 `rh rules check` 全绿，`#4237` 关闭。

## Non-goals

- 不在 `repo-harness` 中嵌入任何交互式代码终端或在线代码编辑器。
- 不在 UI 中提供拖拽修改架构连线、增删分层规则或编辑 YAML 契约的功能。
- 不重做 `ArchitectureLayers`、`ArchitectureSequence`、`ArchitectureTopology` 已有的底层坐标布局引擎。

## Module Behaviors (P0)

### Module 1: 鲁大师架构体检前端（`desktop/app/features/architecture` 重构）

- **Purpose**: 将 8,152 行平铺式专业架构工作台重构为面向普通开发者的三层渐进式体检视图。
- **Hard Constraints**: 移除顶栏 7-Tab 平铺导航；顶层只保留“体检总览（默认）”与“架构演进历史（`ArchitectureHistory`）”两个主视角，分层/时序/拓扑全部退居为按诊断上下文或域下钻按需展开的局部镜头（Lens）。
- **Normal path**:
  1. **Tier 1（天气预报首屏）**：展示契约状态灯（绿/黄/红）、生效的架构意图标签、本次变更摘要以及折叠的顶层业务域健康卡片（仅标红/标黄有异动的域）。
  2. **Tier 2（病灶现场聚焦）**：点击任意红/黄灯卡片，画布按 `visualLens` 自动切入拓扑/分层/时序局部图，仅展开 `affectedNodes` + 1 跳 `blastRadius`，侧栏显示 `humanSummary` 白话解释与新增违规文件行号摘要。
  3. **Tier 3（行动与自动消警）**：卡片右侧提供唯一主按钮“交给 Agent 修复”（附次级“复制诊断指令”兜底）；派发后显示外部 Agent 执行进度徽章，复验通过后红灯自动消失。
- **States**: `HealthyCalm`（晴天折叠态） | `AdvisoryWarning`（存量黄灯提示） | `ContractBroken`（增量红灯高亮） | `AgentRepairing`（OAR 外部修复进行中）。

### Module 2: OAR 外部 Agent 异步修复桥（`src/effects/operator/architecture-repairs-route.ts`）

- **Purpose**: 与“环境”页 G40（`POST /api/v1/setup/repairs`）共享同一套 OAR 派发底座，将架构破损精准移交给外部 Agent Harness。
- **Hard Constraints**: 遵循 `write-channel.ts` 的 Host/Origin/Token/幂等 `request_id` 与 `write-audit.ts` 双阶段（Intent + Result）审计；只读注册仓库返回 HTTP 403。
- **Normal path**: 接收 `{ repository_id, drift_id, expected_head_sha, request_id }` $\rightarrow$ 向全局单例 `archctxd` 核实当前 `ContractDriftPacketV1` $\rightarrow$ 若当前分支已有绑定 OAR/Herdr 活跃执行会话则直接追加修复任务包，否则通过 `@botiverse/oar` 默认编码运行时在受管任务 Worktree 启动异步修复会话并产出 PR / Commit。
- **Failure path 1**: 未配置任何可用 OAR 编码运行时 $\rightarrow$ 返回 HTTP 409 `oar_runtime_unconfigured`，引导跳往“环境”页一键启用或降级复制修复包。
- **Failure path 2**: `expected_head_sha` 已过期且红灯已自愈 $\rightarrow$ 幂等返回 `already_healthy`，不重复拉起 Agent。

### Module 3: 全局 `archctxd` 瘦客户端与单一边界检查引擎（`src/*/architecture` & `src/effects/rules`）

- **Purpose**: 消除跨仓 10,319 行架构包装膨胀与三重边界检查冲突。
- **Hard Constraints**:
  - 锁定 `archctx@0.21.0` 与 `archctx-contracts@0.21.0`；
  - `architecture-map-worker.ts` 改为通过长连接/单次 Socket RPC 读取本机全局单例 `archctxd`，废除连环 `spawnSync` 子进程风暴；
  - 删除 `src/core/architecture/projection-schemas.ts` 手写二次校验，直接调用 `archctx-contracts` 标准解码器；
  - 合并 `assets/templates/helpers/capability-resolver.ts`（2,320 行）与 `src/effects/architecture/capability-resolver.ts`（444 行）为单一权威源；
  - 将 `scripts/check-state-boundaries.ts`（2,615 行）中的状态权威边界谓词迁入 `src/effects/rules/code-boundaries.ts`（底层直接查 `archctx` 代码事实），删除 `check-state-boundaries.ts` 并解决 `#4237`。

### Module 4: 5 页控制台全栈收尾与 `board` / 宿主巨石拆分

- **Purpose**: 兑现 2026-12-10 减法计划后端减重，恢复 `core` 与 `effects` 清晰单向分层。
- **Hard Constraints**:
  - 删除前端 `desktop/app/features/worktrees`（2,056 行）、独立 `settings`（1,026 行，席位与 OAR 接入块并入“环境”页）以及后端 `worktree-cleanup-investigation.ts`、`worktree-cleanup-route.ts`、`worktree-cleanup-observation.ts`、`tests-collector.ts`；
  - 将 41,199 行 `board` 拆分为 4 个单向依赖子域：`board-snapshot`（合并 `dev-activity` 快照）、`seats-dispatch`、`acceptance-gate`（拆解 2,571 行的 `core/board/review.ts` 并合流 `src/core/review` + `publication`，顺带修复 `#4235` SHA-256 校验）、`attention-inbox`；
  - 拆解 `src/effects/host-config/gate.ts`（2,955 行，修复 `#4238` `~/.claude.json` 信任持久化沙盒白名单）、`src/cli/commands/global-runtime.ts`（2,157 行压至 `< 300` 行路由）与 `src/cli/mcp/general-repo-access.ts`（2,103 行）；
  - 归档 `deploy/release-checklists/` 下 115+ 个早期版本历史文件。

## Data Model

```jsonc
{
  "protocol": "repo-harness.architecture-repair-dispatch/v1",
  "request": {
    "repository_id": "repo_aimpact_rh",
    "drift_id": "drift_01",
    "expected_head_sha": "615abe6...",
    "request_id": "req_01J..."
  },
  "response": {
    "status": "dispatched", // "dispatched" | "already_healthy"
    "delivery_mode": "oar_session", // "oar_session" | "active_task_inbox"
    "runtime_id": "claude",
    "worktree_path": "/tmp/repo-harness-wt-arch-repair-drift-01",
    "auto_extinguish_watch": {
      "target_light": "green",
      "verify_gate": "archctx checkpoint --verify-green --json"
    }
  }
}
```

## Performance Targets

| Target | Number | Measurement Method | Degradation Threshold |
|---|---:|---|---:|
| 控制台架构页数据读取延迟（热缓存） | `<= 30 ms` | `GET /api/v1/architecture/:repoId` P95 响应耗时 | `80 ms` |
| OAR 修复任务派发确认耗时 | `<= 500 ms` | `POST /api/v1/architecture/repairs` 返回 `dispatched` 耗时 | `1,500 ms` |
| `rh rules check` 全仓状态与分层边界校验 | `<= 1.5 s` | 替代原 `check-state-boundaries.ts` 后的全仓实测 | `3.0 s` |

## Known Unknowns

| Item | Impact | Resolution Path | Owner |
|---|---|---|---|
| None | 上游 `ContractDriftPacketV1` 在阶段一 `archctx@0.21.0` 冻结后无外部未知依赖 | 按 R1 → R5 顺序合入 | Maintainer |

## Developer Handoff

You are implementing this PRD across five ordered slices (`R1` → `R5`) after `archctx@0.21.0` is published:

- **Build first**:
  - **Slice R1（接入 `archctx@0.21.0` 全局单例 + 统一边界检查器修复 `#4237`）**：升级依赖至 `0.21.0`；改造 `architecture-map-worker.ts` 直连全局 `archctxd`；削薄 `src/*/architecture` 重复解码与视图拼装；合并双份 `capability-resolver.ts`；将状态边界谓词迁入 `code-boundaries.ts` 并删除 `scripts/check-state-boundaries.ts`。
  - **Slice R2（5 页减法计划全栈清退 + G40/OAR 派发底座）**：删除 `features/worktrees`、独立 `settings` 及后端 `worktree-cleanup-*`、`tests-collector.ts`，收紧 `server.ts` 至 ~38 路由；抽提复用的 OAR Repair Dispatcher 服务同时支撑环境页 `POST /api/v1/setup/repairs` 与架构页 `POST /api/v1/architecture/repairs`。
  - **Slice R3（鲁大师三层渐进式架构体检页改造）**：重构 `ArchitectureWorkspace.tsx` 与 `ArchitectureMap.tsx`，落地天气预报首屏、意图徽章、`visualLens` 局部病灶自动聚焦、一键 OAR 派单与自动灭灯状态流。
  - **Slice R4（拆分 4.1 万行 `board` 为 4 个单向子域）**：按 `board-snapshot`、`seats-dispatch`、`acceptance-gate`、`attention-inbox` 纯结构拆分（测试断言零篡改），独立小 PR 修好 `#4235`。
  - **Slice R5（拆解三大超长基础设施单文件与历史归档）**：拆分 `gate.ts`（修好 `#4238`）、`global-runtime.ts`、`general-repo-access.ts`，归档旧 `deploy/release-checklists/`，通过 `archctx` ChangeSet 刷新 `docs/architecture/archimap.html`。
- **Do not reinterpret**: 严禁引入内置终端或 UI 架构配置写接口；结构拆分 PR 严禁混入语义变更。
- **You may improve**: 病灶局部聚焦动画过渡与白话错误摘要的中英双语 i18n 文案打磨。
- **Verify with**: `bun run check:type`、`bun run check:archctx-integration`、`bun run check:helpers`、`bun run check:ci`。

### Acceptance Scripts

1. `bun run check:type && bun run check:helpers && bun run check:archctx-integration`
2. `bun test tests/effects/operator-write-boundary.test.ts tests/effects/operator-architecture-repairs-oar.test.ts`
3. `bun run check:ci`
