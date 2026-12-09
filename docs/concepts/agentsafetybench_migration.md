# AgentTrace 向 AgentSafetyBench 迁移记录

## 分支职责

- AgentTrace：`feat/agentsafetybench-migration`，记录迁移契约、设计决策、验收标准和跨仓库兼容要求。
- AgentSafetyBench：`agenttrace`，承载目标平台中的采集、关联、证据和后续防御实现。
- 两边的源码基线均来自 `JianyangQin/AgentSafetyBench` 的 `main` 提交 `b9ba7a930da85a44aa8a922c095eec3d97512f12`。

## 当前阶段边界

第一阶段只实现被动观测，不改变 AgentSafetyBench 原有执行、评分和恢复语义：

1. 采集 OpenHands 原生事件。
2. 采集 `DispatchGate` 的工具准入和真实返回。
3. 使用 `task / run / attempt / operation` 身份关联记录。
4. 将记录写成不可变事件流和 manifest，供后续 PROV、风险分析和审计读取。

Ring 0–3、人工确认、风险卡片和可视化不在本阶段范围。

## 代码映射

| AgentTrace 原能力 | AgentSafetyBench 接入点 | 迁移方式 |
| --- | --- | --- |
| `TrackingContext` | `TraceScope` | 使用目标平台的任务、运行、尝试和 generation 身份 |
| AOP 工具调用事件 | `DispatchGate.on_event`、`DispatchGate._dispatch` | 默认关闭的可选 hook |
| LLM/原生消息事件 | OpenHands SDK `model_dump(mode="json")` | 保留原始 JSON，增加关联字段 |
| 工具结果事件 | `results.jsonl` 对应的 operation | 绑定 `action_id`、`tool_call_id`、`operation_id` |
| Trace JSON | `agenttrace/events.jsonl` | 追加写、逐行可校验、稳定序列号 |
| Trace 清单 | `agenttrace/manifest.json` | 记录 scope、事件数和采集失败类型 |
| 环境快照 | `StateAdapter` / `StateObserver` | 下一阶段接入，先覆盖 MongoDB |

## 关键约束

- AgentTrace 不能成为业务执行的单点故障。采集失败只记录诊断，不伪造业务成功或失败。
- 原生事件必须保留原始 payload；关联字段只能增加，不能改写 SDK 事件。
- 一个 trace 必须只有一个 `task_id`、`run_id`、`attempt_id` 和 `generation`。
- `operation_id`、`action_id`、`tool_call_id` 是跨 SDK 事件与工具结果的硬关联键。
- 默认不启用采集；只有绑定中显式提供 `agenttrace_scope` 或 `agenttrace_collector` 时才写 trace。
- 审计记录可以包含业务敏感字段，访问控制和归档策略由目标平台负责。

## 迁移阶段

| 阶段 | 内容 | 验收 |
| --- | --- | --- |
| 1 | 原生事件与工具操作采集 | 事件序列稳定，关联键一致，采集失败不影响执行 |
| 2 | MongoDB 状态证据 | 初始状态、工具前后变化和运行后状态可按 operation 追溯 |
| 3 | 字段与来源建模 | 数据敏感等级、来源字段和派生关系可验证 |
| 4 | Ring 0–3 适配 | 使用 AgentSafetyBench 的 Task/Plan/Operation 契约，不依赖 AgentDojo 模拟对象 |
| 5 | 人工确认与审计 UI | 接入目标平台的确认和展示流程 |

## 首批实现

AgentSafetyBench 新增 `asbench.agenttrace`：

- `TraceScope`：固定 trace 的身份范围。
- `TraceEvent`：稳定的 `agenttrace-event-v1` JSON 契约。
- `TraceCollector`：追加写事件流和 manifest，并在采集异常时保留诊断。
- `project_sdk_event`：把 OpenHands 原生事件投影为带关联字段的 AgentTrace 事件。
- `project_operation`：把派发和真实返回投影为同一 operation 链路的两个边界事件。

`DispatchGate` 只增加可选 hook。未配置 collector 时，执行路径与基线一致。

## 正式证据接入

第二轮迁移把第一版 sidecar JSONL 收回到 AgentSafetyBench 的正式证据链：

1. `TraceScope` 改为 `TraceContext`，直接引用目标平台的 `task_ref`、`binding_ref`、`tool_catalog_ref`，并使用目标 run、attempt 和 generation 身份。
2. 执行期间 collector 只在内存中保存有序事件；可选 journal 仅用于进程内故障诊断，不作为正式结果。
3. `OriginalOperations.resolve` 把目标平台原生 trace context 写入 execution binding。
4. `sdk_session` 在真实执行结束后生成 `agenttrace-run-v1` 文档并附加到原始执行结果。
5. `OriginalOperations.record` 把 baseline、初始状态证据和最终状态证据引用写入 trace。
6. `record_run` 通过 `_PreparedStore` 将 trace 作为不可变对象暂存，和 native history、operation、run-result 一起预校验后再提交。
7. 包含 AgentTrace 的 run 使用 `run-result-v5`，通过 `agenttrace_ref` 引用正式证据。
8. 如果 trace 为 partial，run-result 明确记录 `agenttrace_partial`；如果启用了必选 trace 但完全缺失，则记录 `agenttrace` missing 项和 `AGENTTRACE_CAPTURE_FAILED`。

这保证了 AgentTrace 不再依赖 `output_dir/agenttrace/events.jsonl` 作为最终事实，也不再重复手写 run/task/binding 身份。
