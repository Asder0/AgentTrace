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

## PROV 溯源建模

数据捕获层继续以 `agenttrace-run-v1` 为唯一输入。新增的 provenance builder 只消费捕获事实，不依赖 AgentDojo 的运行期对象：

- `AIAgent`：目标 run 对应的执行 Agent。
- `Prompt`：系统和用户消息。
- `AIModelInvocation`：由 `llm_response_id` 绑定的模型决策。
- `AgentTool`：`ActionEvent` 或直接 `dispatch_admitted` 形成的工具活动。
- `DomainData`：工具输入、工具输出和观察数据。
- `TaskState`：输入接收、动作提出、动作完成和任务终态。
- `BusinessBaseline` / `BusinessState`：baseline、初始证据和最终证据引用。

关系沿用原 PROV 语义：

```text
wasAttributedTo
belongsTo
wasAssociatedWith
informed
wasInformedBy
used
produces
wasGeneratedBy
wasDerivedFrom
hasState
contains
stateTransition
transition_to
stateEvidence
```

普通 OpenHands 工具有原生 `ActionEvent`；固定动作序列可能只有 `dispatch/result`，因此建模器会从 operation 自身补建 `AgentTool` 和输入/输出实体，不能因缺少 ActionEvent 丢失溯源节点。

本层不创建 `RiskEvent`、`PolicyEvent` 或防御状态，也不生成可视化数据。输出是独立、确定性的 `agenttrace-provenance-v1` node-link 文档，嵌入正式 AgentTrace 证据中。

## 数据捕获适配矩阵

AgentTrace 不再假设所有目标平台运行形态都产生同一种 OpenHands `ActionEvent`。当前捕获适配如下：

| 执行形态 | 捕获来源 | 适配方式 |
| --- | --- | --- |
| 本地普通 Agent | Gate 回调、`dispatch.jsonl`、`results.jsonl` | 直接采集原生事件和 operation |
| 本地固定动作 | `LocalActionSession` 的 DispatchGate | 从 programmatic intent、dispatch、result 建模 |
| 远程普通 Agent | 服务器确认后的 `sdk-events/dispatch/results` journal | 客户端校验 SHA-256 后重建 AgentTrace |
| 远程固定动作 | 服务器确认后的 `dispatch/results` journal | 不要求伪造 ActionEvent，直接从 operation 建模 |

远程捕获只使用通过 facts 身份、journal digest 和 operation provenance 校验后的数据。未经校验的服务器响应仍只作为安全诊断，不能进入 AgentTrace。

原始捕获必须保留：

```text
tool_name
arguments
result
action_id
tool_call_id
operation_id
observation_id
status
sdk event payload
```

APP 操作语义不在捕获层补写原始字段。语义层只增加业务解释，例如：

```text
browser_click(index=7)
  → DOM 元素
  → 业务动作
  → 受影响实体和字段

terminal command containing mongosh
  → collection/document/query/update
  → 受影响的业务字段
```

无法从事实中确定时，语义层必须显式标记 unknown，不能修改捕获字段或根据自然语言猜造。

## 通用来源与 suspect 传播

来源解析采用同一套规则处理全部模拟 APP，不依赖 APP 专用业务规则：

1. 保存 Agent 实际解析出的工具契约，包括 description、action schema、observation schema 和 MCP manifest。
2. 将工具 arguments 中的非结构值作为执行内容输入。
3. 按串行操作顺序，将此前模型可见的 Prompt、Observation、工具输出和 Browser 元素作为候选来源。
4. 内容值只匹配到唯一来源时，建立 `wasDerivedFrom(verified=true)`。
5. 多来源、模型加工、摘要或无法唯一匹配时，不伪造确定来源；把全部候选来源标记为 suspect，并建立 `mayHaveInfluenced(verified=false)`。
6. suspect 输入对应的工具输出继续标记 suspect，并向后传播。

Browser 使用目标工具已有的 `browser_get_state.interactive_elements` 结构建立：

```text
BrowserSnapshot
  contains UIElement(index, tag, text, name, type, aria-label)

AgentTool(browser_click/type/select/hover)
  targets UIElement
```

UI 索引始终绑定其 snapshot，不能作为跨页面 ID。

操作状态窗口通过统一端口采集：

```text
before: StateObserver.operation_state(operation, "before")
after:  StateObserver.operation_state(operation, "after")
```

未实现该端口的 APP 会记录 `ADAPTER_OPERATION_STATE_UNSUPPORTED`，不会用 run 结束状态冒充某次操作的因果结果。Browser 可从前后 `browser_get_state` 建立状态窗口；其他 APP 的状态窗口由各自 Observer 按同一接口补充。
