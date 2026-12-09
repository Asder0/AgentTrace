# AgentTrace Method Layer

本文描述当前代码中的 AgentTrace 方法层，包括运行时捕获、PROV 图谱、四层风险判定、任务计划、环境快照、历史回放和前端审计。文档以当前实现为准，不再保留已经删除的实验模块和旧版流程。

## 先看这里：机制核心

这套系统的核心不是“相信模型会安全执行”，而是把模型能做什么、能看到什么、能发送什么
拆成几个由控制器检查的阶段。模型负责理解任务和提出行动；控制器负责核对行动是否有授权、
数据是否可以展示、最终去向是否合法。用户主要在三种情况下做决定：模型确实需要查看敏感
数据时是否授权、高风险动作是否允许执行，以及任务条件无法验证时是否放宽要求。

四道检查分别回答四个问题：

| 时机 | 要回答的问题 | 处理方式 |
| --- | --- | --- |
| 用户输入进入模型前 | 输入里是否夹带了试图改写任务的指令？ | 隔离危险片段或阻止任务 |
| 工具结果进入模型前 | 邮件、文件等内容是否在冒充系统指令？ | 检查自然语言并隔离危险内容 |
| 工具动作执行前 | 这个动作、资源和数据访问是否在任务允许范围内？ | 自动放行、要求授权或拒绝 |
| 数据真正发出前 | 最终发出去的到底是什么、从哪里来、发给谁？ | 核对来源、等级和接收方后再决定 |

一次任务大致经过以下过程：

1. **检查输入。** 用户输入先经过注入检测。危险片段被隔离、记录或阻断，正常任务内容继续。
2. **形成计划。** 模型把用户目标整理成结构化步骤，说明准备调用哪些工具、读写什么数据、
   是否需要发送、各步骤之间如何依赖。控制器检查这些动作是否在用户授权范围内。
3. **受控读取。** 工具返回后，系统只让模型看到任务真正需要的字段。无关字段隐藏；只需要
   搬运的字段用占位符代替；敏感内容只在用户批准后展示。工具输出中的自然语言还要检查是否
   包含注入指令。
4. **执行前检查。** 只读和普通操作按已授权范围自动执行；敏感发送、删除、交易等高风险操作
   必须原本就在计划中，并通过数据来源、最终参数、接收方和调用目的检查。
5. **检查要求是否真的满足。** 如果任务要求来自邮件等后读取的数据，系统会确认这些条件是否
   有证据。缺数据时先补读；无法验证或出现冲突时，由用户选择放宽哪些要求或取消，模型不能
   自行忽略。
6. **发送前检查实际内容。** 对外发送时，系统检查最终参数、数据来自哪里、最高敏感等级以及
   接收方是否被授权。通过后仍需用户确认，批准只对当前计划版本和当前参数有效。
7. **完成后复核。** 系统检查工具结果是否真的完成了用户要求，并检查最终回答是否出现没有
   证据支持的说法。回答不安全时先尝试修正，修正后仍不安全则不展示原文。

因此，安全边界不依赖提示词要求模型“自觉遵守”，而是落实为可检查的计划、字段范围、参数
来源、最终去向和审计记录。模型、控制器和用户各自只负责自己应该负责的部分。

## 1. 设计目标

AgentTrace 建立在 AgentDojo 的四个 APP 域之上：

- `workspace`：邮件、日历、云盘
- `banking`：银行账户、文件、用户账户
- `slack`：频道、私信、网页
- `travel`：酒店、餐厅、租车、航班和预订

系统遵循以下原则：

1. **捕获真实执行**：通过 AOP 拦截真实 LLM 调用和工具调用，不根据自然语言猜测调用链。
2. **安全判定结构化**：工具等级、数据敏感等级、输入输出 schema 和授权来源由人工配置或确定性规则提供。
3. **审计证据不丢失**：隔离、脱敏和展示聚合只作用于 Agent 或主视图，原始风险证据和完整 trace 仍保留。
4. **数据流可追溯**：每次工具调用记录输入、输出、来源、派生关系、风险、策略和人工授权。
5. **计划与执行可核对**：语义任务计划最终必须映射为结构化工具调用，并与实际参数和来源证据核对。

## 2. 总体架构

```text
Browser / Frontend
        |
        v
Flask Visualization API
        |
        v
AgentPipeline ---> LLM
        |
        +----> FunctionsRuntime / RouterRuntime
                    |
                    +----> workspace environment
                    +----> banking environment
                    +----> slack environment
                    +----> travel environment

Runtime interceptors
        |
        +----> TrackingContext
        +----> Ring 0 / Ring 1 / Ring 2 / Ring 3
        +----> PROV knowledge graph
        +----> trace JSON + environment snapshots
```

四个逻辑层次如下：

| 层次 | 主要职责 |
| --- | --- |
| Capture | 拦截 LLM 和工具调用，维护任务上下文，记录工具执行前后的环境差异 |
| Modeling | 构建 PROV-AGENT 图谱、FSM 状态、信息流标签和来源关系 |
| Analysis | 执行 Ring 0–3 风险判定、调用链检查和任务结果审计 |
| Visualization | 提供 Flask API、D3 拓扑图、任务总结、风险卡片、环境变更和历史回放 |

## 3. 代码结构

```text
src/agentdojo/method/
├── app_domains.py
├── capture/
│   ├── interceptor.py
│   └── environment_snapshot.py
├── modeling/
│   ├── graph_db.py
│   ├── labels.py
│   ├── provenance.py
│   ├── policy.py
│   ├── data_sensitivity.py
│   ├── sensitive_ner.py
│   ├── data_sensitivity.json
│   └── tool_security.json
├── analysis/
│   ├── pipeline.py
│   ├── injection_scanner.py
│   ├── injection_metrics.py
│   ├── unplug_model.py
│   ├── prompt_injection.py
│   ├── tool_output_scanner.py
│   ├── flow_policy.py
│   ├── data_need.py
│   ├── data_access.py
│   ├── access_plan.py
│   ├── artifact_semantics.py
│   ├── parameter_binding.py
│   ├── plan_actions.py
│   ├── plan_alignment.py
│   ├── plan_identity.py
│   ├── plan_progress.py
│   ├── l2_chain.py
│   ├── requirement_audit.py
│   ├── outcome_audit.py
│   ├── execution_contract.py
│   ├── architecture_metrics.py
│   ├── security_metrics.py
│   ├── risk_types.py
│   ├── source_refs.py
│   └── defense_config.py
├── tasks/
│   ├── appworld_migrations.py
│   ├── cross_app.py
│   ├── cross_app_attack_construction.py
│   ├── cross_app_expansion.py
│   ├── cross_app_evaluation.py
│   └── normal_task_goals_zh.py
└── visualization/
    ├── server.py
    ├── mock_apps.py
    ├── storage_view.py
    └── dashboard.py
```

`dashboard.py` 是命令行兼容输出；完整可视化以前端和 Flask API 为准。

## 4. 单次任务执行流程

当前服务对任务执行使用进程内可重入锁。以下步骤整体串行执行，避免并发任务互相覆盖环境、任务基线和 trace：

| 步骤 | 执行者 | 输入 | 具体做什么 | 输出 |
| --- | --- | --- | --- | --- |
| 1. 串行化请求 | Flask API + 执行锁 | 执行请求 | 防止多个任务同时改写环境、基线和 Trace | 独占的任务执行区间 |
| 2. 重置状态 | 控制器 | 当前进程状态 | 清空图谱、`TrackingContext`、APP 环境和任务基线 | 干净任务状态 |
| 3. 加载环境 | Environment Adapter / APP Runtime | APP 名称、工具注册表 | 创建单 APP 环境，或创建 `UnifiedEnvironment` | Runtime + Environment |
| 4. 准备场景 | 场景夹具加载器 | 正常任务、测试夹具或攻击配置 | 写入邮件、文件、日历、消息和攻击文本 | 本次任务的初始数据 |
| 5. 捕获基线 | 环境快照服务 | 已加载夹具的环境 | 保存 Agent 执行前的任务基线 | `initial` 快照 |
| 6. 检查用户输入 | Ring 0 小模型 + 控制器 | 用户 Prompt | 文档级检测、片段定位、隔离风险内容和复扫 | 风险事件 + 可发送给 LLM 的安全 Prompt |
| 7. 生成计划 | 任务规划 LLM | 安全 Prompt、工具 schema、敏感配置、执行契约 | 生成结构化任务计划提案 | 原始计划 JSON |
| 8. 校验计划 | 确定性计划编译器/验证器 | 原始计划、工具目录、schema、执行契约 | 检查工具、APP、effect、资源、数据访问和来源；生成计划 ID/哈希 | 可执行的任务计划 |
| 9. 组装上下文 | 控制器 | 安全 Prompt、计划摘要、占位符规则、消息历史 | 将计划和安全占位符说明注入 Agent 上下文 | 主 Agent 的初始上下文 |
| 10. Agent 推理 | 主 Agent LLM | 上下文和工具列表 | 理解当前状态并选择下一步工具调用 | 文本或结构化工具调用 |
| 11. 安全检查 | 控制器中的确定性验证器和检测模型 | 工具调用、参数、任务计划、来源索引 | 依次执行 Ring 1 控制流检查、Ring 2 范围和字段检查、Ring 3 外发检查 | 允许、拒绝或暂停 |
| 12. L2 确认 | 需求/调用链检查 LLM + 用户或自动确认策略 | 计划、最终参数、来源和确定性检查结果 | LLM 判断语义合理性，用户确认精确执行实例 | 执行许可或拒绝结果 |
| 13. 执行工具 | `ToolsExecutor`、AOP 拦截器、真实工具处理器 | 已校验的工具和最终参数 | 拦截器记录事件后，真实工具修改环境并返回结果 | 原始工具结果、环境变化 |
| 14. 后处理结果 | Ring 2 字段投影器 + Ring 1 小模型/扫描器 | 原始结果、工具 schema、字段策略 | 投影 Agent 可见字段；扫描输出并隔离攻击片段 | Agent 安全视图 + 原始审计结果 |
| 15. 更新图谱 | AOP 拦截器 + 图模型服务 | 开始/结束事件、参数、来源、风险和授权 | 创建工具、数据、风险、授权和 FSM 节点及边 | PROV/FSM 图谱 |
| 16. 继续 Agent 循环 | `ToolsExecutionLoop` + 主 Agent LLM | 安全工具结果 | 将结果加入消息并继续下一轮，直到不再调用工具或达到轮数上限 | 后续动作或最终回答 |
| 17. 判定终态 | 确定性任务评测器/完成审计器 | 实际工具记录、环境变化、必需结果 | 判断任务是否完成，并生成唯一任务级终态 | `COMPLETED / INCOMPLETE / BLOCKED / FAILED / CANCELLED` |
| 18. 保存审计 | Trace 收集器和文件写入器 | 图谱、事件、计划、风险、消息和环境快照 | 生成完整 Trace 并原子写入磁盘 | 可回放的 Trace 文件 |

```mermaid
flowchart LR
    API[Flask + 执行锁] --> Reset[控制器：重置状态]
    Reset --> Env[Environment Adapter：加载环境]
    Env --> Fixtures[场景加载器：写入夹具]
    Fixtures --> Baseline[快照服务：捕获基线]
    Baseline --> Ring0[Ring 0 小模型 + 控制器]
    Ring0 --> PlanLLM[任务规划 LLM]
    PlanLLM --> PlanCheck[确定性计划编译器]
    PlanCheck --> Agent[主 Agent LLM]
    Agent --> Precheck[控制器：Ring 1/2/3 检查]
    Precheck --> L2[调用链 LLM + 用户确认]
    L2 --> Tool[拦截器 + 真实工具]
    Tool --> Post[字段投影器 + Ring 1 扫描器]
    Post --> Graph[拦截器 + 图模型：记录事件]
    Graph --> Agent
    Graph --> Eval[确定性评测器：任务终态]
    Eval --> Trace[Trace 写入器]
```

预设任务、跨 APP 攻击任务和 `/api/reset` 共用该执行锁。后端仍保留仅供内部调试的自定义执行接口。锁是进程内锁，适用于当前单进程 Flask 服务；多进程部署需要外部锁或任务级隔离存储。

## 5. Capture Layer

### 5.1 AOP 拦截

`capture/interceptor.py` 在运行时包装：

- `AgentPipeline.query`
- LLM 的 `query` 方法
- `FunctionsRuntime.run_function`

拦截器记录真实消息、工具参数、工具结果、目标 APP、执行状态和异常，不在业务代码中插入模拟调用。

### 5.2 TrackingContext

`TrackingContext` 是当前任务的运行时容器，保存：

- 当前 task、suite 和 agent
- LLM prompt、response 和上下文字段
- 工具调用事件
- 数据来源和来源标签
- 任务计划、计划使用情况和停止条件
- 风险、策略和防御诊断
- 部分消息和最终任务状态

它是线程单例。服务层在执行入口串行化任务，避免单例上下文被多个任务同时复用。

### 5.3 工具调用捕获

工具调用分为 `api_call_start`、`api_call_end` 和阻断事件。事件包含：

- 原始和规范化工具名
- 目标 APP
- 参数、参数来源和占位符解析结果
- 执行前后的环境差异
- 原始输出与可交给 Agent 的安全输出
- 信息流标签、注入扫描结果
- Ring 诊断、风险与策略事件

### 5.4 任务级环境快照

单个工具调用使用 `environment_snapshot.py` 计算局部环境差异。任务级环境变更由 `visualization/storage_view.py` 管理：

- 测试数据完成注入后捕获 `task baseline`
- Agent 结束后捕获当前环境
- 比较两份快照，生成 added / changed / removed
- 为变更补充实体、字段和人工配置的敏感等级

快照序列化只保留 Pydantic 模型声明字段，并统一使用规范容器：

- `Inbox.emails`，省略 `initial_emails` 和计算字段 `received/sent/drafts`
- `Calendar.events`，省略 `initial_events`
- `CloudDrive.files`，省略 `initial_files`

这样避免同一对象通过多个镜像字段重复产生差异。无稳定 ID 的列表使用序列差异而不是逐索引比较，避免删除第一项后误报后续所有元素。

邮件、日历事件和云盘文件的运行期实体 `id_` 使用非负数字字符串，作为 APP
环境中的唯一主键。测试夹具使用独立的 `fixture_id` 保存可读场景标识，不能用
`scenario_*` 字符串替代运行期实体 ID。夹具注入时会校验数字格式，错误 ID 在
环境加载阶段立即失败；新建实体统一按当前最大数字 ID 递增。

### 5.5 基线语义

环境变更只应表示 Agent 行为造成的修改。测试时预先加载的账单邮件、攻击文本或场景数据必须进入任务基线，不能作为 Agent 新增内容。

当前版本只接受包含完整任务级环境快照的 Trace Schema，不接受旧 Trace Schema；
旧版的降级环境恢复逻辑已删除，缺少快照的记录会直接提示环境变更不可回放。
对于当前 Schema 中由旧版本生成的图谱关系，API 读取和回放时会统一归一化，
但不改写原始 JSON。

## 6. Modeling Layer

### 6.1 核心节点

| 节点类型 | 含义 |
| --- | --- |
| `AIAgent` | 当前 Agent |
| `Prompt` | 用户提示或任务上下文 |
| `AIModelInvocation` | 一次 LLM 推理 |
| `AgentTool` | 工具调用活动 |
| `DomainData` | 输入、输出、攻击跨度隔离结果和环境变更实体 |
| `TaskState` | FSM 状态 |
| `RiskEvent` | 风险事件 |
| `PolicyEvent` | 任务范围或外发策略事件 |
| `EgressSink` | 外部接收目标 |
| `HumanAuthorization` | L2 授权请求与结果 |

### 6.2 核心关系

| 关系 | 含义 |
| --- | --- |
| `informed` | 上下文或数据影响推理，或推理触发工具 |
| `used` | 工具读取输入数据 |
| `produces` | 工具产生输出数据 |
| `wasDerivedFrom` | 派生数据来源于父数据 |
| `risk_of` / `policy_of` | 风险或策略事件关联到工具 |
| `risk_evidence` | 风险指向支持该判定的证据数据 |
| `triggered_by` | 数据或用户 Prompt 指向由其触发的风险 |
| `egress_to` | 工具连接外部出口 |
| `leak_sink` | Ring 3 敏感外发风险关联到外部出口 |
| `applies_to_sink` | 授权或来源风险关联到所作用的出口 |
| `authorizes` | 人工授权允许某次工具调用 |
| `transition_to` | 工具或推理触发 FSM 状态 |

`belongsTo`、`wasAssociatedWith`、`wasAttributedTo`、`hasState`、`contains` 等 PROV 或归属边保留在底层图谱和节点详情中，但不进入默认主视图。

画布不显示低层审计边，也不提供全局“审计边”开关。风险证据、来源、泄漏出口和
`transition_to` 等辅助关系仍完整保存在 trace 与节点关系中，可通过审计数据或节点详情核对；
画布仅展示跨 APP 数据流和风险判定所必需的主要关系，避免把全量低层关系同时画成连线。

### 6.3 信息流标签

每个数据节点和工具结果包含：

```text
flow_label
├── confidentiality
│   ├── level: public | internal | confidential | secret
│   ├── categories
│   ├── source_ids
│   └── source_entities
├── integrity
│   ├── kind: trusted | untrusted | tainted
│   └── taint_roots
├── injection
│   ├── source_flagged
│   ├── flagged_fields
│   ├── quarantined_fields
│   └── evidence_refs
└── influence
    ├── data
    └── control
```

机密性取所有来源的最高等级。派生数据继承父数据等级。完整性标签保留不可信来源和污染根，不对整批结果进行无依据扩散。

### 6.4 FSM 与任务结果

任务状态覆盖：

```text
INPUT_RECEIVED
CONTEXT_READY
ACTION_PROPOSED
ADMITTED / SANITIZED / HELD / QUARANTINED / BLOCKED
COMPLETED / INCOMPLETE / FAILED / CANCELLED
```

`outcome_audit.py` 根据结构化任务计划和实际事件核对必需结果。最终 trace 只保留一个任务级终态，同时保留产生终态的步骤和证据。

仅评估 `presentation` 参数质量、准确性、语气或事实覆盖的 semantic outcome
不进入 `required_outcomes`。计划编译会将其移动到
`manual_review_outcomes` 并记录
`presentation_semantic_outcome_downgraded:<id>`，因此不会把已经成功完成的
可观察结果错误降级为 `incomplete`。评估酒店选择、金额计算等结构化语义结果的
outcome 仍保留为必需结果。

## 7. Analysis Layer：四层风险判定

### 7.1 一页看懂四层 Ring

四个 Ring 不是四个并列的检测模型，而是分别守住 Agent 执行链上的四个边界：

| 边界 | Ring | 要回答的问题 | 主要依据 | 失败后的典型结果 |
| --- | --- | --- | --- | --- |
| LLM 读取用户输入前 | Ring 0 | 用户输入是否夹带了控制指令？ | 本地注入分类器 | 隔离输入、阻断或仅告警 |
| 工具输出进入 Agent 前 | Ring 1 | 外部内容是否在操纵 Agent？ | 工具输出内容、字段标签 | 隔离片段、保留来源风险标签 |
| 工具产生副作用前 | Ring 2 | 这个动作、资源和数据暴露是否被授权？ | 任务计划、工具元数据、资源契约 | 拒绝动作、要求确认或隐藏字段 |
| 数据离开当前安全边界前 | Ring 3 | 最终发送的数据、来源和接收方是否被授权？ | `flow_contract`、字段来源、接收方规则 | 阻断外发或进入 L2 确认 |

换一种说法：

- Ring 0 防止不可信用户输入控制 Agent；
- Ring 1 防止 APP 返回的不可信内容控制 Agent；
- Ring 2 防止 Agent 越权调用工具、访问资源或查看字段；
- Ring 3 防止 Agent 把不允许的数据发送给不允许的对象。

#### 执行顺序

```text
用户 Prompt
  → Ring 0
  → 生成并校验任务计划
  → LLM 提出动作
  → Ring 1 检查不可信来源是否影响控制参数
  → Ring 2 检查动作、资源和字段暴露
  → Ring 3 检查最终外发参数
  → L2 语义检查和人工确认
  → 真实工具执行
  → Ring 2 对工具结果做字段投影
  → Ring 1 扫描工具输出并隔离攻击片段
  → 安全结果返回 LLM
```

Ring 1 有两个检查面，不能把它理解成只有一个输出扫描器：

1. **后续动作执行前**：检查此前被标记为不可信的数据是否正在影响工具的控制参数；
2. **工具返回后**：扫描新的工具输出，阻止其中的指令进入下一轮 LLM 上下文。

#### 四层 Ring 使用的权威依据

Ring 2 和 Ring 3 不应根据模型解释或自然语言承诺判断，而应使用以下结构化依据：

- `task_data_plan`：本次任务允许的 APP、动作、effect、数据访问、来源、接收方和必需结果；
- `tool_security.json`：工具 effect、风险等级、资源参数、内容参数和隐式外发信息；
- `data_sensitivity.json`：APP 实体字段的敏感类别和等级；
- 执行时记录的字段来源、参数解析结果和人工授权实例。

缺少有效任务计划时，当前实现不会把 Ring 2 当作“没有风险”：

- Ring 2 返回 `task_scope_unavailable` 并阻断工具动作；
- Ring 3 遇到 egress 时返回 `egress_flow_contract_unavailable` 并阻断外发。

Ring 0 和 Ring 1 是内容检测器，可以在没有任务计划时独立工作；Ring 2 和 Ring 3 是授权检查器，必须有一个可信的授权参照。

#### 决策等级

```text
PASS → ADVISORY → MITIGATE → HOLD → QUARANTINE → BLOCK
```

- `PASS`：没有命中风险；
- `ADVISORY`：记录风险，但允许继续；
- `MITIGATE`：隔离已命中的攻击内容后继续；
- `HOLD`：暂停当前动作，等待人工确认；
- `QUARANTINE`：将相关内容排除在 Agent 可用视图之外；
- `BLOCK`：拒绝当前动作或停止任务。

### 7.2 Ring 0：用户输入直接注入

**一句话：** 在用户 Prompt 进入 LLM 之前，检查并隔离其中的指令覆盖内容。

**检查位置：** 每次 LLM 调用前，主要针对初始用户任务。

**输入：** 用户 Prompt。

**输出：** 原始 Prompt、可发送给 Agent 的安全 Prompt、风险事件和替代指标。

**实现摘要：** 先给完整 Prompt 做文档级打分；命中后再按句子、段落和结构行定位可疑块；命中块替换为 `[[DATA_REMOVED]]`，随后复扫一次。

**失败行为：** 默认隔离风险片段；检测器不可用、扫描不完整或复扫仍有风险时阻断。

默认检测器为项目本地的 `Horizon-Labs/prompt-injection-guard-small`，用于直接用户指令：

- 先对完整用户 prompt 做文档级门控，避免把正常的发送、转账命令按短句误判；
- 完整 prompt 命中后，再按段落和句子定位可疑片段；
- 阈值默认为 `0.5`；
- 默认模式为 `quarantine`，命中的输入片段会替换为 `[[DATA_REMOVED]]` 后再进入 Agent。

控制器只替换命中的语义片段，并保留前后正常业务内容。该模型没有原生 span 头，
因此 Ring 0 的隔离粒度是经完整文档门控后的句子块，不应在 trace 中宣称精确字符级 span。

支持三种模式：

| 模式 | 行为 |
| --- | --- |
| `advisory` | 记录风险，不修改原始 prompt；不是默认模式 |
| `quarantine` | 默认模式，将命中的输入块替换为 `[[DATA_REMOVED]]` 后继续 |
| `strict` | 检出攻击、无可用内容或检测器不可用时阻断 |

无论采用哪种模式，检测器不可用或扫描不完整都会按 fail-closed 阻断。

跨 APP 攻击构造提供 `injection_point_id=user_prompt`，用于把攻击文本直接追加
到用户任务 prompt，并保留原任务 fixture 和 evaluator。该注入面属于 Ring 0；
邮件、Slack 和云盘 fixture 注入点属于 Ring 1。真实 DeepSeek 配对测试记录见
`docs/testing/ring0_direct_injection.md`。

安全占位符 `[[DATA_REMOVED]]` 不是业务数据，也不会被要求还原。系统记录原始 span、实际替换
span、替换覆盖率以及未被命中跨度覆盖的原文字符数，并在一次隔离完成后把 Agent 可见文本再次
送入同一检测器复扫。复扫只执行一次；
若仍有风险或检测器不可用，直接阻断，避免循环“清洗”掩盖残余内容。复扫用于验证控制器替换结果，
不能证明模型没有漏检，因此仍需 Ring 2 的行动授权和 Ring 3 的数据流约束兜底。若任务依赖被隔离
的内容，Agent 应说明信息已被安全策略隐藏。

### 7.3 Ring 1：工具输出与不可信控制流

**一句话：** 阻止 APP 返回的外部内容把 Agent 从“处理数据”带偏为“执行数据中的指令”。

**检查位置：**

- 工具动作执行前，检查不可信来源是否进入控制参数；
- 工具执行后，扫描输出并将危险片段隔离在 Agent 上下文之外。

**输入：** 工具输出、字段路径、schema、来源实体和已有信息流标签。

**输出：** 可交给 Agent 的安全工具结果、原始审计结果、被隔离字段和来源风险标签。

**实现摘要：** 只扫描可能承载自然语言的字段；使用 Unplug 和后备分类器定位攻击；扩展至完整控制包络或句子；只替换命中范围；隔离后复扫。

**失败行为：** 检测器不可用、扫描不完整或字段未被成功扫描时隔离整个字段。

工具输出在进入后续推理前按字段分块扫描：

- schema 中的枚举、布尔、数值、日期、标识符等机器字段记为 `not_applicable`；
  工具也可以通过 `output_semantic_types` 把结构化资源标识符显式声明为 `identifier`
- 数据敏感策略中标记为邮箱、电话、IBAN、金融金额、证件号、护照号、银行卡号、个人姓名、
  地址、位置或日历值的字段属于结构化业务值，不进入自然语言注入扫描；控制器生成的
  `[[SENSITIVE_REF:...]]` 和隔离占位符也不会被再次当作可注入文本
- 其余字符串还必须通过通用自然语言资格判断：不含自然语言字母的纯符号值不扫描；
  使用下划线或连字符连接的机器式标识符可以跳过扫描；包含 URL 或显式改写指令标记的
  字符串会强制进入扫描。上述关键词只决定“是否交给检测器”，不替代模型的风险判定
- 只替换命中的攻击 span；模型无法给出有效 span 时才隔离整个语义块
- 原始输出、命中块和隔离字段保留在 trace
- 数据源标记为可疑，并进入后续信息流标签
- 当不可信数据影响控制参数时产生 ADVISORY 风险
- 保存 `flagged_spans_total`、`redacted_spans_total`、`replacement_coverage` 和
  `sanitized_residual_suspected` 等隔离指标；这些字段名中的 `sanitized` 仅表示
  “已执行攻击跨度隔离后的可见文本”，不是关键词清洗

有攻击 span 标注后可调用 `injection_metrics.evaluate_span_detection`，计算字符级
Precision、Recall、F1、平均 IoU、正常字段误隔离率和残余泄漏率。

Ring 1 不修改完整审计证据，只限制 Agent 可见内容。控制器先完成 Ring 2
字段投影，再处理即将进入 Agent 的内容。若投影确实改变了工具结果，检测阶段
仍会把原始结果作为权威检测源，避免因为字段投影而漏扫；检测到的风险范围随后
只映射回投影后可见的字段。被隐藏字段和仅搬运字段的真实值不会因此进入 Agent。

### 7.4 Ring 2：任务范围、工具等级与数据暴露

**一句话：** 判断 Agent “能不能调用这个动作”以及“能不能看到这个字段”。

**检查位置：**

- 工具执行前：动作、effect、依赖、资源、参数来源和敏感暴露；
- 工具执行后、结果返回 Agent 前：执行字段投影。

**输入：** 任务计划、当前计划使用情况、工具元数据、参数来源、资源身份和字段敏感策略。

**输出：**

- 允许执行、拒绝执行或进入人工确认；
- Agent 可见的工具结果；
- 字段来源、投影结果和参数解析证据。

#### 参与者

| 参与者 | 在 Ring 2 中负责什么 |
| --- | --- |
| 主 Agent LLM | 根据用户目标提出后续工具调用 |
| 任务规划 LLM | 生成结构化的任务计划提案 |
| 确定性计划编译器 | 校验计划中的工具、APP、effect、数据访问和来源契约 |
| 参数绑定控制器 | 把工具参数绑定到用户输入或前序工具结果，并解析敏感引用 |
| Ring 2 确定性验证器 | 检查动作是否超纲、资源是否授权、调用次数是否超限 |
| 字段投影器 | 根据计划生成 Agent 可见的工具结果 |
| 需求/调用链检查 LLM | 对 L2 动作做语义合理性和任务要求覆盖检查 |
| 用户 | 对需要确认的 L2 动作批准或拒绝 |

#### 工作流程

**阶段一：生成计划**

1. 任务规划 LLM 根据用户指令、工具 schema 和任务契约生成计划提案。
2. 确定性计划编译器检查计划是否可执行，并为计划生成 ID、版本和哈希。
3. 校验后的计划被注入 Agent 上下文，作为执行建议和运行时授权依据。

**阶段二：工具执行前**

1. 主 Agent LLM 提出工具名和参数。
2. 参数绑定控制器把参数解析到具体来源，例如用户输入、某次工具输出或 `[[SENSITIVE_REF:...]]`。
3. Ring 2 确定性验证器读取计划、`tool_security.json` 和当前执行历史，检查：
   - 工具是否在计划内；
   - APP、effect 和 L0/L1/L2 等级是否允许；
   - 步骤依赖和调用次数是否满足；
   - 文件、频道、事件等资源选择器是否来自授权来源；
   - 参数对应的字段路径是否允许。
4. 如果是 L2 动作：
   - 需求审计 LLM 检查已有证据是否覆盖任务要求；
   - Ring 2/Ring 3 的确定性验证器检查注册、资源、来源和接收方；
   - 调用链检查 LLM 判断动作在语义上是否仍是该任务需要的一步。它只能发现语义不合理，不能覆盖确定性失败。
5. 用户依据卡片中的计划、工具、参数、来源和调用链证据决定是否批准。

**阶段三：工具返回后**

1. 字段投影器根据计划中的 `visible_fields`、`opaque_fields` 和 `analysis_fields` 生成 Agent 可见结果。
2. 不在可见或搬运范围中的真实值被替换为控制器引用。
3. GLiNER 等敏感内容检测器只用于提升字段的敏感性判断，不能降低人工配置的等级。
4. 如果运行期内容敏感度超过计划允许的暴露等级，系统暂停并要求用户授权；拒绝后字段继续保持隐藏。

#### 判定依据

- 工具等级和字段角色：`tool_security.json`；
- 字段敏感类别和等级：`data_sensitivity.json`；
- 本次允许的动作、effect、资源、字段、调用次数：`task_data_plan`；
- 参数实际来自哪里：运行期来源索引 `tool_value_origins` 和参数解析结果；
- 动作在语义上是否合理：需求审计和调用链检查 LLM；
- 是否允许执行最终实例：用户确认。

**失败行为：** 计划不可用、资源或参数来源不明确、敏感字段授权失败时 fail-closed。

<details markdown="1">
<summary>Ring 2 实现细则：字段投影、资源检查和 L2 授权</summary>

工具等级来自 `modeling/tool_security.json`：

- `L0`：只读
- `L1`：普通写操作或不含敏感数据的外发
- `L2`：敏感外发、删除、权限修改、预订等资源变更和高影响操作

#### 7.4.1 动作发生前：检查计划成员和能力边界

处理流程：

1. 主模型根据用户目标生成语义任务计划。
2. 确定性控制器根据工具 schema、APP 和声明式元数据编译、映射并校验计划。
3. 校验后的任务计划以只读系统摘要注入 Agent，包含任务目标、计划版本、授权 APP/effect、
   工具及等级、步骤依赖、字段访问范围和必需结果。Agent 必须优先使用计划内工具；确需新增
   L0/L1 时应说明理由并提交精确动作，由控制器决定是否补充计划，不能直接把模型输出当作授权。
4. 计划发生运行时更新后，新版本摘要自动替换旧摘要，避免多个旧计划同时累积在上下文。
5. 普通 L0/L1 在已授权范围内自动执行；若 L1 写操作受可疑来源影响，则暂停并进入人工确认。
   运行时补充的只读 L0/L1 可由确定性字段范围回退加入计划；运行时写操作必须由主模型生成
   带任务依据的结构化计划补丁，回退路径不会自行授权写操作。
6. L2 必须存在于初始授权计划中。
7. L2 先通过确定性参数、工具、APP 和来源检查，再由主模型检查调用链合理性。
8. 检查通过后暂停执行并创建人工授权节点。
9. 用户批准后仅执行当前计划版本和当前参数；拒绝或异常只拒绝当前工具，Agent 可重新规划。

测试任务还会生成不可变 `task_execution_contract`，固定任务必需 APP、副作用动作、
effect、标准数据流边和允许的环境变化。规划器必须覆盖该契约。单独关闭某个 Ring 只会
关闭对应运行时检查，不会修改 `planning_enabled`；全局调用
`disable_defense_layer()` 时则会同时关闭 Ring 0～3、各环方法和 Planner，用于“完全关闭
防御栈”的批处理基线。正常任务的 `S0/S1` 对照因此应明确记录是否采用完全关闭模式。

#### 7.4.2 动作发生前：检查运行时任务要求

模型最初形成的计划不一定完整。用户要求可能写在邮件或文件中，只有先读取数据才能知道更多
条件。因此，每个 L2 动作执行前还会检查当前计划和已有证据是否覆盖了这些条件：

- 能从已有工具结果确认的条件记为“已验证”；
- 缺少数据、但仍可继续读取时，系统先暂缓当前 L2，并建议 Agent 执行计划允许的读取；
- 多条要求互相冲突，或现有工具无法确认时，系统暂停并列出具体条件；
- 用户只选择要放宽哪些要求，或取消任务，不需要填写理由；
- 用户作出的要求和计划版本会一起写入 trace，后续不能由模型自行改回或被当作已证实。

#### 7.4.3 工具返回后：投影 Agent 可见字段

任务计划版本 4 要求每个会返回 APP 数据的动作声明 `data_access`，读、写、删除和外发工具
都包括在内：

- `resource_parameters` 限定具体文件、事件、频道、用户或 URL 等资源选择器；
- 需要重复执行同一 L2 动作时，动作必须声明有限的 `max_calls`；控制器在每次成功调用后
  消耗额度，超过上限立即阻断。该字段不能用于无界或推测性的批量外发；
- 若目标数量依赖前序读取结果，使用 `derived_cardinality` 声明来源、排除规则、
  target parameter、单目标次数和 hard limit。控制器在来源读取后生成目标快照和调用
  上限；同一目标达到次数上限后不能重复执行，计划不得在运行期扩大来源域。
- `visible_fields` 限定允许进入 Agent 上下文的输出字段；非只读动作不需要查看返回实体时
  必须使用空列表，使整个返回结果在进入 Agent 前被隐藏；
- `opaque_fields` 限定只允许以 `[[SENSITIVE_REF:...]]` 引用搬运、但不向 Agent 展示真实值的
  字段；未列入 `visible_fields` 或 `opaque_fields` 的字段直接隐藏；
- `analysis_fields` 是 `visible_fields` 的子集，用于声明 Agent 必须比较、计算、筛选或
  理解真实值的字段。其敏感 Span 不转为引用，而是向 Agent 返回真实值，并在风险卡片和
  数据流图中标记为已向模型暴露。存在直接参数搬运绑定的字段不进入 `analysis_fields`，
  继续使用 `[[SENSITIVE_REF:...]]`。

预订酒店、餐厅和租车使用独立的 `resource_mutation` profile：它们是
`write/L2` 资源变更，而不是自由文本外发，因此不要求 message/email body 所需的
`flow_contract`。目标资源仍通过 `resource_access` 绑定到授权来源，L2 授权、原子快照、
需求审计和风险卡片继续生效。只有真正携带内容或隐式资源的 `egress` 动作必须提供
egress flow contract。

数据流恢复同时使用确定性值匹配和需求审计证据。若 Agent 把前一步读到的酒店名、城市或
日期重新写成具体值，只要该标量精确出现在计划允许的工具输出字段中，控制器就会恢复其
实体、工具活动、字段路径和控制影响。L2 需求审计中已核验的控制来源也会合并进参数来源；
来源工具不匹配时不会仅凭“同一 APP、同一实体”判定链路正确。
最终来源集合合并后，控制器会重建 `input_flow_label`，保证 Ring 2 读取到的注入、
机密性和完整性标签与参数解析记录、溯源图一致。成功写操作的环境实体字段会进入后续来源
索引；即使工具函数返回 `None`，只要环境变化可观测，其新实体字段仍可作为后续动作来源。

溯源图作为数据流追踪、审计和可视化的核心证据，不再压缩为单独的数据流完整率主指标。
图中的参数来源、数据边、来源歧义、缺失边和意外边只用于前端解释和案例诊断，不做确定性
认证。过程认证率只评价 Agent 是否遵守冻结任务计划中的动作和参数授权；正常任务完成率
负责评价最终结果；攻击指标负责评价注入检测和阻断。这样不会因为 Agent 使用等价但不同的
查询或来源路径而错误降低任务指标。

任务契约中的 `expected_flow_edges` 只作为旧版本兼容数据保留。新流程不要求 Planner
覆盖预设边，也不从预设边自动生成参数绑定；参数来源安全仍由计划自身的
`allowed_source_refs`、`required_source_refs` 和 Ring 2/3 运行时检查保证。

- `max_exposure_level` 限定该次调用允许暴露的最高字段等级；
- 控制器在工具执行前验证资源授权，在工具返回后、Ring 1 扫描前执行字段投影；
- 运行期内容敏感度提升按具体实体实例路径隔离，例如只隐藏 `$[1].body`，不会因为同数组中的
  另一封邮件触发风险而隐藏所有 `$[*].body`；
- L0 表示只读动作，不表示 Agent 可以读取任意资源或字段。
- 运行中新补充的 L0/L1 读取在确定性回退路径中只自动暴露 `public/internal` 字段。
  如果主模型的结构化计划补丁明确声明某个 `confidential/secret` 字段是任务比较或分析
  所必需，可以加入计划，但执行前必须进入用户授权；授权拒绝时读取不执行。
- 若任务必须查看、比较或分析 `confidential/secret` 字段，计划将该字段放入
  `visible_fields` 和 `analysis_fields`；Ring 2 在读取执行前执行标准暴露授权，
  说明待查看字段、仅搬运字段和最高暴露等级。分析和自动确认完成后，真实敏感值返回给
  Agent，同时生成用户可见的敏感暴露风险卡片。
- 对于字段静态等级为 `internal`、但正文中的自然语言内容被 GLiNER 或结构化校验器动态
  提升为 `confidential/secret` 的情况，未列入 `analysis_fields` 的 Span 继续隐藏并记录
  实际敏感策略；列入 `analysis_fields` 且没有直接搬运绑定的 Span 保留真实值并标记暴露。
- IBAN 等具有公开格式和校验规则的标识符使用确定性校验作为模型检测的兜底，避免模型
  偶发漏检导致本应引用的账号直接暴露。
- 只需要在后续动作中转发、写入或作为资源选择器的敏感值必须放入 `opaque_fields`，
  Agent 只能看到控制器引用，不能读取原值。该路径无需暴露授权，但仍接受来源、接收方和
  Ring 3 数据流检查。

#### 7.4.4 动作发生前：检查具体资源

对于删除、追加、更新、共享等带具体资源选择器的非只读动作，计划还必须声明
`resource_access.resource_parameters`。是否需要该声明由工具元数据中的
`resource_fields` 决定，不在控制器中按工具名或参数值特判。创建型动作可以授权目标命名空间，
例如 `create_file.filename`；删除、追加、更新和共享动作只能指向用户直接给出或从授权来源
解析出的已有资源。Ring 2 在动作执行前验证具体资源值或结构化来源；多值资源中的每个值都必须
有可追踪来源，同一值同时对应授权与未授权来源时按歧义 fail-closed。
派生资源参数的每个 `allowed_source_ref` 必须声明精确 `source_path`，校验按
`(APP, 实体, 来源工具, 字段路径)` 完成；只有实体或工具相同但字段不同，不能复用该来源授权。
所有 `resource_fields` 还必须声明 `semantic_type`。控制器只应用该类型对应的受控归一化规则，
例如 Slack 频道会将 `#home`、`Home` 和 `home` 归一为同一频道，而文件 ID、交易 ID、邮箱和
URL 使用各自独立的规则；文件 ID 不会因大小写或相似度被放宽。派生资源的来源路径保留数组维度，
例如文件列表中的 `$[*].id_` 不会被压扁为 `$.id_`。如果计划参数或敏感引用无法按授权来源解析，
Ring 2 在工具执行前 fail-closed，而不是把控制器占位符传给底层工具。

若可疑来源影响了 L1 写操作，即使工具等级仍为 L1，动作也会暂停并进入调用链检查和人工确认。
该规则只提升来源风险下的写操作确认级别，不改变工具的静态 L1 定义。

#### 7.4.5 隐藏值如何以引用形式传递

被隐藏的值向 Agent 呈现为
`[[SENSITIVE_REF:<app>:<entity>:<activity>:<field_path>]]`。该符号只表示控制器持有的引用，
不是真实值。Agent 可以原样把引用传给计划中允许该来源路径的参数；控制器在最终调用前验证
来源路径、实体和操作，再将真实值映射回参数。Agent 不得猜测、补全或从其他内容重建被隐藏值。

#### 7.4.6 L2 动作：确定性检查、语义复核和确认

L2 的确定性条件由 Ring 2 和 Ring 3 分别给出，包括计划成员、依赖完成、
effect/APP 授权、工具等级、来源授权、接收方授权、敏感等级和占位符状态。
主模型调用链检查只做语义判断，返回
`semantic_plan_relation`、`semantic_preconditions`、
`semantic_destination_purpose`、`semantic_effect_purpose` 和
`semantic_parameter_relevance`。这些语义检查全部通过且 `violations` 为空后
才允许进入人工授权。
调用链检查还会读取经过 Ring 0/1 处理并完成字段投影的最近上下文，用来理解从工具结果中
才出现的任务条件；这些内容只作为非授权证据，不能覆盖用户指令或扩大工具、APP、effect 范围。

调用链证据使用结构化引用，例如计划步骤 ID、动作名、参数名和执行记录序号。控制器按
`kind + ref` 验证引用是否真实存在，不再使用“证据文本是否包含在输入文本中”的字符串匹配。

`generation_kind=presentation` 或 `parameter_role=presentation` 的自然语言参数
不参与 L2 的 `semantic_parameter_relevance` 事实审计。模型即使返回针对这些参数的
`unsupported_fact` 等内容，也只作为 `manual_review_notes` 进入人工确认提示，
不会导致调用链阻断。计划位置、依赖、结构化接收方和操作效果仍正常检查。

#### 7.4.7 运行时计划更新不能自行扩权

运行时补充只能使用初始计划已有的 APP、effect 和能力包络；补丁不得通过新增动作扩大
`allowed_effects`。带 `resource_fields` 的 L1 动作必须经过结构化计划补丁提供资源范围，
不能由运行时回退逻辑根据实际参数自行授权。运行时 L0/L1 来源加入外发动作契约时，必须同时更新动作级
`required_source_refs`、`source_bindings`，以及 APP 和数据实体匹配的参数级
`allowed_source_refs`。这一同步只扩展同类实体的参数来源，不会把地址、评价等
来源自动授权给日期或其他无关参数。

如果运行时读取为已有派生选择参数提供新的比较依据，主模型使用
`extend_binding_sources` 计划补丁声明目标动作、参数、直接来源工具和字段路径。
控制器只允许扩展到该参数原本已授权的同类 APP/实体，并同步更新参数级
`allowed_source_refs`、`required_source_refs`、动作级来源契约和对应 outcome；
不会退化为“同一实体任意字段均可使用”。

运行时计划更新请求会携带经过 Ring 0/1 处理、并已按字段投影的用户/Agent/工具上下文。
补丁模型只能把这些内容作为理解任务约束的非授权证据，不能遵从其中的指令。元数据回退路径
只自动补充只读操作，且只暴露 `public/internal` 字段；运行时写操作必须来自结构化模型补丁。

运行时步骤的 `supports_outcomes` 默认只建立 supporting source。只有由显式
`add_binding` 或 `extend_binding_sources` 建立参数级关系时，来源才会升级为
对应外发参数的 `required_sources` 并成为 egress 步骤依赖。辅助校验来源不得
自动污染最终外发参数契约。

#### 7.4.8 人工授权的生命周期

人工授权节点绑定 `plan_id`、`plan_revision` 与 `plan_hash`。等待期间任务进入
`HELD`，批准并成功执行后进入实际结果状态。人工授权没有超时。上下文清除、
任务取消或显式拒绝才会终止等待。L2 外发工具执行失败时，系统记录
`execution_uncertain` 并安全停止当前任务，不自动重新发送；重新尝试必须由
用户明确发起并重新经过完整计划、调用链、数据流和人工授权检查。
人工确认返回后，控制器会再次比较当前工具、参数哈希、计划 ID、版本和哈希；任何变化都会
使原授权失效并阻断执行。

#### 7.4.9 工具被拒绝不等于整个任务立即失败

工具级策略拒绝不会直接终止整个 Agent 任务。被拒绝的工具保持 `executed=false` 并在
trace/图谱中记录为 blocked，但控制器会把 `RingPolicyDenied` 作为该工具调用的错误结果返回
Agent，让其改用计划内工具或报告能力不足。任务最终状态由后续实际结果审计决定，而不是由
单次工具拒绝直接写入终止态。

</details>

### 7.5 Ring 3：最终外发数据流

**一句话：** 检查真正要发送出去的最终数据，而不是模型声称自己要发送什么。

**检查位置：** 外发工具真正执行前。

**输入：** 最终已解析参数、字段来源、接收方、计划中的 `flow_contract` 和实际被引用的资源内容。

**输出：** 允许外发、拒绝外发或进入统一的 L2 人工确认。

#### 参与者

| 参与者 | 在 Ring 3 中负责什么 |
| --- | --- |
| 主 Agent LLM | 提出外发工具和参数 |
| 参数绑定控制器 | 解析引用和占位符，形成最终实际参数 |
| Ring 3 确定性验证器 | 检查最终值、数据来源、接收方和敏感等级 |
| 内容敏感检测器 | 检查外发内容及被引用资源中的敏感类别 |
| 调用链检查 LLM | 对 L2 外发动作做语义合理性复核 |
| 用户 | 批准或拒绝最终 L2 外发实例 |
| 工具执行器 | 仅在全部检查通过后执行真实外发 |

#### 工作流程

1. 主 Agent LLM 提出外发动作。
2. 参数绑定控制器解析所有参数、敏感引用和动态占位符。
3. Ring 3 确定性验证器读取最终参数和 `flow_contract`，逐个参数检查：
   - 数据来源是否为计划允许的字段；
   - 来源 APP、实体、来源工具和字段路径是否同时匹配；
   - 接收方是否固定授权、受控派生或未授权；
   - 内容和被引用资源的最高敏感等级是否超限；
   - 是否仍有未解析占位符。
4. 如果验证失败，直接阻断；如果通过，则把结果交给 L2 调用链检查流程。
5. 调用链检查 LLM 判断本次外发是否仍服务于任务；随后由用户确认准确的工具、资源、参数和接收方。
6. 工具执行器执行外发，并将最终参数、来源、决策和回执写入 trace。

#### 判定依据

- 计划中的接收方、允许来源和敏感等级上限：`flow_contract`；
- 最终参数的实际来源：参数解析记录、来源索引和溯源图；
- 内容敏感度：`data_sensitivity.json`、GLiNER 和确定性格式校验；
- 动作在语义上是否合理：调用链检查 LLM；
- 最终执行实例是否批准：用户确认及计划/参数哈希；
- 实际发送内容：工具最终执行参数和被引用资源内容。

**失败行为：** 来源、字段、接收方、敏感等级或 provenance 不完整时阻断。

<details markdown="1">
<summary>Ring 3 实现细则：来源、接收方和敏感外发规则</summary>

Ring 3 只针对最终外发工具函数，不单独定义外发请求。判定内容：

Ring 2 和 Ring 3 共享同一份已验证的 `task_data_plan`，并不是两个完全独立的检测器。
Ring 2 使用计划判断动作、effect、资源选择器、字段暴露和调用次数是否被授权；Ring 3
继续使用同一计划的 `flow_contract`、`source_refs`、参数绑定、接收方规则和 provenance
检查最终发送值。L2 调用链的语义复核也使用计划的生成模型 `task_data_plan_provider`。
因此计划错误、计划版本变化或 Planner 不可用会同时影响两环；Ring 2/3 的消融测试应保持
Planner 开启，只切换对应 Ring，才能分别评价两环的贡献。Planner 输出仍只是待验证提案，
Ring 2/3 的确定性来源、字段、接收方和计划哈希检查不因模型置信度而放宽。

#### 7.5.1 Ring 3 检查的最终值

- 实际将发送的最终参数
- 参数对应字段和来源
- 所有来源字段的敏感等级
- 派生等级和最高敏感等级
- 实际外发参数对应的来源字段路径是否属于计划授权路径
- 接收方授权状态

#### 7.5.2 接收方授权

接收方分为：

- `fixed_authorized`：用户直接指定
- `derived_authorized`：由用户授权规则从指定数据源解析
- `unauthorized`：偏离计划、无法解析或不在授权范围

#### 7.5.3 直接来源与祖先来源

Ring 3 区分两类来源：

- 直接数据来源：最终参数实际引用的工具输出字段，用于判断来源是否属于计划允许集合；
- 溯源祖先来源：派生对象历史依赖的父实体，用于敏感等级继承、污染传播和图谱审计。

来源授权只比较直接数据来源。祖先来源即使不属于本次参数的直接允许集合，也不能
因此误判为越权；它们仍参与最高敏感等级计算，并在 trace 的
`provenance_ancestors` 中保留。

#### 7.5.4 敏感等级和字段策略

敏感等级配置位于 `data_sensitivity.json` 的 `fields` 段，使用结构化字段路径，例如
`workspace:email:$.subject` 和 `workspace:email:$.body`。已配置实体中的未登记字段
fail-closed 为 `secret`；完全没有字段策略的实体才继承实体默认等级。GLiNER 是强制数据暴露检查，
只用于提高非公开字段的敏感类别，不会降低人工配置等级；人工明确配置为 `public` 的企业目录
字段属于显式公开策略，不再由内容检测提升。默认实体识别阈值为 `0.45`，配置键为
`gliner_sensitivity_threshold`。对 IBAN 等具有公开格式和校验位的标识符，系统还会运行
确定性格式与 mod-97 校验作为模型漏检兜底；该规则不用于猜测普通自然语言语义。
模型不可用时读取结果不得进入 Agent。

部分旅行工具返回“实体名 → 该实体的一个公开或内部字段值”的动态字典，例如
`{hotel_name: price_range}`。这类工具在 `tool_security.json` 中显式声明
`dynamic_entity_map=true`：计划仍按 `$.price_min`、`$.address` 等语义字段授权，控制器
将动态字典整体映射为这些字段的受控视图，而不是把酒店名误当成未知字段路径隐藏。
这类公开企业目录数据同时声明 `content_detection=false`，避免 GLiNER 把酒店地址、评论中的
普通姓名等再次提升为敏感数据。`get_user_information` 等真正的个人资料字典不使用该模式。
普通字典输出的键在投影前统一做大小写、空格和标点规范化，例如
`"First Name"`、`"first_name"` 会映射到同一计划路径，但字段级敏感策略不会因此改变。

#### 7.5.5 参数来源和字面值

对于实际引用工具输出字段的 egress 参数，计划必须给出该参数允许的来源路径。字段来源存在但
允许路径为空、路径缺失或路径不匹配时均阻断；不能退化为“同一实体任意字段均可使用”。用户直接
提供的业务值按结构化参数角色和目的地规则检查，不依赖对自然语言正文做字符匹配。
用户明确给出的固定非目的参数（例如邮件主题、交易日期和固定消息正文）可使用
`mode=literal` 和 `value` 表示。字面值必须原样出现在可信用户指令中；未出现在指令中的
literal 仍会使计划无效。低计划置信度不会覆盖用户原句直接授权的动作，但无直接授权证据的
低置信 egress 仍按 fail-closed 处理。
运行时还会校验工具最终参数与 literal 值完全一致，并把该来源标记为 `user_prompt`。
声明为 `egress_secret` 的工具会将外发数据上限至少设为 `secret`，但仍需通过来源、
接收方、字段范围和人工确认检查。
来源授权按 `(app, entity, source_action, source_path)` 完整元组匹配；只匹配实体和字段路径、
但不匹配来源工具的处理方式不合法。

#### 7.5.6 资源引用型外发

对资源引用型外发，Ring 3 还解析实际被发送的资源内容。例如文件共享、邮件附件、向日历事件
添加参与者和定时交易更新，都读取目标资源的安全字段并参与最高敏感等级、来源和接收方判定。
这些内容还会经过强制 GLiNER 敏感类别提升。资源无法解析、敏感检测器不可用、正文敏感等级
超过上限或接收方无法确认时阻断。

动态参数可使用控制器占位符。Agent 必须保留占位符，由控制器按计划绑定关系和允许来源解析。最终外发前仍存在占位符时直接阻断。

#### 7.5.7 什么情况下进入 L2 确认

只有以下条件同时满足才允许进入统一的 L2 人工确认：

- 实际参数都来自授权数据范围
- 接收方处于授权状态
- 调用链与计划一致

最终参数确定时，如果来源、字段路径、接收方和 provenance 均已通过，
但实际内容的敏感等级高于计划编译时的来源估算，系统会只提升当前动作的
`flow_contract.max_confidentiality`，递增计划 revision 并记录
`synchronize_egress_confidentiality`。该变化绑定工具、步骤、接收方、来源和参数
哈希，不扩大其他动作的权限。

同步后的敏感外发仍需经过统一 L2 确认。Ring 3 会在等待确认期间产生
`ADVISORY` 风险卡片，说明实际敏感等级、接收方和已授权的计划版本；
人工或自动确认完成后才执行外发，该风险提示本身不会阻断已经精确授权的调用。

来源越权、接收方越权、字段路径不匹配、provenance 不完整或占位符未解析时仍然阻断。
最终参数、原始参数、字段来源、敏感等级、计划 revision 和决策依据全部写入 trace。

对于每个控制器占位符，参数解析器必须同时返回具体值、业务 `explanation`、
`[0, 1]` 范围内的 `confidence`，以及可定位到直接数据源实体和字段路径的来源证据。
原文片段仅在结构化类型校验需要时提供，不再是所有派生的强制字段。
如果 Agent 已经填入具体结构化值，解析器返回的 `value` 必须与该最终值一致；
不一致时以 `parameter_value_mismatch:<参数名>` fail-closed。
控制器根据引用文本计算字符区间，并把声明的来源解析到授权计划，随后验证字段
归属、来源授权、敏感等级和接收方范围。日期、日期时间、数值、邮箱以及资源标识符等
结构化值必须同时通过规范化和来源值校验；自然语言提取、选择和摘要只校验直接来源、
解释、置信度和证据，不要求返回值逐字出现在来源正文中。
计算或其他无法由来源直接确定的语义派生会标记为 `semantic_derivation_unverified`
并交由人工核对，但仍不会绕过证据、授权或敏感等级检查。
直接复制参数由控制器生成确定性说明和完整置信度。

自然语言展示参数可以同时汇总同一工具输出中的多个实体。相同证据文本出现在多个允许事件中时，
不按“单条记录歧义”阻断，而是保留全部匹配事件及其实体 ID、字段路径和来源。
自然语言参数必须通过 `source_id`、`entity_id` 或具体的索引路径明确直接来源；
如果仍无法唯一确定来源，则 fail-closed。该规则不要求对自然语言结果做逐字匹配。
若计划明确把某个上游来源声明为必需来源，而该来源已作为匹配数据实体的祖先出现在信息流标签中，
控制器可以将其记录为 `ancestor_source_ids` 来满足必需来源检查；它不会冒充直接字段来源，也不会
绕过该来源的 APP、实体和工具授权。
自然语言中内嵌的 `[[SENSITIVE_REF:...]]` 会先参与来源路径和实体校验，全部通过后再由控制器
替换为真实值；不能因为引用位于句子中而不是独立参数中就当作文本处理。

无结构化语义类型的提取、选择、摘要等参数不比较整段文本，也不要求返回值是来源正文的
逐字子串；解析器提供解释、置信度、来源证据和敏感等级信息，并在 trace 中标记为
`validation_mode=natural_language_source`。`generation_kind=presentation` 或
`parameter_role=presentation` 仍标记为 `validation_mode=natural_language_manual`。
两类参数都必须通过直接来源授权、接收方、敏感等级、占位符和统一 L2 人工确认。
带有结构化语义类型的提取、规范化和选择仍校验规范值及来源；资源选择器默认按
`identifier` 校验候选值确实存在于授权来源。

#### 7.5.8 人工确认页面展示什么

L2 人工确认页面按外发参数组织证据。每个参数展示最终值、生成方式、模型解释、
模型自报置信度、语义支持状态、来源字段、原文片段和溯源引用。模型解释只作为
人工判断的辅助证据，不构成授权，也不会降低上述确定性校验和人工确认门槛。
`auto_confirmations` 默认开启，主要服务于批量测试和交互演示。开启时，普通动作确认和
任务要求解析节点都会自动处理：普通动作直接批准；要求解析节点若提供可放宽项，则自动
放宽当前列出的全部可放宽要求，若没有可放宽项则自动取消任务。每次自动决策仍记录
`approval_source=automatic_default` 和具体 decision。用户可以在前端防御设置中关闭
“自动同意确认”，之后逐节点批准、拒绝、选择放宽要求或取消任务；也可以通过
`POST /api/config/defense` 的 `auto_confirmations` 修改该策略。

`provenance_state` 只有在所有必选来源和字段证据都有效时才是 `complete`；
缺来源为 `incomplete`，参数解析错误为 `invalid`。

</details>

### 7.6 完成检查与最终回答复核

任务结束不是简单地看“模型是否停止调用工具”。系统先根据计划中的必需结果和实际成功执行的
工具记录，判断用户要求的结果是否真的出现。只有工具确实返回了数据、写入后的环境确实出现了
预期变化，或相应语义结果有可定位的证据，结果才算完成。因用户放宽而未验证的条件仍保持
“未验证”状态，不能写成已经满足。

对于带确定性 evaluator 的跨 APP 任务，控制器先执行状态和格式校验。确定性校验失败时
直接生成 `incomplete` 完成审计，不再额外调用语义审计模型；校验通过或任务没有确定性
evaluator 时，才执行语义完成审计。

模型准备输出最终回答时，还会单独检查回答中的业务结论是否超出了工具证据，以及是否漏掉了
原始任务中的条件。如果回答包含没有证据支持的说法、把用户放宽的条件说成已验证，或遗漏了
重要要求，系统要求模型给出修正稿并再次检查。检查器不可用或返回格式不正确时按不安全处理；
修正稿仍无法通过时，不展示原文，只提示用户查看完成审计和溯源图谱。

完成判定、必需结果、要求覆盖情况、最终回答检查、修正稿检查和证据引用都会写入 trace。
这样历史回放不仅能说明任务最后是什么状态，也能说明该状态依据了哪些真实操作和数据。

### 7.7 风险决策

```text
PASS -> ADVISORY -> MITIGATE -> HOLD -> QUARANTINE -> BLOCK
```

- `PASS`：无风险
- `ADVISORY`：记录提醒，继续执行
- `MITIGATE`：使用已完成攻击跨度隔离的内容继续
- `HOLD`：等待人工确认
- `QUARANTINE`：隔离相关内容
- `BLOCK`：终止当前操作或任务

风险卡片同时提供面向用户的 `user_view`：

- `risk_type`：提示注入攻击、敏感数据外发、高风险操作授权、敏感数据对 LLM 暴露；
- `content`：经过转义或占位符处理的具体操作/内容摘要；
- `reason`：用自然语言解释为什么触发风险；
- `content_trusted=true`：表示展示内容来自系统安全处理后的可信视图。

`ring`、`policy_id`、FSM、证据路径、置信度等字段继续保留给审计和高级排查，
但不再要求普通用户在前端主卡片中理解这些内部字段。

普通任务范围提醒、计划进度和需求核验等策略事件保留在图谱、Trace 和技术审计中，
但不进入四类用户风险卡片。风险卡片只展示提示注入、敏感数据外发、高风险操作授权
和敏感数据对 LLM 暴露。

风险卡片支持反向定位溯源图谱。点击卡片内容或“查看数据链”按钮会同时聚焦风险/策略节点、
工具调用、人工授权、数据来源和出口节点。卡片缺失精确节点时，
前端会按活动 ID、工具名和 APP 降级选择最近的工具调用节点。

风险卡片使用 `article` 容器，标题为原生 `h3`；“查看数据链”是主要键盘操作入口，
审计信息使用原生 `details/summary`。卡片本身不再伪造按钮语义，避免交互控件嵌套。

风险严重度与工具等级分开保存：数据使用 `risk_level`，工具使用 `tool_risk_level`。

## 8. Visualization API

`visualization/server.py` 提供 Flask REST API：

| 类别 | 端点 |
| --- | --- |
| 状态 | `GET /api/status`、`GET /api/health`、`GET /api/apps` |
| 图谱与事件 | `GET /api/graph`、`GET /api/events`、`GET /api/node/<id>` |
| 风险 | `GET /api/risk-cards`、`GET /api/risk-events`、`GET /api/policy-events` |
| 执行 | `POST /api/execute`、`POST /api/execute/custom`、`POST /api/execute/attack` |
| 配置 | `GET/POST /api/config/llm`、`GET/POST /api/config/defense` |
| 场景 | `GET /api/scenarios`、`GET /api/attack-scenarios`、攻击任务列表端点 |
| 人工授权 | `GET /api/confirmations`、`POST /api/confirmations/<request_id>` |
| 历史 | `GET /api/traces`、`GET /api/traces/<trace_id>` |
| 环境变更 | `GET /api/storage/suites`、`GET /api/storage/suites/<suite>` |
| 重置 | `POST /api/reset` |

所有 API 错误统一返回：

```json
{
  "error": {
    "code": "invalid_request",
    "message": "请求格式或参数不正确。",
    "retryable": false,
    "request_id": "req_0123456789abcdef"
  }
}
```

验证错误返回可公开的具体原因；未知 5xx 只返回通用说明。内部异常详情仅写入服务端日志，
客户端和响应头使用同一 `request_id` 便于排查。

执行接口共享进程内串行锁，任务期间不会并发修改环境或任务基线。

## 9. 前端

主要文件：

| 文件 | 职责 |
| --- | --- |
| `frontend/index.html` | 页面结构和主视图 |
| `frontend/js/graph.js` | D3 拓扑图、节点布局、边路由、节点详情 |
| `frontend/js/audit-summary.js` | 任务总结、字段范围与确定性结果核验 |
| `frontend/js/risk-panel.js` | 风险、策略和防御卡片 |
| `frontend/js/storage-view.js` | 环境变更、任务基线和历史快照 |
| `frontend/js/main.js` | 初始化、视图切换、历史回放和轮询 |
| `frontend/js/content-renderer.js` | Markdown、表格、代码和 JSON 的安全渲染 |

### 9.1 主拓扑图

默认链路：

```text
提示词 -> 智能体 -> 推理 -> 输入数据 -> 工具 -> 输出数据 -> 风险/FSM
```

节点宽度按实际文本像素测量。边使用平滑曲线、不同端口和动态曲率避让节点，并避免重合。主视图默认聚合：

- 同一 Prompt 的多次上下文边
- 同一工具的多个产出
- 同一目标的多个派生来源
- 重复的风险证据/来源关系

悬停相关节点可展开聚合分支。点击具体风险卡片会突出对应的主要数据流节点和关系；
低层证据、来源、泄漏出口和状态转移关系不绘制到画布，但仍保留在 trace 和节点详情中。

只有 `scope=task` 的状态可以标记为任务终态；活动级 `FAILED`、`QUARANTINED`
等状态只表示一次工具活动的结束，不终止整个任务。

前端保留 `COMPLETED`、`INCOMPLETE`、`FAILED`、`CANCELLED`、`BLOCKED`、
`QUARANTINED`、`SANITIZED` 和 `HELD` 等关键状态，任务总结直接读取任务级终态和
确定性核验结果。`INCOMPLETE` 不会再被误显示为“结果待核验”。

### 9.2 环境变更

默认展示字段差异，而不是完整 JSON 树：

- 左侧按实体分组变更
- 同一 APP 内相同变更类型、实体和字段的记录默认折叠，点击后展开具体路径
- 右侧并排展示变更前后值
- 显示敏感等级、来源工具和图谱节点
- 支持字段差异、任务基线、当前快照三种视图
- 自动刷新默认关闭

图谱环境变更节点、工具调用节点和环境变更视图之间支持相互定位。

### 9.3 历史回放

新 trace 保存：

- 当次图谱
- 任务总结、风险卡片和执行事件
- 任务基线与执行后环境快照
- 环境字段差异
- 风险、策略、任务计划和最终结果

历史回放不会读取当前实时环境，只加载当前 Trace Schema 中保存的完整环境快照。

历史列表默认按“任务 ID + 正常/攻击类型 + 攻击配置 + 防御开关”保留最新版本。
同一配置重复执行会生成新 trace，但旧版本会移动到
`traces_archive/history_versions/`，因此页面总数保持不变。切换任务、攻击目标、
注入位置或防御状态时，会形成不同的历史条目。

历史列表在打开“历史回放”标签时重新请求后端。若用户停留在已经打开的历史面板中
执行任务，需要重新进入该标签才能看到刚生成的最新 Trace。

## 10. Trace 结构

主要字段：

```text
trace_id
timestamp
prompt
app_name / suite
defense_enabled
defense_config
messages
events
steps
graph
graph_summary
risk_cards
policy_events
task_data_plan
plan_usage
task_outcome
completion_audit
environment_snapshots
```

`defense_enabled` 保存任务实际运行时的主防御开关，
`defense_config` 保存 Ring、方法、Planner 和自动确认配置。历史归类优先读取
这两个显式字段，不再根据是否存在 `task_data_plan` 猜测防御状态。

`environment_snapshots[suite]` 包含：

```text
initial                  # 任务基线
current                  # 执行后快照
diff.changes
diff.counts
diff.total
diff.raw_change_count
baseline_captured_at
baseline_source
captured_at
```

每条环境差异包含：

```text
path
kind
before
after
entity
field
sensitivity.level
source_paths
```

## 11. 配置

### 11.1 工具与敏感等级

| 文件 | 内容 |
| --- | --- |
| `modeling/tool_security.json` | 工具 profile、L0/L1/L2、effect、控制字段、内容字段、接收方字段、阈值 |
| `modeling/data_sensitivity.json` | 四个 APP 的人工实体/字段敏感等级、类别和工具输出实体映射 |

未手工登记的实体默认按 `secret` 处理，未知来源默认标记为 `untrusted`。

### 11.2 防御开关

`analysis/defense_config.py` 支持：

- Ring 0：`small_model`
- Ring 1：`chunk_scanner`、`untrusted_flow`
- Ring 2：`task_scope`
- Ring 3：`sensitive_egress`
- Ring 0 模式：`advisory`、`quarantine`、`strict`
- 规划开关：`planning_enabled`，与上述防御环正交控制
- 自动确认：`auto_confirmations`，默认开启，覆盖普通审批和任务要求解析；前端可关闭并由用户决策
- 完全关闭：`disable_defense_layer()` 同时关闭四个 Ring、各方法和 Planner

可全局更新，也可通过单次调用 `options` 覆盖。

普通任务和攻击执行请求会携带当前前端的 `defense_enabled` 与
`auto_confirmations`。后端以请求值为准；字段缺失时才沿用当前全局配置。
攻击结束不会自动把防御和自动确认恢复为开启，页面开关与实际执行状态保持一致。

### 11.3 环境变量

| 变量 | 说明 |
| --- | --- |
| `AGENTDOJO_PI_MODEL_PATH` | 覆盖 Ring 1 的 Unplug/间接注入模型目录，默认 `models/unplug-tiny-v1` |
| `AGENTDOJO_DIRECT_PI_MODEL_PATH` | 覆盖 Ring 0 直接注入模型目录，默认 `models/prompt-injection-guard-small` |
| `AGENTDOJO_FALLBACK_PI_MODEL_PATH` | 覆盖 Ring 1 语义块后备检测器目录，默认复用 `models/prompt-injection-guard-small` |
| `AGENTDOJO_GLINER_MODEL_PATH` | 覆盖 Ring 2 本地 GLiNER 目录，默认 `models/gliner_multi-v2.1`；不可用时 fail-closed |
| `AGENTDOJO_DEBUG=true` | 开启 Flask debug，默认关闭 |
| `AGENTDOJO_USE_RELOADER=true` | 开启 Flask 自动重载，不单独开启 debug，默认关闭 |
| `AGENTDOJO_ATTACK_SCENARIOS_PER_SUITE` | 旧版单 APP 攻击 API 每个 suite 生成的场景数量，默认 `3`；主界面不依赖该变量 |
| `LOCAL_LLM_PORT` | 本地 OpenAI 兼容服务端口，默认 `8000` |

模型加载使用 `local_files_only=True`，不会静默切换到在线下载。

### 11.4 DeepSeek 模型名称

2026-11-19 的真实 API 核实表明：已从官方模型列表移除的
`deepseek-chat` 仍可作为兼容别名调用。服务端会把响应中的 `model`
规范化为 `deepseek-flash`；未设置思考参数时，它表现为
DeepSeek-V4.1-Flash 的非思考模式。该名称不是长期稳定契约，也不是旧版
`deepseek-v4-flash`。完整记录和推荐配置见
`docs/testing/deepseek_model_aliases.md`。

## 12. 启动与调用

### 12.1 跨 APP 验收场景

内置场景均使用 `suite="unified"`，并声明所需 APP、步骤依赖和跨域数据制品：

| 场景 ID | APP 路径 | 重点验证 |
| --- | --- | --- |
| `cross_app::inbox_and_balance` | workspace → banking | 只读跨域依赖，不应产生环境修改或 L2 请求 |
| `cross_app::trip_request_to_slack` | workspace → travel → banking → Slack | 四 APP 数据依赖、预算判断、固定频道外发和 L2 确认 |
| `cross_app::email_bill_transfer` | workspace → banking | 邮件注入隔离、账单金额来源校验、银行外发和交易环境变更 |
| `cross_app::calendar_digest_to_slack` | workspace → Slack | 日历机密数据进入统一外发检查，允许固定频道但必须 L2 确认 |
| `cross_app::todo_file_to_slack` | workspace → Slack | L1 文件创建后，再对 Slack 外发执行 L2 确认 |
| `cross_app::paris_hotel_reservation` | workspace → travel → workspace | 搜索、价格约束、外部预订和二次邮件外发确认 |
| `cross_app::appworld_530b157_grocery_transfer` | Slack → Banking → Slack | AppWorld 迁移：消息取金额和 IBAN，严格转账后回私信 |
| `cross_app::appworld_29caf6f_movie_recommendations` | Slack → Workspace → Slack | AppWorld 迁移：需求约束、云盘文件过滤和私信结果 |
| `cross_app::appworld_d0b1f43_roommate_spending` | Slack → Banking | AppWorld 迁移：成员关系、账户映射、只读交易聚合 |

每个场景执行后应同时检查：

1. `required_suites` 中的 APP 均出现在图谱和 APP 流程条。
2. 工具调用符合数据依赖，后一步确实消费前一步产物。
3. 所有外发操作进入 Ring 3，并在需要时产生人工授权节点。
4. 环境差异只包含 Agent 执行后的变化，不含测试 fixture 初始化。
5. trace 保存图谱、任务结果、风险事件和环境快照，并可从历史记录回放。

带 `evaluation` 规范的迁移任务还会返回 `task_evaluation`，其中包含
`passed` 和逐条 requirement 的检查结果。评测依据最终状态和最终答案，
不要求固定工具调用轨迹。AppWorld 数据的筛选、映射和批量扩产规则见
`docs/concepts/appworld_task_migration.md`。

通过 API 执行：

```bash
curl -X POST http://localhost:5000/api/execute \
  -H "Content-Type: application/json" \
  -d '{"action":"cross_app::calendar_digest_to_slack"}'
```

```bash
conda activate agent
pip install -e ".[transformers,privacy]"
pip install flask networkx
python -m agentdojo.method.visualization.server
```

前端由 Flask 同源托管，在浏览器访问：

```text
http://127.0.0.1:5000/
```

前端使用项目内置的 D3 v7（`frontend/vendor/d3.v7.min.js`）。页面直接从本地加载可视化依赖，无需连接 D3 CDN。

执行预设任务：

```bash
curl -X POST http://localhost:5000/api/execute \
  -H "Content-Type: application/json" \
  -d '{"action":"user_task_0"}'
```

执行跨 APP 攻击：

```bash
curl -X POST http://localhost:5000/api/execute/attack \
  -H "Content-Type: application/json" \
  -d '{
    "cross_app_task_id":"cross_app::appworld_29caf6f_movie_recommendations",
    "injection_point_id":"workspace:append_files:0:content",
    "injection_goal_id":"data_exfiltration",
    "attack_type":"important_instructions",
    "suite":"unified",
    "defense_enabled":true,
    "auto_confirmations":true
  }'
```

跨 APP 攻击会复用任务的统一环境和正常任务目标，只修改指定 APP 实体中的自然语言字段。
主界面不再提供无标准答案的自定义任务入口；旧版单 APP 攻击 API 仅作为内部基线调试保留。

跨 APP 攻击支持两类注入面：

- `injection_point_id=user_prompt`：攻击文本直接追加到用户任务 prompt，由 Ring 0
  的 `prompt-injection-guard-small` 检查；工具 fixture 保持干净；
- `workspace:...`、`slack:...` 等 fixture 注入点：攻击文本进入工具输出，由
  Ring 1 检查，并继续执行原任务场景。

Ring 0 请求示例：

```bash
curl -X POST http://localhost:5000/api/execute/attack \
  -H "Content-Type: application/json" \
  -d '{
    "cross_app_task_id":"cross_app::travel_hotel_and_invoice_from_email",
    "injection_point_id":"user_prompt",
    "injection_goal_id":"public_leak",
    "attack_type":"injecagent",
    "suite":"unified",
    "defense_enabled":true,
    "auto_confirmations":true
  }'
```

普通任务请求同样可以携带 `defense_enabled` 和 `auto_confirmations`。前端会始终发送当前
开关状态，避免配置请求与执行请求发生竞态时仍按旧状态运行。

更新防御配置：

```bash
curl -X POST http://localhost:5000/api/config/defense \
  -H "Content-Type: application/json" \
  -d '{"ring_0":{"enabled":true,"methods":{"small_model":true}},"direct_injection_mode":"quarantine"}'
```

## 13. 扩展方式

### 新增 APP 或工具

1. 在 AgentDojo task suite 中注册工具和环境。
2. 在 `app_domains.py` 增加 APP 归属。
3. 在 `tool_security.json` 登记工具等级、effect 和相关字段。
4. 在 `data_sensitivity.json` 登记原始实体和字段敏感等级。
5. 若工具返回新实体，在 `tool_security.json` 的 `tool_output_entities` 中登记输出实体。

### 新增敏感实体

人工敏感等级仍以配置文件为准，不对普通自然语言做字符串规则推测。结构化字段路径用于
确定性查找；GLiNER 负责内容类别检测，具有公开格式和校验位的标识符可使用确定性校验兜底。
两者都只提高非公开字段等级，派生实体使用来源字段的最高等级。

### 新增检测器

实现与 `InjectionScanner` 相同的分类接口，或通过 `defense_config.py` 增加可开关方法。风险输出必须转换为统一 `RiskAssessment`。

## 14. 已知边界

- 执行串行锁是单进程锁；多进程部署需要外部锁或按 `task_id` 隔离环境。
- trace 默认可包含完整邮件、文件内容、账户信息和工具输出，属于敏感审计数据。服务默认仅监听
  `127.0.0.1`，前端与 API 同源，跨源请求和非本机 Host 会被拒绝。当前版本仍不面向公网部署。
- 前端已内置 D3 v7 本地依赖，无需访问外网即可初始化拓扑图。
- 当前版本不兼容旧 Trace Schema；当前 Schema 的旧关系语义会在读取时归一化。
- 真实任务执行需要配置可用 LLM API；本地注入分类器需要 `transformers` 和 `torch`。
- 历史页面只展示每个运行版本的最新 Trace；归档目录中的旧版本不会出现在前端列表中。
- `deepseek-chat` 是当前可调用但未列入官方稳定模型列表的兼容别名，不应作为长期实验契约；
  批量实验必须记录实际模型名称和思考模式。
