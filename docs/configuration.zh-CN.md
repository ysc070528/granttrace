# 配置指南

> 2.6.0 起的安全边界：针对命令行指定的外部目标，由于无法独立观测服务端权威持久化状态，主动 PATCH / PUT 检查会在发出任何写请求前停止并记为 `INCONCLUSIVE`（`unverified_state_authority`）；现有的 `--allow-write-tests`、`write_allowlist`、`field_map` 和 `consistency: strong` 配置仍可解析，但不会解除该外部写入阻断。内置 `granttrace demo` 直接核验自有数据库，完整演示 PATCH 写入、独立读回与回滚。历史设计与复核记录归档于 [状态权威性复核](audits/pr42-state-authority-review.md) 与 [整合验收](audits/pr43-integration-review.md)。

[English](configuration.md) · [返回项目首页](../README.zh-CN.md)

## 推荐首次接入流程

`OpenAPI → granttrace init → 人工填写与核对 → granttrace validate → granttrace plan → 人工确认 → 只读扫描`

对外部目标，流程到只读扫描为止；下文第 6 步的主动 PATCH 目前只在能直接核验自有数据的内置 Demo 中执行。

1. **离线生成草稿**：

```bash
granttrace init --spec openapi.json config.local.json
```

生成 `config.local.json` 与 `config.local.checklist.json`，列出账户、资源参数、GET 必填的 header / cookie 值和 PATCH / PUT 独立读回待填项。业务 header / cookie 按发出请求的 Owner、Visitor、Anonymous 各起草一个占位值（各身份相同时可合并到 `common`）；必填的认证 header 起草在 `identities.*.headers`，必填的认证 cookie 起草在 `identities.*.parameters`，只给 Owner / Visitor。安全要求用到的 `apiKey` `in: cookie` 会话 Cookie（如 `SESSIONID`）即使操作没有声明该参数，也起草在 `identities.owner.parameters` 与 `identities.visitor.parameters`，随该身份的每个请求发送；见 [会话 Cookie](#会话-cookie)。可选参数、被忽略的 `Accept` 等声明和不支持的 cookie 形式不起草，checklist 逐项说明原因。已有文件不会被覆盖，不复制规范里的示例凭据或资源值，不发送请求。`write_allowlist` 默认为空，没有授权任何主动 PATCH。命令还会提示有多少读取操作等待人工确认（见 checklist 中的 `read_authorization_review`）。

2. **人工核对配置和 checklist**：填写不同的有效 Owner / Visitor 测试凭据（或用 `${NAME}` 引用环境变量，见[从环境变量读取凭据](#从环境变量读取凭据)）、各自可丢弃资源和业务授权预期；工具不会推断资源归属、管理员或团队共享权限、`expected_visitor_access`、`expected_public`。候选写字段和 GET 路径只是 OpenAPI 合同提示，须自行确认读回独立性、`field_map`、一致性与恢复路径；PUT 读回还须返回完整根文档，`field_map` 只能把字段映射到相同路径。首次只读接入可移除未填写且不用的 `readbacks`，保持 `write_allowlist: []`。替换全部 `__GRANTTRACE_INPUT__:` 占位值，完成审核后才移除 `_granttrace_draft`；未完成的草稿仍会阻止验证、计划与扫描。

3. **离线验证配置与选定规范**，不发送请求：

```bash
granttrace validate --spec your-openapi.yaml --config config.local.json
```

检查成功输出中的数量、scope、模式和警告。允许清单有条目时，只表示主动 PATCH 配置存在；这一步没有启用写测试。没有选定规范的 config-only 检查不执行 operation/spec 交叉检查，须再显式提供 `--spec`，详见 [验证模式](advanced.zh-CN.md#离线验证的两种范围)。

指定规范后，检查配置操作是否声明于规范，以及实际生效的显式 path / query 参数值是否满足支持的 schema 约束。不存在的允许清单、BOLA、operation-level 参数或 readback 关联 PATCH 操作会报错。独立 GET readback 不在规范中时保留支持并给出 warning，须人工确认其路径与参数；这项 warning 不能证明接口存在或可恢复。

4. **生成并审阅本地计划**：

```bash
granttrace plan --spec your-openapi.yaml --config config.local.json --export-json plan.local.json
```

`granttrace plan` 发送 **0 请求**，不登录、不刷新凭据、不做 DNS/连接探测，不发送 GET 或 PATCH。stderr 摘要显示检查数量与计划中的写入资格；`plan.local.json` 仍只包含计划 JSON。此处 `--target` 可省略，省略时计划使用本机回环占位地址。

5. **人工确认后，第一次真实扫描保持只读**：将示例地址替换为已授权的测试目标。

```bash
granttrace scan --spec your-openapi.yaml --target https://authorized-test.example \
  --config config.local.json --export-json result.local.json
```

真实扫描会发送读取请求；上例没有任何写入选项，因此发送 **0 PATCH**，即使配置中已有允许清单。终端推荐的首次真实扫描同样保持只读。

6. **以后有需要才显式开启主动 PATCH**：对外部目标，即使满足以下全部条件，PATCH / PUT 仍会在写入前停止并记为 `INCONCLUSIVE`（见文首说明）；这些条件描述的是能核验权威状态的场景。同时需要明确的 `write_allowlist`、合法独立 GET readback 映射、真实扫描中的 `--allow-write-tests`，以及运行时的快照、写入与恢复条件。先人工确认专用可丢弃资源、字段映射、读回一致性及恢复预期，再单独选择写模式；配置条目存在或计划显示 `writes_enabled` 都不证明实际目标可恢复。

OpenAPI 描述接口合同；validator 检查配置结构及支持的语义。二者不能证明资源归属、预期授权策略、合法测试权限、生产 readback 一致性或真实 PATCH 恢复能力。尤其 `consistency: "strong"` 是操作者经核实后的约定，不是离线工具验证出来的保证。

## 合法团队共享和管理员访问

```json
{"bola": {"GET /documents/{id}": {"expected_visitor_access": "allow", "resource_id_paths": ["id"]}}}
```

`expected_visitor_access` 默认是 `deny`。只有业务方确认当前 Visitor 有权读取所选 Owner 资源时才使用 `allow`。有效且不同的 Visitor 自有资源、可信匿名拒绝及具体跨资源数据证据满足时输出 `AUTHORIZED`，不生成漏洞发现。配置允许却实际拒绝归为 `INCONCLUSIVE`。匿名泄露或无效基线不会被 `allow` 豁免。

该配置仅适用于本次身份与资源组合。相同操作检查不获授权的用户或另一租户时，要更换测试配置并设为 `deny`。工具不会由团队名或角色名自动推断权限。真值与统计见 [业务场景验收](business-scenarios.zh-CN.md)。

## 用 404 隐藏他人资源的 API

```json
{"bola": {"GET /books/{title}": {"resource_id_paths": ["book_title"], "not_found_is_denial": true}}}
```

有些 API 不返回 403，而是对他人资源返回 404（例如按“标题 + 当前用户”查询，他人的资源就是“不存在”）。默认情况下 404 不算拒绝：它同样可能是参数值写错或资源已删除，因此结论是 `INCONCLUSIVE`。确认该操作确实用 404 隐藏他人资源后，可设置 `not_found_is_denial: true`，此时 Visitor 或 Anonymous 收到的 404 只在同时满足以下条件时按拒绝处理：

- Owner 对同一请求得到有效响应（2xx 非空 JSON）；
- 404 正文为空，或只是“未找到”类拒绝：`{"detail": "Not found."}`、`{"status": "fail", "message": "Book not found!"}`、`{"code": 404, "message": "Resource not found"}`、Problem Details（`title: "Not Found"`、`status: 404`）等，消息须完整匹配 “not found / does not exist / no such …” 等语法，最多含一个表示资源类型的单词；
- 正文中没有任何 Owner 响应里的值（例如 `"alice not found"` 在 Owner 名为 alice 时不算）。

不满足时 404 保持默认含义。满足时 BOLA 可得出 `SECURE`（置信度 0.95，低于明确的 403），匿名 404 也可作为 BOLA 确认和认证检查所需的干净拒绝基线；同一操作的 Broken Authentication、BFLA 和集合检查一并适用，BOPLA 字段规则不受影响。证据中记录 `not_found_is_denial: true`，被采纳的 404 显示为 `AUTH_DENIED`，理由写明该设置。

## 新增只读检测的证据策略

以下示例仍属于按操作配置的 `bola` 节。`private_data_paths` 表示业务方已核定所选 Owner 基准中这些**具体值属于 Owner 私有数据**；不能仅因字段名敏感或响应中出现 Owner ID 就填写。不要配置公共商品名、通用状态或共享值。

```json
{
  "bola": {
    "GET /orders": {
      "private_data_paths": ["items[0].private_note"],
      "expected_visitor_access": "deny"
    },
    "GET /admin/settings": {
      "private_data_paths": ["deployment_secret"],
      "required_role": "administrator",
      "owner_role": "administrator",
      "visitor_role": "member"
    }
  }
}
```

认证暴露确认要求有效 Owner 基准、规范确实要求认证、匿名有效响应与经核定的私有值精确匹配。公共响应、错误包装、空集合和 HTTP 200 本身不构成高危确认。错误/拒绝正文中的私有匹配仅保留为线索。全局 `security` 被操作级声明覆盖；`security: []` 和包含 `{}` 的可选认证允许匿名，不能据此确认认证缺失。规范未要求认证、但某字段仍不得被匿名或其他用户读取时（例如调试接口列出所有用户的密码），用 [BOPLA 字段规则](#bopla对象允许读取特定字段仍禁止读取)声明该字段只许 Owner 读取；字段 deny 不受操作公开影响。

BFLA 的角色仅做精确比较，不推断角色继承。Owner 必须具有明确要求的角色，Visitor 必须不具有该角色，且存在受保护业务数据证据和干净匿名拒绝基线。管理路径、tag、operationId 和 summary 只能选择候选检查；无权限策略时不能确认严重越权。公开策略与所需角色或私有值策略冲突时保守输出 `INCONCLUSIVE`。

无选择器的认证集合会进行只读比较；缺少私有值策略时，Visitor 的 200 响应和“没有 Owner ID”都不能证明隔离。明确配置私有路径的无路径占位符集合也支持分页等 query 参数。精确数组索引不跟踪重排或分页中的其他记录；值改名、换索引或未配置的字段可能漏检，不能从未匹配推导安全。Visitor 干净拒绝且 Owner 基准有效时才可在该拒绝范围判为 `SECURE`。明确允许共享仍需正向数据证据与干净匿名拒绝，结论仅为所选身份对的 `AUTHORIZED`。

已有对象选择器默认维持 BOLA 证据模型；显式新增私有值或角色策略后才增加独立检测项。同一组 GET 观察可以支持多项检查，不会为每项重复发送请求。端点按方法加规范路径去重；未启用 BOPLA 时确认数量维持原检测项语义，启用 BOPLA 的操作按下述关联泄露组去重。确定性端点要求每种已选检查均有确定且实际尝试过的结果。

已有 `resource_id_paths` 只声明对象标识证据，不声明整个集合的所有权；无对象选择器且只有该旧策略时，原 BOLA 项仍为 `SKIPPED`。认证和功能检查单独记录；添加经过人工核定的 `private_data_paths` 才选择新的集合证据模型。

PUT 的配置能解析不表示可执行。普通外部 PUT 始终受权威状态门阻断。仅内部直接观察实际状态的受控集成支持 `application/json` 全根文档替换：拒绝 envelope、非恒等字段映射、忽略字段和 baseline overrides；完整原快照用于恢复。该夹具能力不能作为通用外部 API 的证明。PUT 不导出仅含探针字段的 cURL 命令。

## BOPLA：对象允许读取，特定字段仍禁止读取

`bopla` 是独立、显式启用的字段许可节；不改变已有 `bola.expected_visitor_access`、匿名认证或功能角色规则。共享对象可以继续按 BOLA 判断为 `AUTHORIZED`，其中仅 Owner 可读的字段仍按 BOPLA 的 deny 规则检查。OpenAPI `security: []` 允许匿名读取操作，也不覆盖明确的字段限制。`readOnly` 和字段名称均不产生读取授权规则。

下面是需要合并进已有测试身份配置的最小示例。先由业务方核定身份、资源归属、字段许可及私有值的完整表示，再执行原有离线验证与只读扫描流程：

```json
{
  "parameter_values": {
    "GET /documents/{id}": {"owner": {"id": "doc-a"}, "visitor": {"id": "doc-b"}}
  },
  "bola": {
    "GET /documents/{id}": {"expected_visitor_access": "allow", "resource_id_paths": ["id"]}
  },
  "bopla": {
    "GET /documents/{id}": {
      "policy_id": "document-fields-v1",
      "context_id": "selected-owner-document",
      "resource_binding": {"id": "doc-a"},
      "fields": [{
        "rule_id": "note-owner-only",
        "path": "private_note",
        "baseline_representation": "full_private_value",
        "value_is_resource_specific": true,
        "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}
      }]
    }
  }
}
```

`resource_binding` 直接配置响应精确路径与本次预选资源值，例如 `{"tenant_id":"tenant-a","id":"doc-a"}`。Owner 与低权成功响应都必须匹配全部锚点，JSON 类型也须一致。这里使用显式选中值，没有自动从参数推导资源归属。数组字段如 `items[0].private_note` 还必须配置同项锚点，例如 `{"items[0].id":"doc-a"}`；只比较固定位置，不搜索其他项或追页。同名字段在其他路径、不同资源或不同 context 中不能复用本规则的结论。

每条字段规则必须明确 Owner `allow`。Visitor/Anonymous 的许可分别配置；缺项是未知，不能默认为 deny。公开或合法共享字段配置 `allow`，其有效正面比较为 `AUTHORIZED`。deny 的确认还要求 `full_private_value` 和 `value_is_resource_specific: true`：二者是业务核定声明，不能为公共常量、通用状态、重复常见值或已脱敏值虚填。缺声明、无效 Owner、不同值/类型、缺字段、null、mask、不完整响应或绑定失败均不能确认，也不能据此宣称整个对象安全。冲突、非法路径及非 GET 配置离线报错，运行时不发送请求。

已取得的同操作/资源/身份 GET 观察由各检查共享，不按字段重复请求；只选择 BOPLA 的操作仍须取得必要的身份基准。默认 GET 安全门和外部 PATCH/PUT 阻断保持。BOPLA 操作的响应 body/hash 不持久化，已知字段私有值强制脱敏，`--include-sensitive-evidence` 也不能解除。字段、身份检查项与关联泄露组分别计数；多个标签不增加独立漏洞数。完整 verdict、统计和不支持边界见 [BOPLA 只读说明](bopla-readonly.zh-CN.md)。

## 参数值与编码

优先使用参数声明对应的原生 JSON 类型；历史标量字符串仅按下述规则兼容。数组和布尔值统一按规范序列化，独立读回使用同一编码器。支持范围与明确拒绝的格式见 [参数规则](parameter-serialization.zh-CN.md)。

`integer` 参数同时支持 `1001` 和历史字符串 `"1001"`；字符串必须是规范 ASCII 十进制整数，例如 `"0"`、`"-1"`。拒绝 `"01"`、`"+1"`、`"-0"`、带空白的值、`"1001x"`、`"1.5"`，布尔值也不能冒充整数。`number` 的历史字符串必须是合法 JSON 数字、解析后有限，且 `str(parsed) == input`，从而保持请求中的数值文本不变；不会将 `"1e2"` 改写成 `100.0`。`boolean` 除原生布尔值外，仅兼容精确的 `"true"` / `"false"`，不接受 `"True"`、`"1"` 等别名。

不会把数组或对象字符串解析为容器。兼容标量经规范化后仍须满足支持的 enum、数值范围、字符串及容器约束；复杂或不支持的 schema 不能建立参数有效性。身份的 `id` 是身份标识，不代替 `parameters` 中参数自身的类型约定。

## 配置结构

`config.json` 是 UTF-8 编码的 JSON 文件，可以带字节顺序标记（BOM）。同一对象中重复出现的成员会报错并给出行列号：否则只有最后一个取值生效，文件的实际含义与审阅者看到的不同。支持以下信息：

- `identities`：Owner、Visitor 和 Anonymous 的 ID、令牌、请求头及身份参数；其中的字符串可以引用环境变量，见[下文](#从环境变量读取凭据)。
- `parameter_values`：按 `METHOD /path` 为非身份参数提供确定的有效资源值。
- `write_allowlist`：声明 PATCH / PUT 检查范围；仍受权威状态验证门控制，普通外部 API 不会因该声明解锁写入。
- `readbacks`：写接口对应的独立 GET 路径、字段映射及一致性约定。
- `read_authorizations`（可选）：操作者确认只读、但缺少一致读取证据（UNKNOWN）或仅因规范元数据被拒绝的操作，
  按 `METHOD /path` 逐项列出，见[只读授权](#只读授权read_authorizations)。
- `bola`（可选）：按操作配置公开/共享策略、资源标识、私有数据证据路径、明确的功能权限边界，以及是否把隐藏资源的 404 视为拒绝（`not_found_is_denial`）。
- `bopla`（可选）：按操作和选中资源配置精确字段许可；仅支持 GET，字段规则不继承整对象公开/共享许可。
- `identity_isolation`（可选）：明确授权多个身份共享的应用级网关请求头（`shared_gateway_headers`），见下文“共享网关请求头”。

简化示例：

```json
{
  "$schema": "https://raw.githubusercontent.com/ysc070528/granttrace/main/config.schema.json",
  "identities": {
    "owner": {
      "id": "1001",
      "token": "Bearer ${OWNER_TOKEN}",
      "parameters": {"user_id": "1001"}
    },
    "visitor": {
      "id": "1002",
      "token": "Bearer ${VISITOR_TOKEN}",
      "parameters": {"user_id": "1002"}
    },
    "anonymous": {"id": null, "token": null, "parameters": {}}
  },
  "write_allowlist": [
    "PATCH /api/users/{user_id}/settings"
  ],
  "readbacks": {
    "PATCH /api/users/{user_id}/settings": {
      "method": "GET",
      "path": "/api/users/{user_id}/profile",
      "consistency": "strong",
      "field_map": {"role": "role"}
    }
  }
}
```

凭证也可以通过 `headers` 配置 API Key、Cookie 或自定义鉴权头。HTTP 请求头只能携带 ISO-8859-1 字符，令牌或请求头取值中含有其他字符（例如全角字母、中文引号或忘记替换的占位文字）时，配置校验直接报错，而不是等到每个请求都失败。实际配置文件应放入密钥管理系统或加入 `.gitignore`，不要提交真实凭证。

### 从环境变量读取凭据

自 3.0 起，`identities` 下的任何字符串都可以包含 `${NAME}` 引用，加载配置时替换为环境变量 `NAME` 的值：

```json
"identities": {
  "owner":   {"id": "1001", "token": "Bearer ${OWNER_TOKEN}"},
  "visitor": {"id": "1002", "headers": {"X-Api-Key": "${VISITOR_API_KEY}"}},
  "anonymous": {}
}
```

- `validate`、`plan`、`scan`（以及 2.x 的旧参数写法）都会解析引用，时机在配置校验和任何请求之前。配置文件因此可以提交或共享，CI 从自己的密钥存储提供取值（见 [GitHub Action 示例](../examples/github-actions/granttrace-scan.yml)）。
- 只解析 `identities` 下的字符串：凭据只应出现在这里，资源值、策略和路径仍可在文件中直接审阅。其他位置的 `${` 原样保留。
- `NAME` 以字母或下划线开头，后接字母、数字或下划线。`$${` 表示字面量 `${`；其他不构成引用的 `${` 会报错。
- 变量未设置或为空时，命令在发送任何请求前以退出码 2 停止。错误信息只写变量名和配置路径（`environment variable OWNER_TOKEN is not set (in identities.owner.token)`），从不包含取值；控制台按名称列出读取了哪些变量。
- 解析后的取值与其他凭据一样处理：所有报告和日志中都会脱敏，开启 `--include-sensitive-evidence` 时也一样（见[报告隐私](advanced.zh-CN.md#报告隐私与---include-sensitive-evidence)），并受下文的身份隔离规则约束。

GrantTrace 只在加载配置时读取一次。使用短时效令牌时，请在运行前获取（例如在 CI 的前一个步骤中）并导出为环境变量。

### 只读授权（read_authorizations）

每个已记录的 GET、HEAD 操作，以及声明 `read_only: true` 的 POST，都会被归为三类之一：

- **WRITE**：有写入信号（路径动作词、查询或请求体中的写入开关、方法改写，或 operationId、summary、
  description 中的写入措辞），扫描拒绝；
- **READ**：没有写入信号，且 operationId 提供读取证据：其方法部分（按命名空间解析，如 `repos/get`、
  `BillingService.getInvoice`、`Orders_GetById`）以读取动词开头，或将动作同形词与读取对象搭配（如 `openPrice`、
  `resolveHostname`）。summary 不能把 UNKNOWN 操作变为读取：命中写入或副作用规则时会否决，在 operationId 已以读取动词开头时
  也可用于解除路径中的可消歧同形词（记为 `specification_metadata_clearance`），
  不要求以读取动词开头：名词短语（"User details"）照常读取，用策略词表以外的措辞或被动语态描述的写入
  （"The job is permanently deleted"）也不会被识别；扫描发送；
- **UNKNOWN**：两者都没有，例如没有 operationId，或 operationId 以其他词开头（`completeCart`、`payrent`）。
  扫描**默认拒绝**（`safety_signal: unverified_read`）。

确认某个 UNKNOWN 操作、或仅因规范元数据被拒绝的操作确实只读后，可以显式授权：

```json
{
  "read_authorizations": ["GET /carts/{cartId}", "POST /orders/search"]
}
```

- 每一项只授权该操作；未匹配任何已记录操作的项在配置校验中报错，不授权任何操作。
- `--authorize-unverified-reads` 一次授权所有 UNKNOWN 的 GET 和 HEAD；它不授权 POST，也不放行 WRITE。
- 授权**永远不会**放行硬信号：路径中的词表动作（`/payments/{id}/refund`）、填入值中的动作、查询或请求体中的
  写入开关、方法改写、歧义路径或写方法。GET 路径中可由读取证据解除的动作同形词（如 `GET /gists/{id}/star`）
  在授权后按该模板的字面值放行，填入的值仍逐一检查。
- POST 仍须在 `bola` 中声明 `read_only: true` 并提供请求体。
- `granttrace plan` 计划和 JSON 报告的 `read_authorization` 记录列出每个读取操作的 `risk_class` 和 `authorization_source`
  （`policy:read_evidence`、`specification_metadata_clearance`、`operator_authorization`、`operator_blanket`），
  并在 `unverified_authorized` 中逐项列出未凭策略自身读取证据放行的操作及实际尝试的请求数；控制台和 HTML 报告同样逐项列出。
  `specification_metadata_clearance` 表示规范元数据解除了动作同形词：元数据不可信，这不是无副作用的证明。
- `granttrace init` 生成的检查清单在 `read_authorization_review` 中列出待确认的操作（`pending`，附原因代码）
  和任何授权都不能放行的操作（`not_releasable`）。
- 有些生成器只用路径和 HTTP 方法生成 operationId，例如 drf-spectacular（Django REST framework）生成的
  `<路径词>_list` / `<路径词>_retrieve`。自 3.0 起，GET 或 HEAD 的这类 operationId 若除后缀外的每个词都来自该操作自身的路径，
  就算读取证据（`operation_id_framework_read_action`）：NetBox 4.7.6 的 307 个 GET 默认有 304 个为 READ，其余 3 个仍为 UNKNOWN。
  名称完全不含读取动词的生成器仍会让所有 GET 都是 UNKNOWN。
  - 当所有已记录的 GET/HEAD 都未放行时，控制台会给出说明，检查清单会加上
    `read_authorization_review.no_read_evidence`。
  - 处理方法：逐项确认后写入 `read_authorizations`；或者在测试环境中使用 `--authorize-unverified-reads`，
    它仍会拦截所有带写信号的操作。
  - 详见 [只读请求安全策略](read-only-request-policy.zh-CN.md#由-http-方法自动生成的-operationid)（英文完整规范：[read-only-request-policy.md](read-only-request-policy.md#operationids-generated-from-the-http-method)）。

目标 URL 的路径（`--target`）中任何一段表明动作时（如 `https://host/x/delete-all/api/v1`），扫描在发送前拒绝该目标。
确认该路径安全后，用 `--allow-action-target-path <目标路径>` 授权这个确切路径；路径不一致时仍拒绝。
该授权只覆盖目标基础路径，其下每个请求仍逐一检查，计划和报告记录在 `target_path_authorization` 中。

### 会话 Cookie

规范以 `apiKey`、`in: cookie` 声明的会话 Cookie 是身份的认证凭据。按方案声明的名称写进 `identities.<身份>.parameters`（`granttrace init` 起草的位置），或写进该身份的 `headers.Cookie`，两处只能选一处。它随该身份的每个请求发送，GET、只读 POST 和角色探测都一样，并与身份的 `Cookie` 请求头和已声明的业务 Cookie 合并成一个 `Cookie` 请求头；Anonymous 从不发送。

```json
"identities": {
  "owner":   {"id": "1001", "parameters": {"SESSIONID": "${OWNER_SESSION}"}},
  "visitor": {"id": "1002", "parameters": {"SESSIONID": "${VISITOR_SESSION}"}},
  "anonymous": {},
  "roles": {
    "admin":  {"role": "administrator", "parameters": {"SESSIONID": "${ADMIN_SESSION}"}},
    "viewer": {"role": "viewer", "parameters": {"SESSIONID": "${VIEWER_SESSION}"}}
  }
}
```

配置验证、`APISentinelAuditor` 构造和每个请求使用同一套身份规则（`granttrace/identity_auth.py`）：

- Owner、Visitor 和每个角色都必须有有效认证材料：token、认证头或会话 Cookie。主题、语言等普通 Cookie 不是凭据：规范声明了会话 Cookie 时只认这些 Cookie，没有声明时按名称识别（如 `session`、`sid`、`token`、`auth`）；只带普通 Cookie 的身份会被拒绝，以免它的请求以未认证身份发出、401 被误读为授权拒绝。
- Owner 与 Visitor 之间、任意两个角色之间，认证材料不能相同，也**默认不能共用任何可能识别调用者的请求头或会话 Cookie 的值**：`Authorization`、规范声明的 `apiKey` 请求头、`auth_header_names` 所列请求头，以及名称像 key、token、secret、session、sid、user、credential、signature 的请求头（如 `X-API-Key`、`X-Gateway-Token`、`Ocp-Apim-Subscription-Key`、`X-SessionKey`、`X-User-Id`），还有名称像会话的 Cookie（`JSESSIONID`、`PHPSESSID`、`connect.sid` 等，即使规范声明了别的 Cookie）。只换第二个 Cookie 或 Bearer token 不能掩盖共用的凭据。`Accept`、`X-Tenant-Id`、`X-Request-Id` 等普通请求头可以相同。唯一例外是下文经明确授权并通过校验的共享网关请求头。
- 规范的 `security` 是若干备选项（“或”），同一备选项中的方案须同时提供（“与”）。每个安全要求的每个备选项都包含的凭据（包括 `Authorization`）是必需凭据：Owner、Visitor 和所有角色要么都发送，要么都不发送；`auth_header_names` 所列认证头同样如此。缺少必需凭据的身份会因未认证被拒绝，这种拒绝会被误读为授权拒绝。规范提供备选项时（如 `[{bearerAuth: []}, {sessionAuth: []}]`），各身份可以使用不同的认证方式。
- Anonymous 不能带会话 Cookie 或规范声明的认证值，包括 `identities.anonymous.parameters` 和 `parameter_values.*.anonymous`，也不能有自己的 `Cookie` 请求头；会话 Cookie 也不能写在 `parameter_values` 的 `common` 或操作级共享值中。
- 会话值必须是合法的 RFC 6265 cookie 值，不能含分号、空白、引号或逗号。

构造之后再修改身份时，构造每个请求前都会按当时的身份再检查一次：违反规则的身份不发送请求，相关检查记为 `INCONCLUSIVE` 或 `ERROR`，原因写明 "no request was sent"。错误信息只列身份、请求头和 Cookie 的名称，不含值。

没有安全方案声明、只是名称像认证 Cookie 的参数（例如操作上声明的 `session_token`），其 `identities.*.parameters` 值只随声明它的操作发送，不算身份的认证材料。

### 共享网关请求头（`identity_isolation`）

有些 API 要求每个调用方同时提供一个应用级网关密钥（例如 API 网关订阅密钥，所有测试账户相同）和自己的 Bearer token。默认情况下这种共享会被拒绝；只有操作员在配置中明确列出该请求头，并且规范经过逐个操作的完整校验后，才允许共享：

```json
{
  "identity_isolation": {"shared_gateway_headers": ["X-API-Key"]},
  "identities": {
    "owner":   {"id": "1001", "token": "Bearer ${OWNER_TOKEN}",   "headers": {"X-API-Key": "${GATEWAY_KEY}"}},
    "visitor": {"id": "1002", "token": "Bearer ${VISITOR_TOKEN}", "headers": {"X-API-Key": "${GATEWAY_KEY}"}},
    "anonymous": {}
  }
}
```

完整示例见 [`examples/shared-gateway-key/`](../examples/shared-gateway-key/)。列出的请求头只有在以下条件全部满足时才被接受（配置验证、Python API `APISentinelAuditor(..., identity_isolation=...)` 和每个请求前的检查使用同一规则）：

- 它不是 `Authorization`、`Proxy-Authorization`、`Cookie`，名称不像会话（`X-Session-Key`、`X-SessionKey`、`SessionId`、`X-Sid` 等），也不在 `auth_header_names` 中。
- 规范的每个操作都能按扫描器实际使用的方式解析：路径项 `$ref`（OpenAPI 3.1 `components/pathItems`、3.0 外部文件）同样展开，每个 `security` 声明都格式正确。任何操作或声明无法解析时一律拒绝。
- 没有任何操作允许共享的凭据单独认证：`[{ApiKeyAuth: []}]`、`[{ApiKeyAuth: []}, {bearerAuth: []}]`，以及带匿名备选项的 `[{ApiKeyAuth: []}, {}]` 都会导致拒绝（`{}` 只表示允许匿名，不会让“仅凭 Key”的备选项失效）。
- 含该请求头的备选项不能包含 GrantTrace 无法发送或检查的方案（未定义的方案、查询参数中的 Key、mutual TLS）。
- 在该请求头适用的每个操作上（规范声明了它时为含它的操作，未声明时为所有受保护操作），每个身份都满足一个包含自己独立凭据的备选项。
- 规范中至少有一个受保护操作；仅有配置、没有规范时无法校验，一律拒绝。

即使全部满足，GrantTrace 也只证明了**规范**要求每个身份的独立凭据，并不证明后端真的按该凭据识别调用者。因此：

- 控制台打印 `[WARN] identity_isolation.shared_gateway_headers authorizes ...`。
- JSON 报告和 `granttrace plan` 计划增加顶层 `identity_isolation`：`shared_gateway_headers`（配置授权的名称）、`shared_in_scan`（本次实际以相同值共享的名称）、`"authorized_by": "configuration"`、`"backend_identity_binding": "unverified"` 和说明文字。
- HTML 报告在范围提示前显示“身份隔离提示：共享网关请求头已获配置授权，但后端身份绑定未验证”。
- 结论解读：若后端只按共享请求头识别调用者，多个身份会被当成同一调用者，可能出现 `CONFIRMED` 或 `SUSPICIOUS`（需人工确认），也可能因基线失败而 `INCONCLUSIVE`。
- Anonymous 不发送共享请求头（或发送的值不同）时，网关可能因缺少该请求头而拒绝它，这种拒绝不能说明操作要求每个身份的独立凭据。因此在 Owner 发送该请求头的操作上，`BROKEN_AUTH` 和以 Anonymous 为主体的 BOPLA 字段规则记为 `INCONCLUSIVE`（`decision_evidence.anonymous_without_shared_gateway_header: true`），不记为 `SECURE`；这些操作的认证要求本次未得到检验。
- 其他 `SECURE` 结论要求发送相同共享请求头的身份得到不同的授权结果，只按共享请求头识别调用者的后端不会产生这种结果。凭据失效的处理见下文。

升级说明（2.8.0）：此前接受的配置若让多个身份以相同值发送可能识别调用者的请求头（例如共享的 `X-API-Key`、`X-Gateway-Token`、`Ocp-Apim-Subscription-Key`），现在会在配置验证和构造时被拒绝（退出码 2），不发送任何请求。处理方式：为每个身份配置各自的值；或确认它是应用级网关密钥后，在规范中声明它并让每个操作同时要求每个身份的独立凭据，再把它列入 `identity_isolation.shared_gateway_headers`。不要通过让 Visitor 省略该请求头来绕过：缺少网关密钥的请求会被拒绝，这种拒绝可能被误读为授权拒绝。

以下情况静态检查无法判断，须自行确认：

- 必需凭据规则不逐个操作检查，也不展开路径项 `$ref`：身份可以用规范未描述的凭据认证（`auth_header_names`、`parameter_values` 中按操作配置的认证 Cookie），只有每个安全要求都包含的凭据才按必需凭据检查。规范提供备选项时，身份只带其他凭据（两个备选项都不满足）也不会被拒绝。共享网关请求头的授权则按上文逐个已解析的操作检查。
- 未定义的方案名、查询参数中的 API Key 和 mutual TLS 不参与必需凭据判断；与共享网关请求头同在一个备选项时，共享授权会被拒绝。
- 名称不像凭据、但后端用来识别调用者的请求头（例如自定义的 `X-Account`）不在默认拒绝范围内；如有此类请求头，请为每个身份配置不同的值，或把它列入 `auth_header_names`。
- 两份不同的凭据可能属于同一账户。对已正确授权的 API，Visitor 自有资源基线会失败，BOLA 记为 `INCONCLUSIVE`；角色探测没有这种基线，低权限角色若实际是特权账户，会被确认为 RBAC 违规。
- 拒绝只有在服务端接受了该身份凭据时才是授权证据。集合 BOLA、BFLA、RBAC 角色探测和 Visitor 的 BOPLA 字段规则在同一批次中没有有效的 Visitor 自有资源基线；这时 Visitor 或角色的请求若得到明确的凭据拒绝信号——HTTP `401`、JSON 拒绝信封中的业务码或状态为 `401`（例如 `200 {"code": 401}` 或 `200 {"code": 401, "message": "token expired"}`）、已识别的完整认证失败文案（例如 `"Token expired"`、`"invalid token"`、`"Unauthenticated"`、`"Authentication credentials were not provided."`、`"Token has been revoked"` 或 `"令牌已过期"`），或 `title` 为已识别认证失败文案的 RFC 9457 问题详情——或得到与 Anonymous 相同的拒绝（状态码相同，响应体除 `request_id`、`trace_id`、`timestamp` 等逐请求追踪字段外也相同；
  这类字段只在干净的 JSON 拒绝体或 RFC 9457 问题详情中忽略），记为 `INCONCLUSIVE`（`reason_category: missing_baseline`，`decision_evidence.subject_denied_with_401` 或 `subject_denial_same_as_anonymous`），不记为 `SECURE`。为保持向后兼容（并沿用证据脱敏白名单），上述所有已识别的凭据拒绝信号均复用旧标记名 `decision_evidence.subject_denied_with_401`，其含义是“凭据被拒绝”，而不只表示 HTTP `401`。对象级 BOLA、对象操作上的 BFLA 和带自有资源基线的字段规则由有效的自有资源基线证明凭据被接受，可豁免与 Anonymous 相同的非凭据拒绝；但跨资源请求得到 401 时，无论自有资源基线如何都记为 `INCONCLUSIVE`（`subject_denied_with_401`），该规则同样适用于上述所有明确的凭据拒绝信号。
- 同一批次的请求按 Owner、Visitor 跨资源请求、Anonymous、Visitor 自有资源基线的顺序发送：凭据若在两次 Visitor 请求之间失效，自有资源基线随之失败，检查记为 `INCONCLUSIVE`。有效的自有资源基线只说明凭据在那次较晚的请求中被接受，不能说明跨资源请求时也被接受，例如自有资源端点本身不校验凭据（无需认证即可读取），或令牌在跨资源请求发送时尚未生效。
- 仍然存在的限制：
  - 歧义或授权类文案的凭据拒绝：服务端用被视为授权拒绝的响应拒绝失效或无效凭据时——例如空响应体的 `403`、`403 {}`、`Forbidden`、`Unauthorized`、`Access denied` 或 `未授权`——只要该响应与 Anonymous 收到的拒绝不同，或同一批次存在有效的自有资源基线，GrantTrace 仍会将其当作授权拒绝，可能得出 `SECURE`。完全无法识别、不在 GrantTrace 拒绝词表内的 `403` 文案（例如 `"Session expired"` 或 `"Login required"`）不会被判为干净拒绝，而是记为 `INCONCLUSIVE`（不会产生虚假 `SECURE`，但不带 `subject_denied_with_401` 标记）。
  - Anonymous 与无权限有效身份返回相同拒绝：API 若对 Anonymous 和无权限的有效身份返回相同的拒绝，没有自有资源基线的上述检查只能记为 `INCONCLUSIVE`。
  - `2xx` 业务记录上可能产生的漏报：若 `2xx` 业务响应在信封层（顶层或 `data`/`result` 等包裹层）中的 `status`、`message`、`reason`、`detail`、`description`、`msg` 或 `error` 字段**完整值**恰好匹配已识别的拒绝短语（例如 `"Unauthorized"`、`"invalid credentials"`、`"unauthenticated"`、`"expired credentials"` 或 `"token revoked"`），GrantTrace 会将其归类为拒绝响应而非有效业务数据，从而可能使真实越权读取从 `CONFIRMED` 降为 `INCONCLUSIVE`（属于漏报，但不会变成 `SECURE`）。

## 配置语义校验与 IDE Schema 支持

项目内置离线配置语义校验引擎（`granttrace/config_validator.py`）以及 JSON Schema 规范文件（仓库根目录与源码包中的 `config.schema.json`）：

1. **Schema 关联与 IDE 提示**：
   在配置文件开头加入 `$schema`：
   ```json
   {
     "$schema": "https://raw.githubusercontent.com/ysc070528/granttrace/main/config.schema.json",
     "identities": {}
   }
   ```
   Schema 与配置文件放在一起时也可以写相对路径（如 `"./config.schema.json"`）。之后即可在 VS Code、PyCharm 等编辑器中获得字段自动补全、类型提示与悬停说明。

2. **离线配置语义校验（`granttrace validate`）**：
   无需目标服务在线或建立任何网络连接，检查配置结构及支持的语义：
   - 校验 HTTP 操作键格式（严格规范为单空格 `<METHOD> /<path>`，方法必须大写）；
   - 检查 `write_allowlist` 与 `readbacks` 的完整映射及声明的一致性值（`consistency: "strong"`），不证明实际服务满足该声明；
   - 执行 `ignore_readback_paths` 与写入路径/读回路径的全维度对称碰撞检测；
   - 校验身份凭证、自定义认证头提取一致性，并对未知/拼错字段提供相似度提示（Levenshtein 智能建议）。

   基本用法：
   ```bash
   # 同时检查配置和规范（返回码 0 为当前检查通过）
   granttrace validate --spec openapi.json --config config.json

   # 校验 mock 靶场的示例配置
   granttrace validate --spec examples/mock-server/openapi.json --config examples/mock-server/config.json
   ```

   - **退出码 0**：当前配置检查通过；有 warning 也保留此成功退出码，应人工阅读警告；
   - **退出码 2**：配置存在非法字段或语义冲突，一次性输出所有违规字段路径、预期值与实际值。
   > **注意**：正常扫描加载配置时，CLI 也会在初始化阶段调用同款校验逻辑；配置非法则拒绝启动（退出码 2）。离线检查成功不能证明业务授权策略正确，也不授权写测试。

## 扩展只读检测能力配置（自 v2.7.0 起引入）

以下三项均为显式启用；未配置时不发送任何额外请求。

### 1. 查询类 POST 的 BOLA 审计

POST 在 HTTP 语义上不是只读的。只有同时满足以下条件，GrantTrace 才会发送 POST：

1. `bola` 中该 POST 操作声明 `"read_only": true`（必须是布尔值 `true`）；
2. 提供请求体：`body`（每个身份原样发送的字面请求体），或 `identity_bodies`（见下）；
3. 操作的路径、`operationId`、`summary`、`description` 及填入的具体路径值（如 `{id}` 的实际值）都不表明修改（create、update、delete、add、register、login、send、approve 等）；此外 `operationId` 须提供读取证据（方法部分以 search、query、lookup、find、get、list 等读取动词开头；summary 不提供读取证据，只在命中写入或副作用规则时否决，用词表以外的措辞或被动语态描述的写入不会被识别），否则该 POST 为 UNKNOWN，只有列入 `read_authorizations` 才会发送（见[只读授权](#只读授权read_authorizations)）；
4. 读取动作不能"洗白"组合名称：`getOrCreateCart`、`findOrCreateUser`、`fetchOrGenerateKey`、
   `getOrInitializeSession`、`findOrInsertRow`、`getAndSet`、`getOrPut`、`getOrRefreshToken`、
   `getOrRotateKey`、`searchAndArchive`、`computeIfAbsent`、
   `createTableIfNotExists` 这类在资源不存在时会写入的名称一律拒绝，camelCase、snake_case、kebab-case、
   点分写法及路径段（`/carts/get-or-create`）同样适用，读取动作与写入之间隔着资源名或修饰词
   （`getNextAndDequeue`、`fetchMessagesAndAck`、`getOrAutoCreate`）、名称中夹带零宽字符或组合附加符号时也会拒绝；
   summary 或 description 写成 "Get or create a cart"、"Returns the cart, or creates one if none exists"、
   "If the cart does not exist, a new one is created" 也会拒绝。GET 与 HEAD 遵循同一组合规则。
   `getOrDefault`、`findOrFail`、`searchByNameOrEmail`、`searchOrders`、"View or export a report" 这类名称不受影响；
5. 请求体本身不得要求写入：GraphQL `mutation`（含逗号、注释等忽略符号的写法）、表示写操作的
   `action` / `op` / `mode` / `operationName`（含 JSON Patch 的 `op: replace`、`cart.create`、`users:delete`）、
   改写 HTTP 方法的 `_method: DELETE` 或 `X-HTTP-Method-Override`、为 `true` 的 `upsert`、`createIfMissing`、
   `auto_create`、`save_search` 等标志，以及设为 `false` 的 `dry_run`，以字符串形式内嵌的 JSON 同样检查。
   `create_by`、`update_time`、`delete_flag` 这类以动词开头的数据字段不算写入开关。离线验证会报错并给出原因
   （不回显请求体内容），扫描前即停止；
6. 请求的查询字符串不得包含同样的写入开关（`?upsert=true`、`?create=1`、`?_method=DELETE`、`?dry_run=false`）。
   规范中的默认值、必填参数生成值和 `parameter_values` 填入的值都在发送前检查，GET 与只读 POST 同样适用
   （结果信号 `query`）；`?page=2`、`?include_deleted=true`、`?store=1` 不受影响。

任一条件不满足即记录 `SKIPPED` 或 `INCONCLUSIVE`，请求数为 0。拒绝原因写明命中的规则（例如"读取动作与
条件写入组合"），不回显规范或请求体原文。operationId 或路径中出现 ASCII 与非 ASCII 字母混写的单词
（如把 `getOrCreate` 中的 e 换成形似的西里尔字母）时，因无法检查其中的动作词，同样拒绝。这些规则只能拦截明显的写操作，
**不能证明** POST 没有副作用；只为确认无副作用的操作声明 `read_only`。POST 遇到 429/503 不会重试。

```json
{
  "bola": {
    "POST /api/documents/search": {
      "read_only": true,
      "identity_bodies": {
        "owner": {"doc_id": "doc_owner_1001"},
        "visitor_self": {"doc_id": "doc_visitor_2002"}
      }
    }
  }
}
```

- `identity_bodies.owner` 选择 Owner 的对象；Visitor 的越权请求和 Anonymous 请求**原样重复 Owner 的请求体**，
  只更换凭据。`visitor_self`（可选）选择 Visitor 自己的对象，作为自身基线。
- `body` 永远按字面发送，不会被解释为身份映射：`{"owner": "alice"}` 就是发送给服务器的请求体。
- `body` 与 `identity_bodies` 只能二选一；请求体必须是有限的 JSON（不含 NaN/Infinity），不超过 64 KiB、
  嵌套不超过 32 层。GET 操作配置 `read_only`、`body` 或 `identity_bodies` 会被拒绝，GET 从不携带请求体。
- 非空对象、数组、字符串或数字（包括 `0`）视为选择了某个对象，按对象级 BOLA 比较；`{}`、`[]`、`""`、
  `false` 按集合接口比较，需要 `private_data_paths` 才能确认。

身份或角色的 `headers` 中把方法改写为 GET/HEAD 以外的 `X-HTTP-Method-Override`、`X-HTTP-Method`、
`X-Method-Override` 会被离线验证拒绝：这些头随该身份的每个请求发送，会把读取变成写入。

同样的规则不依赖 CLI：直接在 Python 中构造 `APISentinelAuditor` 时，带方法改写头的身份、要求写入的角色请求体会在
构造时以 `ValueError` 拒绝；构造之后再修改身份、或以其他方式传入的请求，在发送前由传输层再检查一次——带方法改写头的任何请求、
查询字符串要求写入的 GET / HEAD / POST、请求体要求写入的 POST 都不会建立连接，结果记为 `ERROR`，原因写明
"no request was sent"，不计入已发送的请求。

以下情况静态词表**不会**识别为写入，声明 `read_only` 或加入 `read_authorizations` 前须人工确认：

- 单独表示“拉取 / 接收即消费队列消息”的名称，如 `pollMessages`、`receiveMessages`：它们不含读取动词，默认归为 `UNKNOWN` 而被拒绝，但若你手动将其列入 `read_authorizations` 则会发送（注：`markAsRead`、`consumeEvents`、`getNextAndLock`、`findExpiredAndClaim`、`getorcreatecart`、`GETORCREATECART` 自 2.8.0 起已全部识别为 `WRITE` 拒绝）；
- 长度不足 5 个字母的前缀动词与未知名词无分隔连写（如自定义短缩写），或使用领域专有隐语而未出现词表动作词；
- 使用被动语态或词表以外措辞描述的副作用，如 `"The job is permanently deleted"`、`"Each search increments the quota"`；
- `"export"` 按读取（下载）处理：`queryAndExport`、`"Search or export reports"` 不会拒绝；
- 过滤条件中的动作字段，如 `{"filter": {"action": "delete"}}`、`?action=delete`，会按写入拒绝（保守处理）；动作开关（`action`、`op`、`command`、`mode` 等）的值若是 open、close 这类同形动作词加其作用对象（`?action=openTicket`、`{"op": "closeAccount"}`）同样拒绝；单独的状态过滤值（`?mode=open`、`?status=closed`）或其读取对象（`?action=openOrders`）照常发送；
- 幂等（`Idempotency-Key`、PUT 语义）不代表只读，GrantTrace 从不据此放行。

### 2. 敏感字段线索（BOPLA 启发式）

在操作配置中添加 `"detect_sensitive_exposure": true`。GrantTrace 比较同一 JSON 路径上 Owner 与 Visitor
的值，找出名称敏感（如 `phone`、`salary`、`password`、`id_card`）且未脱敏、Visitor 拿到与 Owner 相同的值：

- 只有同时满足以下条件才判为 `CONFIRMED`：`expected_visitor_access` 显式为 `"deny"`；同一组观测的
  对象级 BOLA 已判为 `CONFIRMED`；该值与 Visitor 自身基线在同一路径的值不同。其余情况为 `SUSPICIOUS`
  （线索），并在 `missing_evidence` 中列出缺少的证据。字段名本身从不构成确认。
- 与 Visitor 自身记录相同的值（如共享的总机号码）不报告；`expected_visitor_access: "allow"` 或公开接口不检查。
- 报告只包含字段路径，不包含值；Owner 的敏感值会加入脱敏列表。非标识符形式的键（如以邮箱为键）
  在路径中显示为 `*`。响应超过深度或节点上限时记为 `INCONCLUSIVE`，不做部分分析。

```json
{
  "bola": {
    "GET /api/users/{id}": {
      "expected_visitor_access": "deny",
      "detect_sensitive_exposure": true
    }
  }
}
```

需要对单个字段作出确定结论时，使用 `bopla` 中按字段的规则（见[字段级授权检查](bopla-readonly.zh-CN.md)）。

### 3. 角色矩阵（RBAC）

在 `identities.roles` 中定义命名角色，并在操作上设置 `required_role`：

```json
{
  "identities": {
    "owner": {"id": "1001", "token": "Bearer ${OWNER_TOKEN}"},
    "visitor": {"id": "1002", "token": "Bearer ${VISITOR_TOKEN}"},
    "anonymous": {},
    "roles": {
      "admin": {"token": "Bearer ${ADMIN_TOKEN}", "role": "administrator"},
      "operator": {"token": "Bearer ${OPERATOR_TOKEN}", "role": "operator"},
      "viewer": {"token": "Bearer ${VIEWER_TOKEN}", "role": "viewer"}
    }
  },
  "bola": {
    "GET /api/admin/settings": {
      "required_role": "administrator",
      "private_data_paths": ["signing_key"]
    }
  }
}
```

- 没有 `required_role` 的操作不探测角色。第一个 `role` 等于 `required_role` 的角色作为特权基线；
  基线无效时不再探测其他角色，记为 `INCONCLUSIVE`。每个其他角色发送一次同样的请求（同一 URL；POST 使用
  Owner 请求体，角色可用自己的 `body` 覆盖）。
- 判定沿用 BFLA 的证据标准：特权基线有效、Anonymous 被干净拒绝、低权限角色的有效响应包含基线中
  `private_data_paths` 的值，才为 `CONFIRMED`（矩阵中显示 `VIOLATION`）。返回数据但缺少这些证据显示为
  `UNPROVEN`（结论 `INCONCLUSIVE`）；HTML 登录页显示为 `UNREADABLE`；401/403 等拒绝显示为 `DENIED`；
  204 显示为 `EMPTY`；404 只有在开启 `not_found_is_denial` 时才视为拒绝。
- 每个被探测的角色在结果中各有一条 `RBAC` 记录，确定性覆盖率要求所有角色均有确定结论。
  矩阵出现在 HTML 报告和 JSON 的 `rbac_matrix` 中；确认的违规导出为 SARIF 规则 `GT-BFLA-001`。
- 角色名不能使用 `owner`、`visitor`、`anonymous`、`roles`；所有角色请求头的值都会脱敏。
- 每个角色需要自己的认证材料，与其他角色不同，并发送规范每个安全要求都包含的必需凭据（规则见
  [会话 Cookie](#会话-cookie)），会话 Cookie 写在角色的 `parameters` 或 `headers.Cookie` 中。否则配置验证和
  构造失败；构造后才出现的问题使该角色的探测记为 `ERROR`，不会发送未认证的请求而被误读为拒绝。凭据失效或
  属于另一个账户无法静态识别，见同节的限制。
