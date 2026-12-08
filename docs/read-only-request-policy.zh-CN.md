# 只读请求安全策略

[English](read-only-request-policy.md) · [返回项目首页](../README.zh-CN.md)

> **版本说明：** 本文是面向中文读者的架构与核心规则概览；关于完整词表、同形词消歧矩阵、查询字符串/请求体写入开关、写方法单次授权（`WriteAuthorization`）以及全部 14 条已知边界的逐项规范，请以英文完整规范 [read-only-request-policy.md](read-only-request-policy.md) 为准。

除非操作员在支持独立权威状态核验的环境中显式启用受控写测试，GrantTrace 只发送只读请求安全策略允许的请求：**具备一致读取证据的已记录读取操作**，或**经操作员显式授权的操作**——且前提是请求的各个层面均未出现任何写入信号。该策略用于降低误发状态变更请求的风险，但**不能证明某个接口在服务端一定没有副作用**：规范元数据是不可信的，服务端可能在 GET 中执行写操作，而操作员授权则代表由操作员自行承担该判断（见下文“读取分类”与“已知边界”）。本文面向维护者及直接调用 `HttpTransport` 的集成代码，说明策略的分层结构、各层检查对象与拒绝记录方式。

## 威胁模型

OpenAPI 规范本身、其中的示例值、`enum` 与 `default`、远程 `$ref` 文档以及参数值均视为**不可信输入**：它们可能陈旧、有误或带有恶意构造。操作员自己的配置（`--target`、`identities`、`read_only` 声明、请求体）视为操作员本意，但仍需经过离线与运行时校验。对目标服务器的路由行为做保守假设，覆盖常见框架的宽松解析：大小写不敏感路由、方法改写参数与请求头、传递给处理函数的矩阵参数（matrix parameters）以及宽松的请求行解析。

完整的“规范感知”策略适用于 CLI、`APISentinelAuditor` 及其受支持的扩展点（构造参数、`request_guard` 以及文档化的子类钩子 `_http_request`、`_authoritative_patch_state`）。直接使用 `APISentinelAuditor` 的 Python 程序享有与 CLI 完全一致的目标范围、路由归属、`READ` / `UNKNOWN` / `WRITE` 分类、POST `read_only` 声明校验和写入阻断。若绕过 `APISentinelAuditor` 直接实例化独立的 `HttpTransport`，则默认只执行传输层基础门禁与请求门禁（方法 Token、非读方法的 `WriteAuthorization`、方法改写头/查询/请求体、GET/HEAD 请求体阻断、路径歧义、`base_url` 下的具体路径动作词及动作基础路径阻断）；若未传入 `read_guard`、`post_guard` 与 `request_guard`，独立 `HttpTransport` 不持有 OpenAPI 规范。两个类都不是针对同一 Python 进程内任意代码的沙箱。

## 五层门禁（按序执行，任一层拒绝即不发包）

| 层级（`policy_layer`） | 位置 | 检查内容 |
| --- | --- | --- |
| 配置校验 | `granttrace.config_validator` | 发包前检查身份凭据隔离、方法改写请求头、只读 POST 请求体 |
| `auditor` | `APISentinelAuditor._http_request` → `_request_risk` 与只读策略门禁 | 方法 Token；GET/HEAD 请求体；路径歧义；规范模板元数据；具体路径；POST `read_only` 声明；写入门禁；GET/HEAD 路由归属与操作级读取决策（子类不可绕过） |
| `transport_request` | `HttpTransport.request_decision` → `request_refusal_risk` | 方法改写头、GET/HEAD 请求体与分帧头（`Content-Length` / `Transfer-Encoding`）、查询字符串写入开关、POST 请求体写入开关 |
| `transport_base` | `HttpTransport.request_decision` → `write_authorization_risk` → `read_policy_decision` | 方法 Token；`WriteAuthorization` 单次写授权；路径歧义；固定 `base_url` 下的具体路径动作词 |
| `transport_guard` | 可选的 `request_guard`、`post_guard`、`read_guard`（`APISentinelAuditor` 自动挂载） | 只增不减的附加拒绝规则 |

传输层直接读取即将发出的 `urllib.request.Request` 对象：`get_method()`、`full_url`、最终保留的请求头以及按发送字节解码的 JSON 请求体——**检查的对象就是实际发送的对象**。

## 读取分类（`WRITE` / `READ` / `UNKNOWN`）

每个已记录的 GET、HEAD 操作以及声明 `read_only: true` 的 POST，在构造审计器时由 `granttrace.scan_safety.classify_read_operation` 归入三类之一：

- **`WRITE`**：命中写入或副作用信号——路径动作词与词表规则、查询字符串或请求体写入开关、方法改写，或 `operationId`、`summary`、`description` 中的写入措辞（`read_only_risk`）。
- **`READ`**：无任何写入信号，且 `operationId` 提供正面读取证据。`operationId` 在剥离命名空间（如 `repos/get`、`BillingService.getInvoice`、`Orders_GetById`、`VirtualMachines_Get`、`UsersController_findOne`、小写双下划线 `users__get_user`、FastAPI 推荐的 `{tag}-{route_name}` 如 `items-read_items`）并剥离全小写 snake_case 标识符末尾的 FastAPI HTTP 方法后缀（如 `read_item_items__item_id__get`）后，以一致读取动词开头（`get`、`list`、`read`、`fetch`、`find`、`search`、`query`、`show`、`view`、`describe`、`retrieve`、`lookup` / `"look up"`、`browse`、`check`、`count`、`inspect`），或将动作同形词与读取对象搭配（如 `openPrice`、`resolveHostname`）。对于 `read_evidence()`，`summary` 绝不能把 `UNKNOWN` 操作变为读取：它在命中写入或副作用规则时否决，因此名词短语（`"User details"`、`"Health check"`）和以 `return` / `returns` / `download` 开头的摘要保持为 `READ`；当 GET 或 HEAD 的 `operationId` 已以读取动词开头时，不含写入信号的 `summary` 也可用于消解路径中的可解除同形词或单数资源名歧义（记为 `specification_metadata_clearance`）。尾随 HTTP 方法后缀（`nudge_user_users__user_id__get`）或解析器合成的 `operationId`（`get_/x`）绝不算读取证据。
- **`UNKNOWN`**：既无写入信号，也无上述读取证据（例如未写 `operationId`，或方法部分以非读取词开头，如 `completeCart`、`payrent`、`ping`、`me`、`healthCheck`）。

`READ` 正常发送，`WRITE` 拒绝，**`UNKNOWN` 默认拒绝**（`safety_signal: unverified_read`，`reason_category: safety_policy`）。GET 只能路由到已记录的允许 GET；HEAD 可路由到已记录的允许 GET 或 HEAD（若同一路径同时声明了 GET 与 HEAD，任一方被拒都会同时阻断该具体路径上的两种方法）。未路由到任何已记录操作的读取请求一律拒绝（`undocumented_read`；写测试配置的独立 `readbacks` 单独按自身元数据判定，无规范元数据时为 `UNKNOWN`，仍需授权）。

### 操作员显式授权

操作员可显式放行 `UNKNOWN` 操作，或仅因规范元数据被判为 `WRITE` 的操作：

- 配置文件中的 `read_authorizations`：按精确操作键逐项授权（如 `"GET /carts/{cartId}"`、`"POST /orders/search"`）；匹配不到已记录操作的条目会在配置校验中报错。
- 命令行 `--authorize-unverified-reads`（Python API：`authorize_unverified_reads=True`）：批量放行所有 `UNKNOWN` 的 **GET 与 HEAD** 操作；绝不放行 POST，也绝不放行 `WRITE`。

操作员授权**绝不会**放行硬信号：路径中的词表动作（`/payments/{id}/refund`、`/items/{id}/delete`）、参数填入值中的动作词、查询字符串或请求体中的写入开关、方法改写、歧义路径或写方法。

### 由 HTTP 方法自动生成的 `operationId`

部分框架仅根据路径与 HTTP 方法拼接 `operationId`（例如 Django REST framework 的 `drf-spectacular` 生成 `<路径>_list` 与 `<路径>_retrieve`），尾部的 `retrieve` 只代表非列表 GET。自 3.0 起，这类 operationId 在同时满足以下条件时算作读取证据（`operation_id_framework_read_action`）：方法为 GET 或 HEAD；operationId 为小写 snake_case 且恰好以 `_list` 或 `_retrieve` 结尾；后缀之前的每个词都来自该操作自身路径的字面段（`{id}` 等路径参数不算）；并且没有任何写入信号（路径、summary、description 及其他规则仍可否决，例如 `GET /api/orders/{id}/cancel/` 上的 `orders_cancel_retrieve` 仍是 WRITE）。其他后缀（`_create`、`_update`、`_destroy` 等）、大小写混写、含路径以外词语的名称以及 POST 都不受影响。NetBox 4.7.6 的 307 个 GET 因此默认有 304 个为 READ，其余 3 个仍为 `UNKNOWN`。名称完全不含读取动词的生成器仍会让读取操作保持 `UNKNOWN`；没有任何 GET/HEAD 被放行时控制台会给出明确说明，`granttrace init` 生成的检查清单也会加入 `read_authorization_review.no_read_evidence`。

### 授权来源（`authorization_source`）

| `authorization_source` | 含义 |
| --- | --- |
| `policy:read_evidence` | `operationId` 具备正面读取证据，且 `summary` 无写入否决 |
| `specification_metadata_clearance` | 规范元数据消解了路径中的动作同形词；属于不可信语义线索，并非无副作用证明 |
| `operator_authorization` | 配置中的 `read_authorizations` 单项授权 |
| `operator_blanket` | `--authorize-unverified-reads` 批量授权 |

`granttrace plan` 计划与 JSON 报告顶层的 `read_authorization` 会完整记录每个读取操作的分类与来源，并在 `unverified_authorized` 中列出所有非 `policy:read_evidence` 放行的操作及实际尝试请求数，控制台与 HTML 报告也会同步展示，确保没有任何未核验读取被静默发出。

## 路径、词表与动作开关要点

- **路径歧义优先拒绝（`path_ambiguity`）**：NFKC 规范化后改变 `/`、`\`、`?`、`#`、`;`、`%` 数量或产生 `.` / `..` 段（如全角斜杠与点号），或包含除法斜线、分数斜线等近似分隔符的路径直接拒绝；查询字符串同样按 NFKC 形式检查（`upsert＝true` 仍按写入开关拦截）。
- **路由位置与数据位置区分**：路由器用来分发的段（如 `/reports/withdraw`、`/.withdraw`、`;withdraw`）按动作词检查；仅作为键值数据的位置（如 `;kind=withdraw`、`?kind=withdraw`）按查询参数规则检查。字面路径与填入相同参数值的模板路径始终得到完全一致的判定。
- **统一动作词表与同形词消歧**：
  - 通用写动词（`create`、`update`、`delete`、`transfer`、`upload` 等）的所有词形一律拒绝；
  - 支付、清理、会话与生命周期动作词（`charge`、`payout`、`refund`、`purge`、`clear`、`logout`、`archive`、`deploy`、`rollback` 等）在路径段、填入值或 `operationId` 中按原形拒绝，复数与 `-ing` 视作集合或状态（如 `/v1/charges`、`/jobs/running`；但清理动词后接任何名词及会话终止动词后接 `session(s)` 仍拒绝，如 `purge-logs`、`logout-session`）；
  - 动作同形词（`close`、`open`、`resume`、`resolve`、`complete`、`reverse`、`end`、`leave`、`test`、`fire`、`scale`、`star`、`post`）按搭配对象判定：标识符与路径中 `open` 搭配单数受事对象为写（`openTicket`），搭配复数为形容词读取（`openOrders`）；散文中处于动词位置时（第三人称 `"Opens all tickets"` / `"Opens tickets"`、`-ly` 副词后，或限定词前如 `"Open all tickets"`）对单复数受事对象均判为写，裸复数名词短语（`"Open tickets for the account"`）保持为读。查询与只读 POST 请求体中的动作开关（`action`、`op`、`command`、`mode` 等，含命名空间分段如 `?action=v1.openTicket`、`tickets.openticket`）同样适用；纯状态过滤（`?mode=open`、`?status=closed`）正常放行。
- **目标基础路径（`--target`）检查**：目标 URL 自身路径中任一段表明动作（如 `http://host/admin/reset/v2`）默认拒绝，需使用 `--allow-action-target-path <目标路径>` 精确授权该前缀，其下具体接口仍逐一检查。
- **结构化拒绝传播（`HTTPResult.refusal`）**：被策略拒绝的请求从不发出，依赖该观测的报告记录绝不会得出 `SECURE`、`PUBLIC` 或 `AUTHORIZED`（会自动降级为 `ERROR` 并记录 `safety_refusals`、`policy_layer`、`safety_signal` 与 `refused_observations`）。

## 已知边界

1. **静态请求检查无法证明服务端无副作用**：规范措辞不可信；标记为 `READ` 的 `getReport` 或操作员声明 `read_only: true` 的 POST（M5）若在服务端内部修改状态，客户端静态策略无法预知。在共享或生产相关环境扫描前请务必先审阅 `granttrace plan` 生成的计划。
2. **启发式词表的覆盖边界**：词表和同形词表之外的自定义动作词、被动语态描述的写入（如 `"The job is permanently deleted"`）、较早路径段中的裸同形词（如 `/close/{id}/confirmation`）或无限定词的变形词可能无法识别；反之，保守规则也会跳过部分合法只读接口（如 `GET /gists/{id}/star`、`GET /dns/resolve`、`GET /repos/{owner}/{repo}/pulls/{n}/merge`），确认只读后可通过 `read_authorizations` 放行。
3. **方法生成器命名的特例**：若 `drf-spectacular` 配置了非默认的 `OPERATION_ID_METHOD_POSITION = "PRE"` 生成 `retrieve_<path>`，前缀读取动词仍会被计为读取证据；默认的后缀形式 `<路径词>_list` / `<路径词>_retrieve` 只在上文的路径词规则下计为读取证据。两者都只说明生成器看到了 GET，不能证明视图没有副作用。
4. **认证失败与授权拒绝的证据边界**：认证失败不是策略拒绝，只有在证明服务端接受了被测身份凭据时，拒绝才能支持 `SECURE`。下列明确的凭据拒绝信号——HTTP `401`、JSON 拒绝信封中的业务码或状态为 `401`（如 `200 {"code": 401}` 或 `200 {"code": 401, "message": "token expired"}`）、已识别的完整认证失败文案（如 `"Token expired"`、`"invalid token"`、`"Unauthenticated"`、`"Authentication credentials were not provided."`、`"Token has been revoked"`、`"令牌已过期"`），以及 `title` 为认证失败文案的 RFC 9457 问题详情——无论同一批次是否有有效的 Visitor 自有资源基线，一律记为 `INCONCLUSIVE`（`reason_category: missing_baseline`，`decision_evidence.subject_denied_with_401: true`；该标记沿用旧名以保持向后兼容，含义是“凭据被拒绝”，不只表示 HTTP `401`）。没有同批次有效的 Visitor 自有资源基线时（集合 BOLA、BFLA、RBAC 角色探测及无 `visitor_self` 的 Visitor BOPLA），与 Anonymous 相同的拒绝（含剥离 `request_id` / `trace_id` / `timestamp` 后的 HTTP 401/403/404 与 HTTP 200 软拒绝 JSON 信封及 RFC 9457 问题详情，记为 `subject_denial_same_as_anonymous`），或不可判定的 Anonymous 对照，同样记为 `INCONCLUSIVE`（发送顺序为 Owner → Visitor 跨资源 → Anonymous → Visitor 自有资源）。剩余限制：若服务端用被视为授权拒绝的响应拒绝失效凭据（例如空 `403`、`403 {}`、`Forbidden`、`Unauthorized`、`Access denied`、`未授权`），且该响应与 Anonymous 的拒绝不同或同批次存在有效的自有资源基线，仍可能被当作授权拒绝并得出 `SECURE`；完全无法识别的 `403` 文案则记为 `INCONCLUSIVE`；若 API 对 Anonymous 与无权限的有效身份返回相同拒绝，无自有资源基线的检查只能记为 `INCONCLUSIVE`；反之，若 `2xx` 业务响应信封层（顶层或 `data`/`result` 等包裹层）中 `status`/`message`/`reason`/`detail`/`description`/`msg`/`error` 字段的完整值等于已识别的拒绝短语（如 `"Unauthorized"`、`"invalid credentials"`、`"unauthenticated"`、`"expired credentials"`、`"token revoked"`），该响应会被归类为拒绝，可能使真实越权从 `CONFIRMED` 降为 `INCONCLUSIVE`（漏报，但不会变成 `SECURE`）。启用 `identity_isolation.shared_gateway_headers` 且 Anonymous 未携带共享网关头时，`BROKEN_AUTH` 与 Anonymous BOPLA 规则同样记为 `INCONCLUSIVE`（`anonymous_without_shared_gateway_header`），且报告注明 `"backend_identity_binding": "unverified"`。
