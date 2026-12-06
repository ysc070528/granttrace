# 安全策略与漏洞报告规范

[English](SECURITY.md) · [返回项目首页](README.zh-CN.md)

## 支持的版本

| 版本 | 安全维护状态 |
|---|---|
| `2.8.x` | 支持 |
| `< 2.8` | 不再支持 |

## 报告 GrantTrace 自身的安全漏洞

如发现 GrantTrace 自身存在安全漏洞，请通过 GitHub 的[私密漏洞报告表单（Private Vulnerability Reporting）](https://github.com/ysc070528/granttrace/security/advisories/new)私下提交，**切勿在公开 Issue 中披露漏洞细节**。请在报告中说明受影响版本、复现步骤、安全影响以及脱敏后的最小复现样例，不要附带真实凭据或生产目标数据。维护者通常会在 72 小时内确认收到报告，并在修复就绪后协调披露。如果你的账号无法访问该表单，可在不透露漏洞细节的前提下联系仓库维护者获取私密沟通渠道。

## 安全操作与只读请求策略

GrantTrace 会向命令行指定的目标发送 HTTP 请求。**请仅针对你已明确获得测试授权的系统使用本工具。**

扫描回环地址（`localhost`、`127.0.0.0/8`、`::1`）以外的任何目标时，必须在 `--config` 中提供测试身份凭据（`identities`）。若未提供，CLI 会在发出任何请求之前直接拒绝启动，绝不会回退到内置的 mock 身份凭据（内置凭据仅供随附的本机 mock 靶场使用）。

默认模式不执行任何修改状态的检查。自 2.6.0 起，针对命令行所指定外部目标的写入检查也会在任何写入发生前停止：由于 GrantTrace 无法独立核验外部 API 资源的权威持久化状态，即便同时传入 `--allow-write-tests`、显式写入白名单、读回映射以及 `consistency: "strong"`，白名单内的 PATCH 与 PUT 检查仍会被记为 `INCONCLUSIVE`（安全信号 `unverified_state_authority`），且不发送任何写入请求。唯有自带受控数据源的内置 `granttrace demo` 会运行完整的写入、读回与回滚验证流程。DELETE 请求在任何模式下都绝不发送。POST 仅用于只读 BOLA 跨身份对比，且必须同时满足：操作策略显式声明 `read_only: true` 并提供明确请求体、`operationId` 以读取动作开头（或该操作列在 `read_authorizations` 中），且元数据、具体路径与请求体均未表明修改操作。这些检查可以拦截明显的状态变更接口，但无法从数学上证明某个 POST 毫无副作用——请仅对已确认不会修改任何状态的接口声明 `read_only`。POST 请求绝不自动重试。

GET 与 HEAD 仅在文档化操作的 `operationId` 携带读取证据（以读取动词开头，或将动作同形词与所读取的对象搭配）且其 `summary`（若存在）未提及策略可识别的写入动作时才会自动发送。`summary` 不能把 `UNKNOWN` 操作变为读取（但在 `operationId` 已以读取动词开头时，它可以参与消解可清除的路径同形词歧义，记录为 `specification_metadata_clearance`）；若摘要使用策略词表之外的措辞或被动语态描述写入，静态规则无法识别。
缺乏上述读取证据（`UNKNOWN`）的操作默认一律拒绝，除非你通过 `read_authorizations`（逐个操作精确授权）或 `--authorize-unverified-reads`（授权全部 `UNKNOWN` 的 GET 与 HEAD）显式放行。你的授权代表你本人判断该接口仅执行读取；任何授权都绝不会放行路径、查询参数、请求体或方法改写头中的写入信号，且计划文件、JSON/HTML 报告和终端输出都会逐一列出所有未经策略自身读取证据而获准发送的操作及其 `authorization_source`。请始终将 OpenAPI 规范文本视作不可信输入：即便元数据声称只是读取，服务端仍可能产生副作用。完整规则见 [只读请求安全策略](docs/read-only-request-policy.zh-CN.md)（英文完整规范：[docs/read-only-request-policy.md](docs/read-only-request-policy.md)）。

如果目标基地址 URL 的任意路径段本身包含动作词（例如 `https://host/x/delete-all/api/v1`），由于所有请求都会发往该前缀之下，扫描会在发出任何请求前拒绝该目标。`--allow-action-target-path <目标路径>` 仅用于精确授权该目标路径前缀；计划与报告会记录该项授权，而拼接在该前缀之下的每个操作路径仍会照常接受完整安全检查。

## 主动写入防护边界（仅限内置 Demo）

在允许运行主动写入检查的受控场景（内置 demo）中，每个写入操作都必须位于显式写入白名单内，且必须具备 JSON 请求 Schema、已配置的 GET 读回端点和显式字段映射。一旦观察到状态变更，扫描器会立即尝试恢复原始值并独立核验恢复结果；任何回滚失败都会作为错误报告，必须立即排查。

自 2.2 版本起，GrantTrace 会对被写入的完整容器与数组拍取快照，使用真实观察到的业务基线值而非随机生成示例。每一次可能已提交的变更都经过 `finally` 保护的恢复流程（含解码或读回异常场景）；一旦出现恢复错误或收到 HTTP 202，后续所有写入立即中止。恢复校验会比对整份读回文档，而不仅限于载荷字段。`ignore_readback_paths` 可显式排除已知无害的易变字段（如更新时间戳），但不得与写入快照路径重叠；切勿为了通过校验而忽略权限或派生角色字段。

主动回滚并非数据库事务：进程被强制终止、并发修改、延迟异步任务、审计日志、消息通知以及读回接口未暴露的内部状态无法通过通用 HTTP 请求撤销。请始终使用一次性、相互隔离的测试资源；仅在核实真实服务端与缓存行为后才声明 `consistency=strong`——最终一致（`eventual`）或未声明一致性的未变读回不能证明 `SECURE`。恢复校验描述的是当下观测到的状态，而非对未来所有异步状态的承诺。

主动写入仅支持对象类型的 `application/json` 与 `application/merge-patch+json`；不发送 JSON Patch 数组、任意自定义厂商 JSON 或无法原样恢复的 Merge Patch `null` 对象成员。命令行显式指定的写入操作列表会替换配置文件中的白名单，且路径区分大小写。扫描前请使用 `granttrace plan` 在离线状态下审查请求范围；在 CI 中建议配合 `--fail-on-error` 与合理的 `--min-coverage`（`--fail-on-suspicious` 可同时拦截未决可疑线索），零检查项的空扫描不应被视为安全通过。

## 传输安全与报告脱敏

TLS 证书校验默认开启；仅在受控隔离测试环境中才可使用 `--insecure`。明文 HTTP 仅对本机回环目标自动放行，其他 HTTP 目标必须显式传入 `--allow-http`。默认忽略环境变量中的 `HTTP_PROXY` / `HTTPS_PROXY`，避免测试凭据意外经由本机代理转发，仅在显式传入 `--trust-env-proxy` 时才读取环境代理。

报告默认输出最小化并脱敏后的证据，HTML 报告内嵌严格的离线 `Content-Security-Policy`（`default-src 'none'`）；仅当报告存储位置具备与目标业务数据相匹配的访问控制时，才应使用 `--include-sensitive-evidence`。

非 JSON 或损坏的响应体默认省略原文并仅保留哈希摘要。URL 查询参数值、已知认证凭据与常见敏感字段会在结果边界自动脱敏；但这并非通用 PII 识别器——任意自由文本、路径标识符或未命名的业务私有字段仍可能保留在证据摘要中，因此请同样妥善保管脱敏后的报告。
