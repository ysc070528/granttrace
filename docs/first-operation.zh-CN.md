# 单操作接入指南：从 `UNKNOWN` 到可解释的离线计划

[English](first-operation.md) · [返回项目首页](../README.zh-CN.md) · [只读请求安全策略](read-only-request-policy.zh-CN.md)

跑完 `granttrace demo` 之后，接入自己 API 的第一个里程碑**不是**一口气扫完整份文档，而是：**先挑 1 个你维护的查询端点，在不发任何请求的前提下拿到一份可解释的离线计划（`granttrace plan`）。**

---

## 第一屏先回答三个问题：为什么没有发送？我要核实什么？去哪看计划？

GET 或 HEAD 只有在 `operationId` 提供读取证据时才会发送：以读取动词开头（`getOrder`、`list_items`），或者自 3.0 起，`drf-spectacular` 风格的 `<路径词>_list` / `<路径词>_retrieve` 且这些词都来自该操作自身的路径（如 `/orders/{order_id}` 上的 `orders_retrieve`）。很多规范用其他方式命名读取操作（`order_details`、`ordersIndex`），或者不生成 `operationId`；这些操作都是 `UNKNOWN`，默认不发送。

> `operationId` 只能说明别人怎样命名，不能证明服务端代码没有写副作用。
>
> **你该怎么做**：先选 **1 个**你维护的查询操作，核实服务端处理逻辑确实只读；只对这 1 个操作填写 `read_authorizations`，再去计划里核对它的 `authorization_source`。带有硬性写入信号的端点会单独列在 `not_releasable` 中，任何授权都不会放行。

> **关键语义提醒**：`read_authorizations` 是**逐项授权**，不是扫描范围过滤器。想先把第一次接入限定在单个端点，请先切出一份只含该操作、同时保留其 `securitySchemes` 与必要 `$ref` 的本地样例规范——参考 [`examples/first-operation/openapi.yaml`](../examples/first-operation/openapi.yaml)。**不要**把全局 `--authorize-unverified-reads` 当成解决零覆盖的快捷键。

---

## 第 1 步：用单操作规范生成离线草稿（0 请求）

使用 `v3.0.0` 在空目录中对内置单操作样例（或你切出的单端点规范）运行：

```bash
granttrace init --spec examples/first-operation/openapi.yaml config.local.json
```

命令只生成两个本地文件，发送 **0 请求**：

- `config.local.json`：含 `__GRANTTRACE_INPUT__:` 占位符的未完成草稿
- `config.local.checklist.json`：人工核对清单

> **注意终端提示**：`granttrace init` 会提示有多少 GET/HEAD 操作缺少读取证据（此处为 `1`）；即便规范里只有 1 条 GET，终端仍会按通用模板提示你复核 PATCH/PUT 读回映射。做只读接入时保持 `"write_allowlist": []` 和 `"readbacks": {}` 即可，真正决定下一步的内容在 `config.local.checklist.json` 底部的 **`read_authorization_review`**（节选）：

```json
"read_authorization_review": {
  "status": "needs_user_input",
  "pending": [
    {
      "operation": "GET /orders/{order_id}",
      "risk_class": "UNKNOWN",
      "reason": "operation_id_not_read"
    }
  ],
  "not_releasable": []
}
```

这里直接告诉你：`GET /orders/{order_id}`（`operationId: order_details`）因为 `operation_id_not_read` 被归类为 `UNKNOWN` 暂停发送，同时 `not_releasable` 为空（不存在硬性路径/参数写入阻断）。

---

## 第 2 步：补齐 OpenAPI 无法推断的 3 项业务事实

替换 `config.local.json` 中的全部 `__GRANTTRACE_INPUT__:` 占位符并删掉 `_granttrace_draft`。换成你自己的 API 时，**必须由你提供**这 3 项信息：

1. **两套独立测试身份**（`identities.owner` 和 `identities.visitor` 各自的有效测试凭据；`anonymous` 保持空）。
2. **各自拥有的可丢弃资源**（`parameter_values["GET /orders/{order_id}"].owner.order_id` 与 `.visitor.order_id`）。
3. **预期访问关系**（`bola["GET /orders/{order_id}"].expected_visitor_access`，非共享资源填 `"deny"`，并填 `resource_id_paths` / `private_data_paths`）。

可直接参考仓库里填好的虚构样例：[`examples/first-operation/config.example.json`](../examples/first-operation/config.example.json)。

---

## 第 3 步：对照填写 `read_authorizations` 前后的计划

### 授权前（`"read_authorizations": []`）

```bash
granttrace validate --quiet --spec examples/first-operation/openapi.yaml \
  --config config-before.json
granttrace plan --quiet --spec examples/first-operation/openapi.yaml \
  --config config-before.json --export-json plan-before.json
```

`granttrace validate` 返回退出码 `0` 并给出 1 条警告（`risk_class=UNKNOWN evidence=operation_id_not_read`）；`plan-before.json` 显示该端点在发请求前被阻断（节选）：

```json
{
  "mode": "DRY_RUN",
  "requests_sent": 0,
  "operations": [
    {
      "endpoint": "GET /orders/{order_id}",
      "check": "BOLA",
      "writes_enabled": false,
      "risk_class": "UNKNOWN",
      "safety_blocked": true,
      "reason_category": "safety_policy",
      "safety_signal": "unverified_read"
    }
  ],
  "read_authorization": {
    "operator_authorizations": [],
    "operations": [
      {
        "endpoint": "GET /orders/{order_id}",
        "risk_class": "UNKNOWN",
        "allowed": false,
        "evidence": "operation_id_not_read",
        "safety_signal": "unverified_read"
      }
    ],
    "unverified_authorized": []
  }
}
```

### 核实只读并添加 `read_authorizations` 之后

在服务端代码中确认 `GET /orders/{order_id}` 不会修改状态后，将其精确操作键加入 `read_authorizations`：

```json
"read_authorizations": [
  "GET /orders/{order_id}"
]
```

再次运行离线校验和计划：

```bash
granttrace validate --quiet --spec examples/first-operation/openapi.yaml \
  --config examples/first-operation/config.example.json
granttrace plan --quiet --spec examples/first-operation/openapi.yaml \
  --config examples/first-operation/config.example.json --export-json plan-after.json
```

打开 `plan-after.json`（依然发送 **0 请求**；节选）：

```json
{
  "mode": "DRY_RUN",
  "requests_sent": 0,
  "operations": [
    {
      "endpoint": "GET /orders/{order_id}",
      "check": "BOLA",
      "writes_enabled": false,
      "risk_class": "UNKNOWN",
      "authorization_source": "operator_authorization"
    }
  ],
  "read_authorization": {
    "blanket_authorization": false,
    "operator_authorizations": [
      "GET /orders/{order_id}"
    ],
    "operations": [
      {
        "endpoint": "GET /orders/{order_id}",
        "risk_class": "UNKNOWN",
        "allowed": true,
        "evidence": "operation_id_not_read",
        "authorization_source": "operator_authorization"
      }
    ],
    "unverified_authorized": [
      {
        "endpoint": "GET /orders/{order_id}",
        "authorization_source": "operator_authorization",
        "requests_attempted": 0
      }
    ]
  }
}
```

核对以下 3 项，即可确认这份计划清晰、可审计：
- `requests_sent: 0` 且 `writes_enabled: false`
- `allowed: true`，且明确记为 `authorization_source: "operator_authorization"`（`blanket_authorization: false`）
- `operations` 列出确切待执行检查（`GET /orders/{order_id}` 的 `BOLA`）

---

## 第 4 步：对已授权测试目标执行首次只读扫描

把样例中的虚构值换成你**已授权测试环境**的真实测试账号与可丢弃资源后执行（凭据可以用 `${OWNER_TOKEN}` 这类引用留在文件之外，见[从环境变量读取凭据](configuration.zh-CN.md#从环境变量读取凭据)）：

```bash
granttrace scan --spec your-single-op.yaml --config config.local.json \
  --target https://authorized-test.example \
  -o report.local.html --export-json result.local.json
```

等这 1 个端点跑出你完全理解的结论（`CONFIRMED` / `SECURE` / `PUBLIC` / `AUTHORIZED`，或原因明确的 `SUSPICIOUS` / `INCONCLUSIVE`）后，再逐步扩展其他端点，或参考 [CI 安全回归门禁](ci-gate.zh-CN.md) 接入 `granttrace diff`。
