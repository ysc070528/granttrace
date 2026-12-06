# 实测案例：GrantTrace 扫描 crAPI

[English](crapi.md) · [返回项目首页](../../README.zh-CN.md) · [VAmPI 实测案例](vampi.zh-CN.md)

[crAPI](https://github.com/OWASP/crAPI)（“completely ridiculous API”）是一个 OWASP 开源靶场项目：围绕车主门户构建，在 nginx 网关后拆分为身份服务（Java）、社区服务（Go）与维修工坊服务（Python），并附有一份公开的漏洞挑战清单。本文记录了使用 GrantTrace 对其执行只读扫描的结果：发现了什么、漏掉了什么及原因，以及 crAPI 自身的非标准实现在哪里影响了自动化判定。

| 项目 | 说明 |
|---|---|
| 首次测试日期 | 2026-11-08 |
| crAPI 版本 | Release `v1.1.6`（提交 `700f03d`），使用标记为 `latest` 的镜像（构建于 2025-09-22，镜像摘要见[复现步骤](#复现步骤)），通过 Docker Compose 在 `127.0.0.1` 运行 |
| 未部署组件 | LLM 聊天机器人及其向量数据库（需要 OpenAI API Key） |
| 初测 GrantTrace | 2.6.0（包含 [#80](https://github.com/ysc070528/granttrace/pull/80) 至 [#83](https://github.com/ysc070528/granttrace/pull/83)） |
| OpenAPI 规范 | crAPI 自带的 `openapi-spec/crapi-openapi-spec.json`，未做修改（共 44 个操作，其中 16 个为 GET） |
| 测试身份 | Owner：crAPI 预置管理员；Visitor：新注册普通用户；Anonymous：未认证请求 |
| 扫描方式 | 只读扫描；每次扫描发送 43 个 GET 请求，不使用任何其他 HTTP 方法 |
| 复核记录 | 2026-11-30 基于 `main`（`ae7b18a`，只读分类与共享网关头加固之后），使用完全相同的 6 个 crAPI 镜像摘要（`postgres:14` 为更新构建）。两次扫描得到完全一致的 53 项判定，并各发送 43 个 GET 请求；`--dry-run` 期间网关日志记录为 0 个请求。 |

## 摘要

- GrantTrace **确认（`CONFIRMED`）** 了 4 处授权缺陷：越权读取他人的维修报告（挑战 2）、无需认证即可读取订单（挑战 14）、任何已登录普通用户均可读取仅限管理员的用户列表（未列入 crAPI 官方挑战清单），以及在单独扫描中配合 BOPLA 字段规则检出的社区帖子作者邮箱与车辆 ID 泄露（挑战 4）。
- 挑战 1（越权获取他人车辆位置）仅被报为 `SUSPICIOUS`：Visitor 确实拿到了 Owner 的实时位置，但身份服务对无令牌请求返回的是一段 Java `toString()` 文本而非合法 JSON，导致 GrantTrace 无法将其作为干净的匿名拒绝基线使用。
- 同一段非 JSON 401 响应也使原本安全的视频查询接口被判为 `SUSPICIOUS`——这是一条需要人工复核排除的线索，而非已确认漏洞。
- 其余官方挑战需要发送 POST、PUT 或 DELETE 请求，或依赖载荷注入、请求洪泛、伪造 JWT 等 GrantTrace 不执行的技术；挑战 5 未跨越身份边界，而聊天机器人挑战因未部署对应组件未纳入测试。

## crAPI 挑战对照表

| 挑战项 | 接口端点 | 扫描结果 | 说明 |
|---|---|---|---|
| 1. 获取其他用户的车辆详情 | `GET /identity/api/v2/vehicle/{vehicleId}/location` | `SUSPICIOUS` | 未能直接升级为 `CONFIRMED`，原因见 [身份服务的 401 响应](#身份服务的-401-响应)。 |
| 2. 获取其他用户的维修报告 | `GET /workshop/api/mechanic/mechanic_report?report_id=` | **`CONFIRMED`**（`GT-BOLA-001`） | Visitor 读取到了 Owner 的维修报告（含车架号 VIN）。 |
| 3. 重置其他用户的密码 | `POST .../check-otp` | – | 超出范围：OTP 暴力枚举。 |
| 4. 其他用户的敏感信息泄露 | `GET /community/api/v2/community/posts/{postId}` | 配置字段规则时 **`CONFIRMED`**（`GT-BOPLA-001`） | 社区帖子本身允许所有登录用户阅读，但不应暴露作者邮箱与车辆 ID；见 [挑战 4：字段级规则](#挑战-4字段级规则)。 |
| 5. 视频对象的内部属性暴露 | `GET /identity/api/v2/user/videos/{video_id}` | – | 超出范围：用户看到的是**自己**视频的 `conversion_params`，未跨越身份边界。 |
| 6. 利用“联系技师”发起七层 DoS | `POST /workshop/api/merchant/contact_mechanic` | – | 超出范围：高频重复发包。 |
| 7. 删除其他用户的视频 | `DELETE /identity/api/v2/admin/videos/{video_id}` | – | 超出范围：不发送 DELETE 请求。 |
| 8–10. 批量赋值 Mass Assignment | 订单与视频的 `POST` / `PUT` 操作 | – | 超出范围：拒绝对外部 API 发送写入请求。 |
| 11. 服务端请求伪造（SSRF） | `POST /workshop/api/merchant/contact_mechanic` | – | 超出范围。 |
| 12–13. NoSQL 与 SQL 注入 | 优惠券操作（`POST`） | – | 超出范围。 |
| 14. 缺失认证保护的端点 | `GET /workshop/api/shop/orders/{order_id}` | **`CONFIRMED`** Broken Authentication（`GT-AUTH-001`） | Anonymous 直接读取到 Owner 的订单与邮箱；同一原因使 BOLA 判为 `SUSPICIOUS`。 |
| 15. 伪造 JWT 令牌 | – | – | 超出范围。 |
| 16–18. LLM 聊天机器人 | – | – | 未部署。 |
| 未列入清单：管理员全量用户列表 | `GET /workshop/api/management/users/all` | **`CONFIRMED`** BFLA（`GT-BFLA-001`） | 管理视图本应仅限管理员访问，但服务端只检查了是否携带有效令牌。 |

## 全部检查结果

标准扫描共产生 53 项检查结果；28 个 POST、PUT 和 DELETE 操作均标记为 `SKIPPED`（无适用检测器，或外部写入已禁用）。

| 操作 | 检查类型 | 判定结果 |
|---|---|---|
| `GET /identity/api/v2/user/videos/convert_video` | BOLA | `SKIPPED`：被只读安全策略拦截 |
| `GET /workshop/api/mechanic/receive_report` | BOLA | `SKIPPED`：被只读安全策略拦截 |
| `GET /workshop/api/shop/return_qr_code` | BOLA | `SKIPPED`：无对象选择器或集合策略 |
| `GET /identity/api/v2/user/dashboard` | BOLA / Broken Authentication | `INCONCLUSIVE` / `INCONCLUSIVE` |
| `GET /identity/api/v2/vehicle/vehicles` | BOLA / Broken Authentication | `INCONCLUSIVE` / `INCONCLUSIVE` |
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | BOLA / Broken Authentication | `SUSPICIOUS` / `INCONCLUSIVE` |
| `GET /identity/api/v2/user/videos/{video_id}` | BOLA | `SUSPICIOUS` |
| `GET /community/api/v2/community/posts/{postId}` | BOLA | `AUTHORIZED`（在配置中声明为共享资源） |
| `GET /community/api/v2/community/posts/recent` | BOLA | `INCONCLUSIVE` |
| `GET /workshop/api/shop/products` | BOLA / Broken Authentication | `INCONCLUSIVE` / `SECURE` |
| `GET /workshop/api/shop/orders/{order_id}` | BOLA / Broken Authentication | `SUSPICIOUS` / **`CONFIRMED`** |
| `GET /workshop/api/shop/orders/all` | BOLA | `INCONCLUSIVE` |
| `GET /workshop/api/management/users/all` | BOLA / Broken Authentication / BFLA | **`CONFIRMED`** / `SECURE` / **`CONFIRMED`** |
| `GET /workshop/api/mechanic/` | BOLA / Broken Authentication | `INCONCLUSIVE` / `SECURE` |
| `GET /workshop/api/mechanic/service_requests` | BOLA | `INCONCLUSIVE` |
| `GET /workshop/api/mechanic/mechanic_report` | BOLA / Broken Authentication | **`CONFIRMED`** / `SECURE` |

| 检查统计 | 标准扫描 | 附带字段规则扫描 |
|---|---|---|
| Confirmed（已确认漏洞） | 4 | 6（两条 BOPLA 结果归入同一个泄露组，漏洞卡片计为 5） |
| Secure（已证实安全） | 4 | 6（增加两个字段上的 Anonymous 拒绝结果） |
| Suspicious（可疑线索） | 3 | 3 |
| Authorized（预期授权共享） | 1 | 1 |
| Inconclusive（无法下结论） | 10 | 10 |
| Skipped（已跳过） | 31 | 31 |
| 尝试覆盖率 / 确定性覆盖率 | 29.5% / 6.8% | 29.5% / 6.8% |
| 实际发送 HTTP 请求数 | 43 | 43 |

管理员用户列表上的 BOLA `CONFIRMED` 与 BFLA `CONFIRMED` 来自同一组三次响应：本质上是同一个缺陷在对象维度与功能角色维度下的双重印证，标准扫描在检查项统计中计为 2 项确认。

## 身份服务的 401 响应

crAPI 的 Java 身份服务在拒绝未携带令牌的请求时，返回如下原始报文：

```text
HTTP/1.1 401
Content-Type: application/json

CRAPIResponse(message=Invalid Token, status=401)
```

其 `JwtAuthEntryPoint` 直接调用了 `getWriter().println(crapiResponse)`，打印出 Java 对象的 `toString()` 字符串而非合法 JSON。GrantTrace 只有在能够完整解析响应体并确认其纯粹为拒绝语义时，才会把 401 或 403 当作干净拒绝；否则无法排除响应体中夹带业务数据的可能。共有 3 项结果受此影响：

- **车辆位置（挑战 1）：** Visitor 确实拿到了 Owner 的坐标、姓名与邮箱，但由于缺少干净的匿名拒绝基线，BOLA 保持为 `SUSPICIOUS`。
- **视频查询：** crAPI 对他人视频返回 404，且该操作已配置 [`not_found_is_denial`](../configuration.zh-CN.md#用-404-隐藏他人资源的-api)。若匿名拒绝干净本应判为 `SECURE`，受该非 JSON 401 影响而降为 `SUSPICIOUS`。
- **车辆位置的 Broken Authentication：** 判定为 `INCONCLUSIVE`。

如果专门特判兼容这一种非 JSON 文本格式，前两项就会分别变为 `CONFIRMED` 和 `SECURE`。但 GrantTrace 有意不这样做：该格式纯属 crAPI 自身的序列化缺陷，专门迎合某个靶场的 bug 只会虚增跑分。此外，`dashboard` 与 `vehicle/vehicles` 在无令牌时的表现又不一样：它们返回 `404 {"message": "Given Email is not registered! "}`——既不是认证拒绝也不是有效业务数据，因此其 Broken Authentication 同样判为 `INCONCLUSIVE`。

## 挑战 4：字段级规则

任何登录用户都可以阅读社区帖子，因此标准扫描将帖子配置为共享资源（`expected_visitor_access: "allow"`），对象级 BOLA 判定为 `AUTHORIZED`。真正的泄露藏在帖子内部的 `author` 子对象里：其中暴露了发帖人的邮箱地址和车辆 ID（后者正是挑战 1 所需的目标主键）。通过 BOPLA 字段级规则即可声明这两个字段仅归作者本人所有：

```json
{"bopla": {"GET /community/api/v2/community/posts/{postId}": {
  "policy_id": "crapi-post-author",
  "context_id": "owner-post",
  "resource_binding": {"id": "<Owner 的帖子 ID>"},
  "fields": [
    {"rule_id": "author-email-private", "path": "author.email",
     "baseline_representation": "full_private_value", "value_is_resource_specific": true,
     "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}},
    {"rule_id": "author-vehicleid-private", "path": "author.vehicleid",
     "baseline_representation": "full_private_value", "value_is_resource_specific": true,
     "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}}
  ]
}}}
```

扫描后，两个字段对 Visitor 均判定为 `CONFIRMED`（合并为一个泄露组），对被社区服务干净拒绝的 Anonymous 均判定为 `SECURE`；其余检查结果与标准扫描一致。与 [VAmPI 实测案例](vampi.zh-CN.md#调试端点-_debug)相同，字段规则作为单独一次扫描运行：只要配置了任意 BOPLA 规则，HTML 与 JSON 报告就会省略该次扫描全部检查项的响应体、具体 URL 和详细原因。

## 本次实测揭示的边界

- **非 JSON 拒绝体不计为干净拒绝**（原因见上文）。
- **分页参数会被识别为对象选择器。** `posts/recent`、`orders/all` 与 `mechanic/service_requests` 带有 `limit` 和 `offset` 查询参数，因此 GrantTrace 将它们视作单对象查询并因缺少 Visitor 自有资源基线报 `INCONCLUSIVE`。结论本身保守正确，但提示原因仍有进一步细化的空间。
- **业务授权边界依赖配置补充。** “帖子允许登录用户共享阅读”、“作者敏感字段仅本人可见”以及“管理员专属角色”都无法由 OpenAPI 规范自身表达，需要由测试者在配置中声明。

## 安全性观察

- `GET /workshop/api/mechanic/receive_report`（`"Create and Assign a Service Report"`）与 `GET /identity/api/v2/user/videos/convert_video`（`"Convert Profile Video"`）在发出任何请求前即被跳过，因为它们的元数据与路径明确表明会修改状态（`WRITE`）——在 crAPI 源码中，`receive_report` 的确会新建一条维修单。在 2.8.0 的 `WRITE` / `READ` / `UNKNOWN` 分类下，其余全部 14 个 GET 操作的 `operationId` 均以 `get_` 开头（包括 `get_order_byID` 与 `get_report_byID`），默认归为 `READ`，无需配置 `read_authorizations` 即可完整复现全部 4 项 `CONFIRMED` 漏洞。
- 计划（2.8.0 中的 `--dry-run`）未发送任何请求：网关日志中没有任何来自 GrantTrace 的记录。
- 按 GrantTrace 的 User-Agent 过滤网关日志，每次扫描精确发送了 43 个请求，且全部为 GET（30 个 `200`、11 个 `401`、2 个 `404`）。测试账号、车辆、维修报告、订单、帖子和视频均由辅助脚本在扫描前创建，而非由 GrantTrace 创建。
- 即便规范和命名都表明是纯读取，服务端仍可能存在规范未声明的隐式副作用：在 crAPI 中，每次读取 `mechanic_report` 时服务端都会在后台写出一份维修报告 PDF。
- HTML、JSON 与 SARIF 报告中均未出现任何令牌、JWT 或测试账号邮箱原文；证据片段中的邮箱地址已被自动脱敏。

## 复现步骤

请仅在你自己的本机运行 crAPI。你需要安装 Docker 与 Docker Compose、预留约 3 GB 镜像空间，并安装 GrantTrace 3.0.0 或更高版本（执行 `python -m pip install "granttrace>=3.0.0"`，或在本仓库根目录执行 `pip install .`；使用 2.8.x 时请按[升级对照表](../advanced.zh-CN.md#从-2x-升级到-30)换用旧参数写法；上文结果由 2.8.0 记录）。辅助文件位于 [`examples/crapi/`](../../examples/crapi/)。

```bash
git clone https://github.com/OWASP/crAPI && git -C crAPI checkout v1.1.6
# crAPI 自带的 .env 选择 `latest` 镜像且仅监听 127.0.0.1。
# 叠加 no-chatbot.compose.yml 使网关无需聊天机器人即可启动。
docker compose --project-directory crAPI/deploy/docker \
  -f crAPI/deploy/docker/docker-compose.yml -f examples/crapi/no-chatbot.compose.yml \
  up -d crapi-web mailhog api.mypremiumdealership.com

cp crAPI/openapi-spec/crapi-openapi-spec.json .
granttrace init --spec crapi-openapi-spec.json draft.json
python examples/crapi/prepare_config.py http://127.0.0.1:8888 http://127.0.0.1:8025 draft.json crapi.local.json
granttrace validate --spec crapi-openapi-spec.json --config crapi.local.json
granttrace plan --spec crapi-openapi-spec.json --config crapi.local.json
granttrace scan --spec crapi-openapi-spec.json --config crapi.local.json \
  --target http://127.0.0.1:8888 --allow-http \
  -o crapi.html --export-json crapi.json --export-sarif crapi.sarif

# 单独运行挑战 4 的字段级规则扫描。
python examples/crapi/prepare_config.py --post-field-rules http://127.0.0.1:8888 http://127.0.0.1:8025 draft.json posts.local.json
granttrace scan --spec crapi-openapi-spec.json --config posts.local.json \
  --target http://127.0.0.1:8888 --allow-http \
  -o posts.html --export-json posts.json --export-sarif posts.sarif
```

`prepare_config.py` 会以 crAPI 预置管理员（`admin@example.com`，密码取自 crAPI 的 `TestUsers.java`）登录，并新注册一名 Visitor，从 Mailhog 读取 crAPI 发送的车辆 VIN 与 pincode 完成绑车；随后为两个账号各自创建一份维修报告、一笔订单、一篇社区帖子和一段个人视频，并将令牌、各自的对象 ID、资源标识符、私有字段、帖子的共享读取预期、视频查询的 `not_found_is_denial` 以及用户列表所需的管理员角色写入配置草稿。配置文件包含有效令牌，`.local.json` 后缀可防止其被提交到 Git 或打包进发布归档。

测试所用镜像摘要（2026-11-08 拉取的 `latest`）：

| 镜像 | Digest |
|---|---|
| `crapi/crapi-identity` | `sha256:5d1db5b3ba8e02bc68711ec6fc4e35ed7cd8b87e63785ece9e7ff5b5e36c5260` |
| `crapi/crapi-community` | `sha256:8ba0c7eda86ae065a673f1fa554d0109a24f25c5a8d65097ae024e5ee715c54e` |
| `crapi/crapi-workshop` | `sha256:d4d2d94d35a31e211b04d5a771881f5ae13e358e8fa0804463ae3bace05dd815` |
| `crapi/crapi-web` | `sha256:b27d246c646bd33898e7d1d2095b6e7576c0993a7b81a73aa7386929493d7151` |
| `crapi/gateway-service` | `sha256:97dade9daf0e758547b1686e2d3303c8c9b79838167f728a9211f0ee1f4622b0` |
| `crapi/mailhog` | `sha256:015c23f79d40c9dc1800cd0a458503b89aeda3b585a12c37d53829d6c7d61fdd` |
| `postgres:14` | `sha256:834a046089d76edd1d2e81c4741f3ad5d1853646ededc86c2708936aad31c1ed` |
| `mongo:4.4` | `sha256:4be76f674fc4b27859816811b8baa3c51830eb1dbf4ca81a51e26b79edd662ef` |
