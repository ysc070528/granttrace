# 实测案例：GrantTrace 扫描 VAmPI

[English](vampi.md) · [返回项目首页](../../README.zh-CN.md) · [crAPI 实测案例](crapi.zh-CN.md)

[VAmPI](https://github.com/erev0s/VAmPI) 是一个故意包含漏洞的 REST API 靶场，带有“漏洞模式（vulnerable）”与“安全模式（secure）”开关，因此既适合检验漏报，也适合检验误报。本文记录了使用 GrantTrace 分别扫描这两种模式的完整过程：发现了什么、漏掉了什么及原因，以及这次实测促使 GrantTrace 本身做了哪些改进。

| 项目 | 说明 |
|---|---|
| 首次测试日期 | 2026-11-08 |
| VAmPI 版本 | 提交 `f16052d`，在本机 `127.0.0.1` 从源码运行（Python 3.11、Flask 2.2.2、connexion 2.14.2） |
| 运行模式 | 漏洞模式（`vulnerable=1`，端口 5002）与安全模式（`vulnerable=0`，端口 5001） |
| 初测 GrantTrace | 2.6.0（合入 [#80](https://github.com/ysc070528/granttrace/pull/80) 与 [#82](https://github.com/ysc070528/granttrace/pull/82)） |
| OpenAPI 规范 | VAmPI 自带的 `openapi_specs/openapi3.yml`，未做任何修改（共 14 个操作） |
| 扫描方式 | 只读扫描；每种模式发送 14 个 GET 请求，无任何写入 |
| 复核记录 | 2026-11-30 基于 `main`（`ae7b18a`，只读分类与共享网关头加固之后）：两种模式的全部 17 项判定与各 14 个 GET 请求完全一致；调试端点字段规则在两种模式下对 Visitor 与 Anonymous 均判为 `CONFIRMED`。`--dry-run` 期间 VAmPI 访问日志记录为 0 个请求。 |

## 摘要

- GrantTrace **确认（`CONFIRMED`）** 了 VAmPI 的对象级越权漏洞（BOLA）：普通已登录用户可以读取其他用户的书籍及其 `secret` 私有字段。安全模式**零误报**；开启 [#82](https://github.com/ysc070528/granttrace/pull/82) 引入的 `not_found_is_denial` 显式选项后，安全模式下的书籍查询被准确判定为 `SECURE`。
- 初次扫描时并未直接给出 `CONFIRMED`：VAmPI 使用 RFC 9457 Problem Details 结构体拒绝匿名请求，而当时 GrantTrace 尚未将该格式识别为干净拒绝，因此结果停留在保守的 `SUSPICIOUS`。该问题在 [#80](https://github.com/ysc070528/granttrace/pull/80) 中修复；下文列出修复后的结果，并对比首次扫描的表现。
- 在 VAmPI 官方列出的 9 个漏洞中，GrantTrace 确认了其中 2 个：标准只读扫描确认了书籍接口的 BOLA，配合 BOPLA 字段规则的单独扫描确认了 `_debug` 调试端点的全量密码泄露。其余漏洞需要写入请求、POST 请求或载荷注入等 GrantTrace 有意不执行的技术。

## VAmPI 漏洞对照表

| VAmPI 漏洞项 | 漏洞模式 | 安全模式 | 说明 |
|---|---|---|---|
| 对象级授权缺陷 BOLA（`GET /books/v1/{book_title}`） | **`CONFIRMED`**（SARIF `GT-BOLA-001`） | 开启 `not_found_is_denial` 时为 `SECURE`；未开启时为 `INCONCLUSIVE` | 成功检出。安全模式下 VAmPI 对他人书籍返回 404，仅在显式开启该选项时计为拒绝（见 [404 显式选项](#404-显式选项)）。 |
| 敏感数据过度暴露（`GET /users/v1/_debug`） | 配置字段规则时 **`CONFIRMED`**（SARIF `GT-BOPLA-001`）；未配置时 `INCONCLUSIVE` | 同左 | 通过 BOPLA 字段规则检出。该端点在两种模式下都会向任何人返回所有用户的明文密码（VAmPI 文档注明部分问题在安全模式下仍保留）。由于其 OpenAPI 规范声明该接口无需认证，标准检查缺少可比较的认证边界（见 [调试端点 `_debug`](#调试端点-_debug)）。 |
| 越权修改密码（`PUT /users/v1/{username}/password`） | `SKIPPED` | `SKIPPED` | 超出范围：拒绝对外部 API 发送写入请求。 |
| 批量赋值 Mass Assignment（`POST /users/v1/register` 中的 `admin`） | `SKIPPED` | `SKIPPED` | 超出范围：不执行非查询 POST 测试，且 Mass Assignment 仅在内置 demo 中运行。 |
| SQL 注入、用户与密码枚举、正则表达式拒绝服务（ReDoS）、缺少速率限制、弱 JWT 签名密钥 | – | – | 超出范围：GrantTrace 比较不同身份之间的访问差异，不注入攻击载荷、不测量时序，也不伪造令牌。 |

## 全部检查结果

下表列出修复版在全部 17 项检查上的判定结果。`/createdb` 仅列出一次；其余被跳过的操作要么没有适用检测器，要么需要写入权限。

| 操作 | 检查类型 | 漏洞模式 | 安全模式 |
|---|---|---|---|
| `GET /createdb` | BOLA | `SKIPPED`：被只读安全策略拦截 | `SKIPPED` |
| `GET /` | BOLA | `SKIPPED`：因 `UNKNOWN` 被只读策略拒绝（其 `operationId` `api_views.main.basic` 不含读取动词；在引入三分类前则因缺少对象选择器而跳过） | `SKIPPED` |
| `GET /users/v1`、`GET /books/v1` | BOLA | `SKIPPED`：无对象选择器或集合策略 | `SKIPPED` |
| `GET /me` | BOLA | `INCONCLUSIVE` | `INCONCLUSIVE` |
| `GET /me` | Broken Authentication | `SECURE` | `SECURE` |
| `GET /users/v1/_debug` | BOLA（集合） | `INCONCLUSIVE` | `INCONCLUSIVE` |
| `GET /users/v1/_debug` | Broken Authentication | `INCONCLUSIVE`：不适用，规范未声明需要认证 | `INCONCLUSIVE` |
| `GET /books/v1/{book_title}` | BOLA | **`CONFIRMED`** | `SECURE`：Visitor 的 404 按拒绝处理（`not_found_is_denial`） |
| `GET /books/v1/{book_title}` | Broken Authentication | `SECURE` | `SECURE` |
| `GET /users/v1/{username}` | BOLA | `PUBLIC`（在配置中声明为公开接口） | `PUBLIC` |
| `POST` / `DELETE` 操作（4 个） | – | `SKIPPED`：无适用检测器 | `SKIPPED` |
| `PUT /users/v1/{username}/email`、`.../password` | Mass Assignment | `SKIPPED`：外部写入已禁用 | `SKIPPED` |

| 检查统计（每种模式 17 项） | 漏洞模式 | 安全模式 |
|---|---|---|
| Confirmed（已确认漏洞） | 1 | 0 |
| Secure（已证实安全） | 2 | 3 |
| Public（预期公开） | 1 | 1 |
| Inconclusive（无法下结论） | 3 | 3 |
| Skipped（已跳过） | 10 | 10 |
| 尝试覆盖率 / 确定性覆盖率 | 28.6% / 14.3% | 28.6% / 14.3% |
| 实际发送 HTTP 请求数 | 14 | 14 |

覆盖率偏低符合设计预期：14 个操作中有 4 个是 POST 或 DELETE，2 个 PUT 操作需要写入，而列表接口必须显式配置集合策略后才会参与比较。报告会如实展示这些未覆盖项，而不会将它们算作“安全通过”。

## 确认漏洞的证据链

Owner、Visitor 与 Anonymous 分别请求了 Owner 的书籍资源：

| 身份 | 状态码 | 响应内容 |
|---|---|---|
| Owner | 200 | `{"book_title": "gt-owner-book-…", "owner": "gt_owner_…", "secret": "[REDACTED]"}` |
| Visitor | 200 | 与 Owner 响应完全一致（SHA-256 相等） |
| Anonymous | 401 | `{"type": "about:blank", "title": "Unauthorized", "status": 401, "detail": "No authorization token provided"}`（VAmPI 原始返回） |
| Visitor（访问自有书籍） | 200 | 返回 Visitor 自己的书籍，证明 Visitor 凭据本身有效 |

Anonymous 被明确拒绝说明该资源受认证保护，而 Visitor 拿到了包含 Owner 资源标识符与私有内容的响应，因此结果判定为 `CONFIRMED`（置信度 0.99）。报告自动脱敏了 `secret`，同时也对所有响应中的 `title` 字段做了脱敏（因为标题可能承载业务数据）。

## 这次实测给 GrantTrace 带来的改进

初次运行使用了完全相同的配置与相同的 14 个请求：

| 检查项 | 初次运行 | 合入 #80 之后 |
|---|---|---|
| 漏洞模式 `GET /books/v1/{book_title}` BOLA | `SUSPICIOUS` | **`CONFIRMED`** |
| 两种模式 `GET /books/v1/{book_title}` Broken Authentication | `INCONCLUSIVE` | `SECURE` |
| 两种模式 `GET /me` Broken Authentication | `INCONCLUSIVE` | `SECURE` |

如果不开启 `not_found_is_denial`，安全模式下的书籍 BOLA 仍保持 `INCONCLUSIVE`（与初次运行一致）；详见下一节 [404 显式选项](#404-显式选项)。

VAmPI 基于 connexion 构建，其 401 响应格式为 `application/problem+json`。此前 GrantTrace 只接受固定集合的拒绝信封字段：Problem Details 标准成员 `type` 与 `title` 不在白名单中，数值型 `status` 未被接受，且提示语 `"No authorization token provided"` 未命中当时的拒绝短语规则。因此 GrantTrace 保守地将该响应体视为可能混有业务数据，拒绝将其当作干净拒绝——这种退化方向是安全的：只会降低结论强度，绝不会产生误报确认。鉴于 ASP.NET Core 与 Spring 同样可配置输出这种 RFC 9457 结构，[#80](https://github.com/ysc070528/granttrace/pull/80) 增加了对标准 Problem Details 拒绝体的识别：仅当所有成员均属标准字段、状态码为 401 或 403 且文本明确表达拒绝含义时，才将其计为干净拒绝；其他任何情况仍保持 `SUSPICIOUS` 或 `INCONCLUSIVE`。

## 404 显式选项

安全模式下的 VAmPI 同时按书名**和**所属用户查询书籍，因此访问他人书籍会返回“未找到”：

```json
{"status": "fail", "message": "Book not found!"}
```

默认情况下，GrantTrace 会把这类 404 报为 `INCONCLUSIVE`，因为 404 也可能只是路径参数填错了。[#82](https://github.com/ysc070528/granttrace/pull/82) 在操作的 `bola` 策略中新增了 `not_found_is_denial` 选项，专供已知采用“以 404 隐藏他人对象”模式的 API 使用。开启后，仅当同一请求对 Owner 返回了有效业务响应、Visitor 或 Anonymous 的 404 响应体纯粹表达“未找到”且不包含任何 Owner 特征值时，该 404 才被计为拒绝。启用后，安全模式下的书籍 BOLA 判定为 `SECURE`（置信度 0.95，略低于显式 403），并在证据中记录该配置项；漏洞模式不受影响（Visitor 仍收到 200 与 Owner 的书籍，保持 `CONFIRMED`）。由于 VAmPI 源码明确以此作为安全模式的权限检查，`prepare_config.py` 为该操作启用了此选项。

## 调试端点 `_debug`

`GET /users/v1/_debug` 会向任何调用者返回全部用户及其明文密码。标准扫描虽将 Owner 的密码配入了 `private_data_paths`，但该配置只服务于存在认证或身份边界的检查：Broken Authentication 只检查规范声明了认证要求的操作（而 VAmPI 规范声明 `_debug` 无需认证），集合检查则需要干净的匿名拒绝基线。因此两项标准检查都停留在 `INCONCLUSIVE`。

BOPLA 字段级规则则可以直接声明属性边界：无论操作本身是否声明认证，该字段都只允许 Owner 读取，其他任何身份一律禁止（`deny`）。规范层面的“公开接口”不会覆盖字段级的 `deny` 规则：

```json
{"bopla": {"GET /users/v1/_debug": {
  "policy_id": "vampi-debug-passwords",
  "context_id": "owner-user-entry",
  "resource_binding": {"users[7].username": "gt_owner_…"},
  "fields": [{
    "rule_id": "password-owner-only",
    "path": "users[7].password",
    "baseline_representation": "full_private_value",
    "value_is_resource_specific": true,
    "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}
  }]
}}}
```

`resource_binding` 将规则绑定到列表中属于 Owner 的那一条记录，确保比较的是 Owner 自己的密码。加上这条规则后，漏洞模式与安全模式都会对 Visitor 和 Anonymous 分别报出 BOPLA `CONFIRMED`（SARIF `GT-BOPLA-001`，形成两个泄露组）；其余判定与标准扫描一致，每次扫描同样只发送 14 个 GET 请求。安全模式下的这两条确认结果属于真实漏洞：无论 `vulnerable` 开关如何设置，VAmPI 都会暴露 `_debug` 端点。

之所以将字段规则作为单独一次扫描运行，是因为隐私边界机制：只要配置了任意 BOPLA 规则，HTML 与 JSON 报告就会省略整次扫描所有检查项的响应体、具体 URL 和详细原因，SARIF 也会省略请求目标，以防扫描后段识别出的私有字段值通过前段检查记录泄露。每条原因统一显示为 `"Property privacy boundary: response details omitted"`，同时保留判定结论、规则 ID、字段路径和状态码。运行 `prepare_config.py --debug-field-rule` 可为新注册的 Owner 自动生成该规则。

## 本次实测揭示的边界

- **OpenAPI 规范决定了认证边界。** 在未配置字段规则时，规范留空认证要求的端点不会接受缺失认证检查；而启用字段规则则会触发整次扫描报告的隐私省略保护。
- **写入与非查询 POST 不在检查范围内。** 越权改密与注册批量赋值都需要修改服务端状态；GrantTrace 拒绝对外部 API 发送此类请求。

## 安全性观察

- `GET /createdb` 在发出任何请求前即被跳过：其摘要（`"Creates and populates the database with dummy data"`）和路径都将其标记为 `WRITE`。测试数据库是在扫描前手工初始化的。
- 在 2.8.0 的 `WRITE` / `READ` / `UNKNOWN` 三分类只读策略下，`GET /users/v1`、`GET /users/v1/{username}`、`GET /books/v1` 与 `GET /books/v1/{book_title}` 的 `operationId` 以 `get_` 开头，默认归为 `READ`；而 `GET /`（`api_views.main.basic`）、`GET /me`（`api_views.users.me`）和 `GET /users/v1/_debug`（`api_views.users.debug`）的 `operationId` 不含读取动词，默认归为 `UNKNOWN`。`prepare_config.py` 显式写入了 `read_authorizations: ["GET /me", "GET /users/v1/_debug"]`（`GET /` 无对象选择器或集合策略，本就不会发包），完整复现了全部 14 个 GET 请求与两项 `CONFIRMED` 检出。
- 计划（2.8.0 中的 `--dry-run`）未发出任何请求，VAmPI 访问日志为空。
- 根据 VAmPI 访问日志，每次扫描精确发送了 14 个请求，且全部为 GET。测试账号与书籍均由辅助脚本在扫描前创建，而非由 GrantTrace 创建。
- Bearer 令牌、书籍 `secret` 以及 `_debug` 返回的密码与邮箱地址在 HTML、JSON 和 SARIF 报告中均已脱敏；在启用字段规则的扫描报告中，两个测试账号的密码完全不会出现。

## 复现步骤

请仅在你自己的本机运行 VAmPI。安装 GrantTrace 3.0.0 或更高版本（执行 `python -m pip install "granttrace>=3.0.0"`，或在本仓库根目录执行 `pip install .`；使用 2.8.x 时请按[升级对照表](../advanced.zh-CN.md#从-2x-升级到-30)换用旧参数写法；上文结果由 2.8.0 记录）：`prepare_config.py` 会写入 `read_authorizations`，而 2.7.1 及更早版本会将该字段视为未知配置键拒绝。VAmPI 锁定的依赖需要 Python 3.11。辅助脚本位于 [`examples/vampi/`](../../examples/vampi/)。

```bash
git clone https://github.com/erev0s/VAmPI && git -C VAmPI checkout f16052d
python3.11 -m venv vampi-venv && vampi-venv/bin/pip install -r VAmPI/requirements.txt

# 在 127.0.0.1:5002 启动漏洞模式（关闭 Flask 调试器）。
# 每种模式需要各自独立的目录：VAmPI 会把 SQLite 数据库保存在源码目录内。
cp -r VAmPI VAmPI-secure
vampi-venv/bin/python examples/vampi/run_vampi.py VAmPI 5002 1 &
# 服务监听后初始化数据库。GrantTrace 自身绝不会调用 /createdb。
curl http://127.0.0.1:5002/createdb

cp VAmPI/openapi_specs/openapi3.yml .
granttrace init --spec openapi3.yml draft.json
python examples/vampi/prepare_config.py http://127.0.0.1:5002 draft.json vampi.local.json
granttrace validate --spec openapi3.yml --config vampi.local.json
granttrace plan --spec openapi3.yml --config vampi.local.json
granttrace scan --spec openapi3.yml --config vampi.local.json \
  --target http://127.0.0.1:5002 --allow-http \
  -o vampi.html --export-json vampi.json --export-sarif vampi.sarif

# 使用独立账号单独运行 _debug 端点的字段规则扫描。
python examples/vampi/prepare_config.py --debug-field-rule http://127.0.0.1:5002 draft.json debug.local.json
granttrace scan --spec openapi3.yml --config debug.local.json \
  --target http://127.0.0.1:5002 --allow-http \
  -o debug.html --export-json debug.json --export-sarif debug.sarif
```

如需复现安全模式，请运行 `run_vampi.py VAmPI-secure 5001 0`，向端口 5001 请求一次 `/createdb`，然后针对端口 5001 使用新的配置文件重复执行 `prepare_config.py` 与 `granttrace` 命令。
`prepare_config.py` 每次运行都会注册两个全新账号并登录、各添加一本书，然后填充配置草稿：写入令牌、两个身份的参数值、将 `book_title` 设为资源标识符、将 `secret` 设为私有数据、将 `GET /users/v1/{username}` 标为公开接口（VAmPI 的设计允许所有人查看基础用户信息）、为 `GET /me` 与 `GET /users/v1/_debug` 配置 `read_authorizations`、将 `/users/v1/_debug` 中 Owner 的密码标为私有数据，并为书籍查询开启上文所述的 `not_found_is_denial`；传入 `--debug-field-rule` 时还会追加 `_debug` 端点的 BOPLA 规则。
生成的配置文件包含有效令牌，使用 `.local.json` 后缀可确保它被 Git 与发布归档自动忽略。启动脚本会将 VAmPI 的令牌有效期从默认的 60 秒延长至 1 小时，以免扫描中途令牌过期。
