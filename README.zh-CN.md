# GrantTrace · OpenAPI 授权安全测试工具

[![CI](https://github.com/ysc070528/granttrace/actions/workflows/test.yml/badge.svg)](https://github.com/ysc070528/granttrace/actions/workflows/test.yml)
[![PyPI](https://img.shields.io/pypi/v/granttrace.svg)](https://pypi.org/project/granttrace/)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://pypi.org/project/granttrace/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/ysc070528/granttrace/blob/main/LICENSE)

[English](https://github.com/ysc070528/granttrace/blob/main/README.md) | **简体中文**

**证据驱动、默认只读的 OpenAPI 授权测试工具。**

GrantTrace 读取 OpenAPI 规范，分别以 **Owner**、**Visitor** 和 **Anonymous** 三种身份请求同一资源，
比较各自拿到的结果。只有响应本身能证明越权时才判为 `CONFIRMED`；所有请求先离线生成计划。
**对外部 API 默认且强制只读**：只发送符合策略的 GET / HEAD 请求，以及你显式声明 `read_only: true` 的查询类 POST；
从不发送 PATCH、PUT 或 DELETE，并拒绝对外部目标执行写测试。

- **30 秒在线核验一条结论**：直接打开 [**静态示例报告预览（#1 BOLA）**](https://ysc070528.github.io/granttrace/#finding-bola)（来自内置 `granttrace demo` 虚构数据，无需下载）。
- **5 分钟本机跑完 Demo**：`pip install granttrace && granttrace demo`（启动临时本机 API，无需配置或凭据）。
- **接入自己的 API**：先看 [**单操作接入指南**](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.zh-CN.md)，1 个端点走通离线草稿、逐项授权与 `--dry-run` 计划（0 请求）。

<img src="https://raw.githubusercontent.com/ysc070528/granttrace/main/docs/assets/report-finding.png" alt="内置虚构数据 Demo 产出的确认 BOLA 卡片：包含三身份证据、修复方向、复验步骤和脱敏 cURL 模板" width="760">

> *上图来自 `granttrace demo` 内置虚构靶场（非真实 API 扫描结果）。可在线查看 [静态报告预览](https://ysc070528.github.io/granttrace/#finding-bola) 或下载 [examples/sample_report.html](https://github.com/ysc070528/granttrace/blob/main/examples/sample_report.html)。*

```bash
python -m pip install granttrace
granttrace demo     # 内置可丢弃的本机虚构 API，无需配置或凭据
```

Demo 在 `127.0.0.1` 启动一个使用虚构数据的临时 API，找出其中预置的 BOLA 和 Mass Assignment 缺陷，
校验回滚、恢复数据后关闭，并生成 HTML 和 JSON 报告。这些是 Demo 自带的测试缺陷，不是真实 API 的检测结果。

## 为什么用 GrantTrace

- **看证据，不看状态码。** 只有 Owner 自身请求返回有效响应、Anonymous 请求被明确拒绝、
  且 Visitor 的响应包含 Owner 资源的具体值或标识时，BOLA 才判为 `CONFIRMED`。
  证据不足时停在 `SUSPICIOUS` 或 `INCONCLUSIVE`，不会强行报确认。
- **默认安全，拒绝外部写入。** 扫描对外部 API 保持只读，不发 PATCH / PUT / DELETE。
  缺少读取证据（`UNKNOWN`）或含副作用信号（`WRITE`）的操作会在发请求前跳过，具体规则见[安全边界](#安全边界)。
- **先离线计划，再发送请求。** `--init-config` 生成配置草稿与核对清单，`--validate-config` 结合规范离线校验，
  `--dry-run` 输出完整请求计划与授权来源（发送 0 请求）。
- **面向 CI 的 fail-closed 安全门禁。** `granttrace diff` 离线对比两次报告，明确区分“已证实的回归”（退出码 `1`）与“当前已无法核验”（退出码 `3`），避免跳过检查被静默当成“修好了”。
- **可行动报告与诚实覆盖率。** 支持 HTML（默认英文，`--report-lang zh-CN` 输出简体中文）、JSON 与 SARIF 2.1.0，附脱敏证据与 cURL 复验模板，分别列明尝试覆盖率与确定性覆盖率。没有确认漏洞不代表 API 安全。
- **角色矩阵与敏感字段线索。** 可选 `identities.roles` 按受保护数据检查 RBAC（不以 HTTP 200 误判）；`detect_sensitive_exposure` 提供敏感字段线索，但绝不仅凭字段名确认漏洞。

## 检查范围

| 检查 | CWE | 运行方式 | 需要配置 |
|---|---|---|---|
| BOLA / IDOR | CWE-639 | 只读，以 Owner、Visitor、Anonymous 请求 | 两个测试账号及各自拥有的资源 |
| 查询类 POST 的 BOLA | CWE-639 | 声明 `read_only: true` 且名称表明读取动作的 POST | 请求体 `body`（或 `identity_bodies`） |
| Broken Authentication | CWE-306 | 只读，针对规范要求认证的操作 | `private_data_paths`：匿名不应看到的 Owner 数据 |
| Broken Function Level Authorization | CWE-285 | 只读 | 所需角色及各身份的角色 |
| 角色矩阵（RBAC） | CWE-285 | 只读，每个配置角色一次请求 | `identities.roles`、`required_role` 与 `private_data_paths` |
| 集合接口私有数据泄露 | CWE-639 | 只读，针对列表接口 | `private_data_paths` |
| 字段级授权（BOPLA） | CWE-200 | 只读（见下方隐私边界说明） | `bopla` 中按字段的规则；`detect_sensitive_exposure` 提供启发式线索 |
| Mass Assignment | CWE-915 | **仅内置 demo** | – |

Mass Assignment 测试需要写入资源，GrantTrace 只在能独立核验资源权威持久化状态并恢复时才执行。
外部 API 的实际状态无法独立观测，所以针对外部目标的 PATCH / PUT 检查会在写入前停止（`INCONCLUSIVE` / `unverified_state_authority`）；
自己持有虚构数据的内置 demo 展示完整流程，包括独立读回和已核验的恢复。

**BOPLA 报告取舍说明**：BOPLA 字段规则可以与普通检查同跑；但只要配置了任意 BOPLA 规则，为满足字段隐私边界，该次 HTML / JSON 报告会省略所有检查的响应体、具体 URL 和详细诊断理由（保留判定、规则 ID、字段路径与状态码）。需要保留普通检查完整诊断上下文时，建议将 BOPLA 单独跑一次扫描。

**暂不支持：** GraphQL 和 gRPC；OAuth、OIDC、mTLS 登录流程（请自行配置 token 或 header）；
查询字符串中的 API key；声明为只读的查询以外的 POST；DELETE 测试；对外部 API 的写入。

## 安装

- **独立命令行安装（Python 3.9+ 推荐）：** `pipx install granttrace` 或 `uv tool install granttrace`
- **虚拟环境（`pip`）：** `python -m pip install granttrace`
- **未安装 Python 的 Windows：** 从[最新 Release](https://github.com/ysc070528/granttrace/releases/latest)
  下载 `GrantTrace-v<版本>-Windows-x64.zip`，完整解压后双击 `Start-Demo.bat`。程序尚未进行代码签名，
  SmartScreen 可能提示风险；请用同一 Release 的 `SHA256SUMS.txt` 核对下载文件。
  详见 [Windows 便携包说明](https://github.com/ysc070528/granttrace/blob/main/docs/windows-portable.md)。

本文描述 `main` 分支；各版本包含的改动见 [CHANGELOG](https://github.com/ysc070528/granttrace/blob/main/CHANGELOG.md)。

## 审计自己的 API

如果是第一次接入自己的 OpenAPI 规范（尤其当框架生成的 `operationId` 如 `orders_retrieve`、`items_list` 导致默认被判为 `UNKNOWN` 时），建议先看 [**单操作接入指南**](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.zh-CN.md)（[English](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.md)），先拿 1 个端点拿到可解释的离线计划。

请使用获得授权的测试环境、两个独立测试账号，以及它们各自拥有的可丢弃资源。第 1 到 4 步只处理本地文件。
第 5 步需要配置中的 identities：没有时，GrantTrace 拒绝扫描回环地址（`localhost`、`127.0.0.1`、`::1`）
以外的任何目标，且不发送任何请求。

```bash
# 1. 根据规范生成配置草稿和核对清单
granttrace --spec openapi.yaml --init-config config.local.json

# 2. 编辑 config.local.json：测试账号、各自资源、预期访问权限及经核实的 read_authorizations；
#    替换全部 __GRANTTRACE_INPUT__: 占位值，确认后删除 _granttrace_draft

# 3. 离线校验
granttrace --spec openapi.yaml --config config.local.json --validate-config

# 4. 检查离线计划（发送 0 请求）
granttrace --spec openapi.yaml --config config.local.json --dry-run --export-json plan.local.json

# 5. 对已授权的测试目标执行只读扫描
granttrace --spec openapi.yaml --config config.local.json \
  --target https://authorized-test.example --export-json result.local.json
```

规范无法说明资源归谁、谁可以读取，这些需要你来提供。团队共享和管理员访问可能是合法的，
请在配置中声明，而不是当作漏洞。完整字段说明见 [配置指南](https://github.com/ysc070528/granttrace/blob/main/docs/configuration.md)。

## 输出

- **HTML**（`-o report.html`，默认 `granttrace_report.html`）：汇总、覆盖率、每项检查一行、每个确认漏洞一张卡片。默认英文界面，传入 `--report-lang zh-CN` 可输出简体中文。
- **JSON**（`--export-json`）：所有结果及脱敏证据，供自动化使用。
- **SARIF 2.1.0**（`--export-sarif`）：只包含确认漏洞，供 GitHub 代码扫描使用，详见 [SARIF 导出](https://github.com/ysc070528/granttrace/blob/main/docs/advanced.md#sarif-导出)。
- **离线对比与 CI 安全门禁**（`granttrace diff BASELINE.json CURRENT.json --fail-on-new --fail-on-coverage-decrease`）：
  在两次扫描共享同一 `GRANTTRACE_COMPARISON_KEY`（或显式假设）时离线对比回归；跳过或不确定的结果不会被当成“已修复”。退出码 `1` 表示发现回归，`3` 表示无法核实（依赖假设默认不通过，除非显式传入 `--gate-allow-assumptions` 并标注未独立验证）。`--github-actions` 输出注解和步骤摘要。详见 [CI 安全回归门禁](https://github.com/ysc070528/granttrace/blob/main/docs/ci-gate.zh-CN.md)。

<img src="https://raw.githubusercontent.com/ysc070528/granttrace/main/docs/assets/report-preview.png" alt="GrantTrace 内置虚构数据 Demo 产出的 HTML 报告汇总与端点结果表" width="880">

## 安全边界

只测试明确获得授权的系统。GrantTrace 不会向你的 API 发送 PATCH、PUT 或 DELETE，并拒绝对外部目标写入。

- **只读分类（`READ` / `UNKNOWN` / `WRITE`）**：只有 operationId 具备读取证据（以读取动词开头，或将动作同形词与读取对象搭配）的 GET 或 HEAD 才会默认发送；summary 不能把 UNKNOWN 操作变为读取——命中写入规则时会否决，在 operationId 已以读取动词开头时也可参与消解路径同形词歧义（`specification_metadata_clearance`）。写出副作用（`WRITE`）或缺少读取证据（`UNKNOWN`）的操作在请求前跳过，除非显式授权（`read_authorizations`，或对 GET 与 HEAD 使用 `--authorize-unverified-reads`）；任何授权都不会放行路径、查询参数、请求体或方法改写信号。
- **声明只读的查询类 POST**：查询类 POST（`search`、`lookup`、`query` 等）只有在你声明 `read_only: true` 并提供请求体后才会跨身份比较；其 operationId 必须以读取动作开头（或列入 `read_authorizations`），路径、operationId 和 summary 不得表明修改（包括 `getOrCreate`、`findOrInsert` 这类组合名称），请求体也不得要求写入，否则不发送任何请求。
- **能力边界与目标防护**：静态规则只能降低风险，不能证明 GET、HEAD 或你声明为只读的 POST 没有服务端副作用；规范中的描述不可信，你授权的操作由你负责。扫描前请核对 `--dry-run` 计划中的 `read_authorization` 记录。目标 URL 的路径若表明某个动作（`https://host/admin/reset/api`），扫描会拒绝该目标，除非你用 `--allow-action-target-path <路径>` 授权这个确切路径。默认忽略环境变量中的 `HTTP(S)_PROXY`，除非显式传入 `--trust-env-proxy`。GrantTrace 自身的漏洞请按 [SECURITY.zh-CN.md](https://github.com/ysc070528/granttrace/blob/main/SECURITY.zh-CN.md) 私下报告。

## 文档

- [单操作接入指南](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.zh-CN.md)（[English](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.md)）：从 `UNKNOWN` 到可解释的 `--dry-run` 计划
- [在线静态示例报告预览](https://ysc070528.github.io/granttrace/#finding-bola)：30 秒免下载核验内置虚构数据的 BOLA 证据卡
- [实测案例：OWASP crAPI](https://github.com/ysc070528/granttrace/blob/main/docs/case-studies/crapi.zh-CN.md)：标准扫描确认 3 个不同问题 + BOPLA 确认 1 组（2 个字段），以及为什么 Challenge 1 停在 `SUSPICIOUS`
- [实测案例：VAmPI](https://github.com/ysc070528/granttrace/blob/main/docs/case-studies/vampi.zh-CN.md)：vulnerable 模式确认 1 个 BOLA、secure 模式标准扫描为 0 个 `CONFIRMED`，及 `_debug` 字段规则结果
- [与同类工具的对比](https://github.com/ysc070528/granttrace/blob/main/docs/comparison.zh-CN.md)：Autorize、AuthMatrix、ZAP、Akto
- [CI 安全回归门禁](https://github.com/ysc070528/granttrace/blob/main/docs/ci-gate.zh-CN.md)
- [只读请求安全策略](https://github.com/ysc070528/granttrace/blob/main/docs/read-only-request-policy.zh-CN.md)
- [配置指南](https://github.com/ysc070528/granttrace/blob/main/docs/configuration.md)
- [命令行、输出与 SARIF](https://github.com/ysc070528/granttrace/blob/main/docs/advanced.md)
- [参数序列化规则](https://github.com/ysc070528/granttrace/blob/main/docs/parameter-serialization.md)
- [字段级授权检查（BOPLA）](https://github.com/ysc070528/granttrace/blob/main/docs/bopla-readonly.md)
- [远程 `$ref` 解析](https://github.com/ysc070528/granttrace/blob/main/docs/remote-references.zh-CN.md)
- [业务场景验收](https://github.com/ysc070528/granttrace/blob/main/docs/business-scenarios.md)
- [授权证据加固](https://github.com/ysc070528/granttrace/blob/main/docs/authorization-audit-hardening.md)（英文，v2.5.2 审计记录）
- [示例报告与靶场脚本](https://github.com/ysc070528/granttrace/blob/main/examples/README.zh-CN.md)
- [Windows 便携包说明](https://github.com/ysc070528/granttrace/blob/main/docs/windows-portable.md)
- [验收记录](https://github.com/ysc070528/granttrace/blob/main/VERIFICATION.md)（英文）

## 开发

```bash
git clone https://github.com/ysc070528/granttrace.git
cd granttrace
python -m pip install -e ".[dev]" "setuptools>=77" wheel
python -m pytest
```

扫描仓库自带的 mock 靶场：运行 `python mock_server/server.py`，在另一个终端执行
`granttrace --spec openapi.json --config config.example.json --target http://127.0.0.1:8080`。
CI 运行的全部检查见 [贡献指南](https://github.com/ysc070528/granttrace/blob/main/CONTRIBUTING.zh-CN.md)；参与贡献请遵守[行为准则](https://github.com/ysc070528/granttrace/blob/main/CODE_OF_CONDUCT.zh-CN.md)。

## 维护者与许可证

由 [Young4X](https://github.com/ysc070528) 与 GrantTrace 贡献者维护。
采用 [Apache License 2.0](https://github.com/ysc070528/granttrace/blob/main/LICENSE) 开源许可。
