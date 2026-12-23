# GrantTrace · OpenAPI 授权安全测试工具

[![CI](https://github.com/ysc070528/granttrace/actions/workflows/test.yml/badge.svg)](https://github.com/ysc070528/granttrace/actions/workflows/test.yml)
[![PyPI](https://img.shields.io/pypi/v/granttrace.svg)](https://pypi.org/project/granttrace/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://pypi.org/project/granttrace/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/ysc070528/granttrace/blob/main/LICENSE)

[English](https://github.com/ysc070528/granttrace/blob/main/README.md) | **简体中文**

**证据驱动、默认只读的 OpenAPI 授权测试工具。**

GrantTrace 读取 OpenAPI 规范，分别以 **Owner**、**Visitor** 和 **Anonymous** 三种身份请求同一资源，
比较各自拿到的结果。只有响应本身能证明越权时才判为 `CONFIRMED`；所有请求先离线生成计划。
**对外部 API 默认且强制只读**：只发送符合策略的 GET / HEAD 请求，以及你显式声明 `read_only: true` 的查询类 POST；
从不发送 PATCH、PUT 或 DELETE，并拒绝对外部目标执行写测试。

- **30 秒在线核验一条结论**：直接打开 [**静态示例报告预览（#1 BOLA）**](https://ysc070528.github.io/granttrace/#finding-bola)（来自内置 `granttrace demo` 虚构数据，无需下载）。
- **5 分钟本机跑完 Demo**：`pip install granttrace && granttrace demo`（启动临时本机 API，无需配置或凭据）。
- **接入自己的 API**：先看 [**单操作接入指南**](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.zh-CN.md)，用 1 个端点走通离线草稿、逐项授权与离线计划（0 请求）。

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
  缺少读取证据（`UNKNOWN`）或含副作用信号（`WRITE`）的操作会在发请求前跳过，见[安全边界](#安全边界)。
- **先离线计划，再发送请求。** `granttrace init` 生成配置草稿与核对清单，`granttrace validate` 结合规范校验配置，
  `granttrace plan` 输出完整请求计划与授权来源，全程不发送请求。
- **凭据不落文件。** 写成 `"token": "Bearer ${OWNER_TOKEN}"`，GrantTrace 从环境变量读取取值；配置文件可以提交，由 CI 提供密钥。
- **面向 CI 的 fail-closed 安全门禁。** `granttrace diff` 离线对比两次报告，明确区分“已证实的回归”（退出码 `1`）与“当前已无法核验”（退出码 `3`），避免跳过检查被静默当成“修好了”。本仓库同时是一个 GitHub Action。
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

**暂不支持：** GraphQL 和 gRPC；OAuth、OIDC、mTLS 登录流程（请在运行前获取 token，再通过环境变量传入）；
查询字符串中的 API key；声明为只读的查询以外的 POST；DELETE 测试；对外部 API 的写入。

## 安装

- **独立命令行安装（推荐，Python 3.10+）：** `pipx install granttrace` 或 `uv tool install granttrace`
- **虚拟环境（`pip`）：** `python -m pip install granttrace`
- **GitHub Actions：** `uses: ysc070528/granttrace@v3.0.0`（见[在 CI 中使用](#在-ci-中使用)）
- **未安装 Python 的 Windows：** 从[最新 Release](https://github.com/ysc070528/granttrace/releases/latest)
  下载 `GrantTrace-v<版本>-Windows-x64.zip`，完整解压后双击 `Start-Demo.bat`。程序尚未进行代码签名，
  SmartScreen 可能提示风险；请用同一 Release 的 `SHA256SUMS.txt` 核对下载文件。
  详见 [Windows 便携包说明](https://github.com/ysc070528/granttrace/blob/main/docs/windows-portable.zh-CN.md)。

本文描述 3.0；使用 `2.8.x` 请看 [2.8.2 的 README](https://github.com/ysc070528/granttrace/blob/v2.8.2/README.zh-CN.md)。
各版本包含的改动见 [CHANGELOG](https://github.com/ysc070528/granttrace/blob/main/CHANGELOG.md)。
从 2.x 升级请看[升级对照表](https://github.com/ysc070528/granttrace/blob/main/docs/advanced.zh-CN.md#从-2x-升级到-30)。

## 审计自己的 API

如果是第一次接入自己的 OpenAPI 规范，建议先看 [**单操作接入指南**](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.zh-CN.md)（[English](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.md)），先用 1 个端点拿到可解释的离线计划。

请使用获得授权的测试环境、两个独立测试账号，以及它们各自拥有的可丢弃资源。第 1 到 4 步只处理本地文件。

```bash
# 1. 根据规范生成配置草稿和核对清单
granttrace init --spec openapi.yaml config.local.json

# 2. 编辑 config.local.json：测试账号、各自资源、预期访问权限及经核实的 read_authorizations；
#    替换全部 __GRANTTRACE_INPUT__: 占位值，确认后删除 _granttrace_draft。
#    凭据可以写成 ${NAME} 引用："token": "Bearer ${OWNER_TOKEN}"

# 3. 离线校验
granttrace validate --spec openapi.yaml --config config.local.json

# 4. 检查离线计划（发送 0 请求）
granttrace plan --spec openapi.yaml --config config.local.json --export-json plan.local.json

# 5. 对已授权的测试目标执行只读扫描
export OWNER_TOKEN=... VISITOR_TOKEN=...
granttrace scan --spec openapi.yaml --config config.local.json \
  --target https://authorized-test.example --export-json result.local.json
```

`scan` 必须提供 `--target`。扫描回环地址（`localhost`、`127.0.0.1`、`::1`）以外的目标时还需要配置中的 identities，
否则 GrantTrace 不发送任何请求。扫描结束时，控制台会列出确认的漏洞、需要复核的结果和未测试的操作及原因。

规范无法说明资源归谁、谁可以读取，这些需要你来提供。团队共享和管理员访问可能是合法的，
请在配置中声明，而不是当作漏洞。完整说明见 [配置指南](https://github.com/ysc070528/granttrace/blob/main/docs/configuration.zh-CN.md)
与 [命令行参考](https://github.com/ysc070528/granttrace/blob/main/docs/advanced.zh-CN.md)。

## 在 CI 中使用

```yaml
- uses: ysc070528/granttrace@v3.0.0   # 固定到你审阅过的版本，最好固定到 commit
  env:
    OWNER_TOKEN: ${{ secrets.GRANTTRACE_OWNER_TOKEN }}
    VISITOR_TOKEN: ${{ secrets.GRANTTRACE_VISITOR_TOKEN }}
  with:
    args: >-
      scan --spec openapi.yaml --config granttrace.config.json
      --target http://127.0.0.1:8080 --fail-on-vuln --fail-on-error
      --export-json granttrace-report.json --export-sarif granttrace.sarif
```

`args` 可以是任意 GrantTrace 命令，包括 `diff`。完整工作流示例：
[单次扫描](https://github.com/ysc070528/granttrace/blob/main/examples/github-actions/granttrace-scan.yml)
与对比基线分支和 PR 的 [PR 安全门禁](https://github.com/ysc070528/granttrace/blob/main/examples/github-actions/granttrace-security-gate.yml)；
接入前请先阅读 [CI 安全回归门禁](https://github.com/ysc070528/granttrace/blob/main/docs/ci-gate.zh-CN.md)。

## 输出

- **HTML**（`-o report.html`，默认 `granttrace_report.html`）：汇总、覆盖率、每项检查一行、每个确认漏洞一张卡片。默认英文界面，传入 `--report-lang zh-CN` 可输出简体中文。
- **JSON**（`--export-json`）：所有结果及脱敏证据，供自动化使用。
- **SARIF 2.1.0**（`--export-sarif`）：只包含确认漏洞，供 GitHub 代码扫描使用，详见 [SARIF 2.1.0](https://github.com/ysc070528/granttrace/blob/main/docs/advanced.zh-CN.md#sarif-210)。
- **离线对比与 CI 安全门禁**（`granttrace diff BASELINE.json CURRENT.json --fail-on-new --fail-on-coverage-decrease`）：
  在两次扫描共享同一 `GRANTTRACE_COMPARISON_KEY`（或显式假设）时离线对比回归；跳过或不确定的结果不会被当成“已修复”。退出码 `1` 表示发现回归，`3` 表示无法核实。`--github-actions` 输出注解和步骤摘要。

<img src="https://raw.githubusercontent.com/ysc070528/granttrace/main/docs/assets/report-preview.png" alt="GrantTrace 内置虚构数据 Demo 产出的 HTML 报告汇总与端点结果表" width="880">

## 安全边界

只测试明确获得授权的系统。GrantTrace 不会向你的 API 发送 PATCH、PUT 或 DELETE，并拒绝对外部目标写入。

- **读取需要证据。** 只有 `operationId` 表明读取的 GET 或 HEAD 才会发送：以读取动词开头（`getOrder`），或 drf-spectacular 的 `<路径词>_list` / `_retrieve` 命名。summary 不能把 UNKNOWN 操作变为读取：它只能否决，或在 `operationId` 已表明读取时消解路径同形词（`specification_metadata_clearance`）。缺少读取证据（`UNKNOWN`）或含副作用信号（`WRITE`）的操作会被跳过，直到你把核实过的操作写入 `read_authorizations`；任何授权都不会放行路径、查询参数、请求体或方法中的写入信号。
- **POST 只在声明后发送。** 查询类 POST 需要 `read_only: true`、请求体，以及表明读取的 `operationId`（或列入 `read_authorizations`）；`getOrCreate` 这类修改操作一律拒绝。
- **决定权在你。** 静态规则不能证明请求没有副作用，扫描前请审阅计划。目标路径表明动作时默认拒绝，需用 `--allow-action-target-path` 授权；默认忽略代理环境变量，除非传入 `--trust-env-proxy`。

完整规则见 [只读请求安全策略](https://github.com/ysc070528/granttrace/blob/main/docs/read-only-request-policy.zh-CN.md)。
GrantTrace 自身的漏洞请按 [SECURITY.zh-CN.md](https://github.com/ysc070528/granttrace/blob/main/SECURITY.zh-CN.md) 私下报告。

## 文档

- [单操作接入指南](https://github.com/ysc070528/granttrace/blob/main/docs/first-operation.zh-CN.md)：从 `UNKNOWN` 到可解释的离线计划
- [配置指南](https://github.com/ysc070528/granttrace/blob/main/docs/configuration.zh-CN.md)：身份、环境变量、策略与只读授权
- [命令行、输出与 SARIF](https://github.com/ysc070528/granttrace/blob/main/docs/advanced.zh-CN.md)，含 2.x 升级说明
- [CI 安全回归门禁](https://github.com/ysc070528/granttrace/blob/main/docs/ci-gate.zh-CN.md)
- [只读请求安全策略](https://github.com/ysc070528/granttrace/blob/main/docs/read-only-request-policy.zh-CN.md)
- [字段级授权检查（BOPLA）](https://github.com/ysc070528/granttrace/blob/main/docs/bopla-readonly.zh-CN.md)
- [参数序列化规则](https://github.com/ysc070528/granttrace/blob/main/docs/parameter-serialization.zh-CN.md)
- [远程 `$ref` 解析](https://github.com/ysc070528/granttrace/blob/main/docs/remote-references.zh-CN.md)
- [业务场景验收](https://github.com/ysc070528/granttrace/blob/main/docs/business-scenarios.zh-CN.md)
- [实测案例：OWASP crAPI](https://github.com/ysc070528/granttrace/blob/main/docs/case-studies/crapi.zh-CN.md)：标准扫描确认 3 个不同问题 + BOPLA 确认 1 组（2 个字段），以及为什么 Challenge 1 停在 `SUSPICIOUS`
- [实测案例：VAmPI](https://github.com/ysc070528/granttrace/blob/main/docs/case-studies/vampi.zh-CN.md)：vulnerable 模式确认 1 个 BOLA、secure 模式标准扫描为 0 个 `CONFIRMED`，及 `_debug` 字段规则结果
- [与同类工具的对比](https://github.com/ysc070528/granttrace/blob/main/docs/comparison.zh-CN.md)：Autorize、AuthMatrix、ZAP、Akto
- [在线静态示例报告预览](https://ysc070528.github.io/granttrace/#finding-bola)
- [示例报告与靶场脚本](https://github.com/ysc070528/granttrace/blob/main/examples/README.zh-CN.md)
- [Windows 便携包说明](https://github.com/ysc070528/granttrace/blob/main/docs/windows-portable.zh-CN.md)
- [授权证据加固](https://github.com/ysc070528/granttrace/blob/main/docs/authorization-audit-hardening.md)（英文，v2.5.2 审计记录）
- [验收记录](https://github.com/ysc070528/granttrace/blob/main/VERIFICATION.md)（英文）

## 开发

```bash
git clone https://github.com/ysc070528/granttrace.git
cd granttrace
python -m pip install -e ".[dev]" "setuptools>=77" wheel
python -m pytest
```

扫描仓库自带的 mock 靶场：运行 `python -m granttrace.mock_server`，在另一个终端执行
`granttrace scan --spec examples/mock-server/openapi.json --config examples/mock-server/config.json --target http://127.0.0.1:8080`。
CI 运行的全部检查与版本策略见 [贡献指南](https://github.com/ysc070528/granttrace/blob/main/CONTRIBUTING.zh-CN.md)；参与贡献请遵守[行为准则](https://github.com/ysc070528/granttrace/blob/main/CODE_OF_CONDUCT.zh-CN.md)。

## 维护者与许可证

由 [Young4X](https://github.com/ysc070528) 与 GrantTrace 贡献者维护。
采用 [Apache License 2.0](https://github.com/ysc070528/granttrace/blob/main/LICENSE) 开源许可。
