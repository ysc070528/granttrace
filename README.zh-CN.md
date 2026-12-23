# GrantTrace

[![CI](https://github.com/ysc070528/granttrace/actions/workflows/test.yml/badge.svg)](https://github.com/ysc070528/granttrace/actions/workflows/test.yml)
[![PyPI](https://img.shields.io/pypi/v/granttrace.svg)](https://pypi.org/project/granttrace/)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://pypi.org/project/granttrace/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/ysc070528/granttrace/blob/main/LICENSE)

[English](https://github.com/ysc070528/granttrace/blob/v2.8.2/README.md) | **简体中文**

**证据驱动、默认只读的 OpenAPI 授权测试工具。**

GrantTrace 读取 OpenAPI 规范，分别以 **Owner**、**Visitor** 和 **Anonymous** 三种身份请求同一资源，
比较各自拿到的结果。只有响应本身能证明问题时才报告 BOLA / IDOR 等授权缺陷；所有请求先离线生成计划。
对你的 API 只发送 GET 与符合策略的 HEAD 请求，以及你声明为只读的查询类 POST；从不发送 PATCH、PUT 或 DELETE。

<img src="https://raw.githubusercontent.com/ysc070528/granttrace/v2.8.2/docs/assets/report-preview.png" alt="GrantTrace HTML 报告：汇总、覆盖率和逐个端点的结果" width="900">

```bash
python -m pip install granttrace
granttrace demo     # 内置可丢弃的本机 API，无需配置或凭据
```

Demo 在 `127.0.0.1` 启动一个使用虚构数据的临时 API，找出其中预置的 BOLA 和 Mass Assignment 缺陷，
恢复数据后关闭，并生成 HTML 和 JSON 报告。这些是 Demo 自带的测试缺陷，不是真实 API 的检测结果。
仓库中有一份 Demo 生成的[示例报告](https://github.com/ysc070528/granttrace/blob/v2.8.2/examples/sample_report.html)；
GitHub 只显示其 HTML 源码，请下载原始文件后用浏览器打开。

## 为什么用 GrantTrace

- **看证据，不看状态码。** 只有 Owner 自身请求返回有效响应、Anonymous 请求被明确拒绝、
  且 Visitor 的响应包含 Owner 资源的具体值或标识时，BOLA 才判为 `CONFIRMED`。
  证据不足时判为 `SUSPICIOUS` 或 `INCONCLUSIVE`，不会算作漏洞。
- **默认安全。** 扫描只读。只有 operationId 具备读取证据（以读取动词开头，或将动作同形词与读取对象搭配）的 GET 或 HEAD 才会发送；
  summary 不能把 UNKNOWN 操作变为读取：命中写入规则时会否决，在 operationId 已以读取动词开头时也可参与消解路径同形词歧义
  （`specification_metadata_clearance`）。写出副作用或缺少读取证据（UNKNOWN）的操作在请求前跳过，除非显式授权
  （`read_authorizations`，或对 GET 与 HEAD 使用 `--authorize-unverified-reads`）；任何授权都不会放行路径、查询参数、
  请求体或方法改写信号，对外部目标的写入一律拒绝。
- **只读 POST 需由你声明。** 查询类 POST（search、lookup、query 等）只有在你声明 `read_only: true`
  并提供请求体后才会跨身份比较；其 operationId 必须以读取动作开头（或你在 `read_authorizations`
  中授权该操作），路径、operationId 和 summary 不得表明修改
  （包括 `getOrCreate`、`findOrInsert` 这类组合名称），请求体也不得要求写入，否则不发送任何请求。
  这些检查只能降低风险，不能证明 POST 没有副作用。
- **敏感字段线索。** 开启 `detect_sensitive_exposure` 后，Visitor 收到的未脱敏、名称敏感的 Owner 字段
  （电话、薪资、凭据等）作为线索报告；只有在对象级越权已确认时才会确认，绝不仅凭字段名确认。
- **角色矩阵。** 可选的 `identities.roles` 只在配置了 `required_role` 的操作上探测。低权限角色只有拿到
  特权基线中配置的受保护数据才算违规，单纯的 HTTP 200 不算。
- **先计划，再发送。** `--init-config` 根据规范生成配置草稿和核对清单，`--validate-config`
  离线校验，`--dry-run` 列出将要发送的请求，但不发送任何请求。
- **报告可直接用于修复。** 每条结果说明比较了什么；每个确认漏洞附修复方向、复验步骤、
  cURL 模板和最小化证据。GrantTrace 自己发送的凭据会被脱敏，识别的形式和限制见
  [报告隐私](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md#报告隐私与---include-sensitive-evidence)；`--include-sensitive-evidence` 只保留其他敏感证据。
  JSON 用于自动化，SARIF 用于代码扫描。
- **如实报告覆盖率。** 报告分别给出尝试覆盖率和确定性覆盖率。没有确认漏洞不代表 API 安全。

## 检查范围

| 检查 | CWE | 运行方式 | 需要配置 |
|---|---|---|---|
| BOLA / IDOR | CWE-639 | 只读，以 Owner、Visitor、Anonymous 请求 | 两个测试账号及各自拥有的资源 |
| 查询类 POST 的 BOLA | CWE-639 | 声明 `read_only: true` 且名称表明读取动作的 POST | 请求体 `body`（或 `identity_bodies`） |
| Broken Authentication | CWE-306 | 只读，针对规范要求认证的操作 | `private_data_paths`：匿名不应看到的 Owner 数据 |
| Broken Function Level Authorization | CWE-285 | 只读 | 所需角色及各身份的角色 |
| 角色矩阵（RBAC） | CWE-285 | 只读，每个配置角色一次请求 | `identities.roles`、`required_role` 与 `private_data_paths` |
| 集合接口私有数据泄露 | CWE-639 | 只读，针对列表接口 | `private_data_paths` |
| 字段级授权（BOPLA） | CWE-200 | 只读 | `bopla` 中按字段的规则；`detect_sensitive_exposure` 提供启发式线索 |
| Mass Assignment | CWE-915 | **仅内置 demo** | – |

Mass Assignment 测试需要写入资源，GrantTrace 只在能核验资源实际状态并恢复时才执行。
外部 API 的实际状态无法独立观察，所以针对你的目标的 PATCH / PUT 检查会在写入前停止；
自己持有数据的内置 demo 展示完整流程，包括独立读回和已核验的恢复。

**暂不支持：** GraphQL 和 gRPC；OAuth、OIDC、mTLS 登录流程（请自行配置 token 或 header）；
查询字符串中的 API key；声明为只读的查询以外的 POST；DELETE 测试；对外部 API 的写入。

## 安装

- **独立命令行安装（Python 3.9+ 推荐）：** `pipx install granttrace` 或 `uv tool install granttrace`
- **虚拟环境（`pip`）：** `python -m pip install granttrace`
- **未安装 Python 的 Windows：** 从[最新 Release](https://github.com/ysc070528/granttrace/releases/latest)
  下载 `GrantTrace-v<版本>-Windows-x64.zip`，完整解压后双击 `Start-Demo.bat`。程序尚未进行代码签名，
  SmartScreen 可能提示风险；请用同一 Release 的 `SHA256SUMS.txt` 核对下载文件。
  详见 [Windows 便携包说明](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/windows-portable.md)。

本文描述 2.8.2；各版本包含的改动见 [CHANGELOG](https://github.com/ysc070528/granttrace/blob/v2.8.2/CHANGELOG.md)。`main` 分支是 3.0。

## 审计自己的 API

请使用获得授权的测试环境、两个测试账号，以及它们各自拥有的资源。第 1 到 4 步只处理本地文件。
第 5 步需要配置中的 identities：没有时，GrantTrace 拒绝扫描回环地址（`localhost`、`127.0.0.1`、`::1`）
以外的任何目标，且不发送任何请求。

```bash
# 1. 根据规范生成配置草稿和核对清单
granttrace --spec openapi.yaml --init-config config.local.json

# 2. 编辑 config.local.json：测试账号、各自的资源和预期访问权限；
#    替换全部 __GRANTTRACE_INPUT__: 占位值，然后删除 _granttrace_draft

# 3. 离线校验
granttrace --spec openapi.yaml --config config.local.json --validate-config

# 4. 检查计划；dry-run 不发送任何请求
granttrace --spec openapi.yaml --config config.local.json --dry-run --export-json plan.local.json

# 5. 对已授权的测试目标执行只读扫描
granttrace --spec openapi.yaml --config config.local.json \
  --target https://authorized-test.example --export-json result.local.json
```

规范无法说明资源归谁、谁可以读取，这些需要你来提供。团队共享和管理员访问可能是合法的，
请在配置中声明，而不是当作漏洞。账号、API Key / Cookie、授权策略以及各项检查所需的证据见
[配置指南](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/configuration.md)。

## 输出

- **HTML**（`-o report.html`，默认 `granttrace_report.html`）：汇总、覆盖率、每项检查一行、每个确认漏洞一张卡片。默认英文界面，可通过 `--report-lang zh-CN` 生成简体中文报告。
- **JSON**（`--export-json`）：所有结果及证据，供自动化使用。
- **SARIF 2.1.0**（`--export-sarif`）：只包含确认漏洞，供 GitHub 代码扫描使用。
  详见 [SARIF 导出](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md#sarif-导出)。
- **结果对比**（`granttrace diff BASELINE.json CURRENT.json`）：离线比较两份 JSON 报告，
  把确认漏洞分为新增、持续存在、已不再复现和无法比较；跳过或不确定的结果不会被当作已修复。
  只有能证明两次扫描使用相同目标、测试账号和配置时才给出结论（两次扫描设置同一个
  `GRANTTRACE_COMPARISON_KEY`），否则需要你明确声明。
  详见 [对比两次扫描](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md#对比两次扫描granttrace-diff)。
- **CI 安全门禁**（`granttrace diff ... --fail-on-new --fail-on-coverage-decrease`）：在出现新增确认漏洞、
  确定性覆盖率下降，或（可选）无法比较的漏洞时阻断流水线。退出码 `1` 表示发现回归，`3` 表示无法核实；
  不可比较的结果不会通过，依赖假设的结果默认也不会通过（仅在显式传入 `--gate-allow-assumptions` 时才允许参与门禁并标注未独立验证）。
  `--github-actions` 输出注解和步骤摘要。
  详见 [CI 安全回归门禁](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/ci-gate.zh-CN.md)。

<img src="https://raw.githubusercontent.com/ysc070528/granttrace/v2.8.2/docs/assets/report-finding.png" alt="一个确认的 BOLA 漏洞：修复方向、复验步骤、cURL 模板和脱敏证据" width="700">

HTML 报告默认使用英文界面；传入 `--report-lang zh-CN` 可输出简体中文界面与修复建议。

## 安全

只测试明确获得授权的系统。GrantTrace 不会向你的 API 发送 PATCH、PUT 或 DELETE，并拒绝对外部目标写入；
但静态规则无法证明 GET、HEAD 或你声明为只读的 POST 没有副作用：规范中的描述不可信，你授权的操作由你负责。
扫描前请核对 dry-run 计划，包括其中的 `read_authorization` 记录。目标 URL 的路径若表明某个动作
（`https://host/admin/reset/api`），扫描会拒绝该目标，除非你用 `--allow-action-target-path <路径>`
授权这个确切路径。默认忽略环境变量中的 `HTTP(S)_PROXY`，除非显式传入 `--trust-env-proxy`。
GrantTrace 自身的漏洞请按 [SECURITY.zh-CN.md](https://github.com/ysc070528/granttrace/blob/main/SECURITY.zh-CN.md) 私下报告。

## 文档

- [配置指南](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/configuration.md)
- [只读请求安全策略](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/read-only-request-policy.zh-CN.md)
- [命令行、输出与 SARIF](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md)
- [CI 安全回归门禁](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/ci-gate.zh-CN.md)
- [参数序列化规则](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/parameter-serialization.md)
- [字段级授权检查（BOPLA）](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/bopla-readonly.md)
- [远程 `$ref` 解析](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/remote-references.zh-CN.md)
- [授权证据加固](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/authorization-audit-hardening.md)（英文，v2.5.2 审计记录）
- [业务场景验收](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/business-scenarios.md)
- [实测案例：VAmPI](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/case-studies/vampi.zh-CN.md)：扫描一个故意含漏洞的 API，发现了什么、漏掉了什么
- [实测案例：crAPI](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/case-studies/crapi.zh-CN.md)：OWASP 的微服务靶场 API
- [与同类工具的对比](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/comparison.zh-CN.md)：Autorize、AuthMatrix、ZAP、Akto
- [示例报告与靶场脚本](https://github.com/ysc070528/granttrace/blob/v2.8.2/examples/README.zh-CN.md)
- [Windows 便携包说明](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/windows-portable.md)
- [验收记录](https://github.com/ysc070528/granttrace/blob/v2.8.2/VERIFICATION.md)（英文）

## 开发

```bash
git clone --branch v2.8.2 https://github.com/ysc070528/granttrace.git
cd granttrace
python -m pip install -e ".[dev]" "setuptools>=77" wheel
python -m pytest
```

扫描仓库自带的 mock 靶场：运行 `python mock_server/server.py`，在另一个终端执行
`granttrace --spec openapi.json --config config.example.json --target http://127.0.0.1:8080`。
CI 运行的全部检查见 [贡献指南](https://github.com/ysc070528/granttrace/blob/main/CONTRIBUTING.zh-CN.md)；参与贡献请遵守[行为准则](https://github.com/ysc070528/granttrace/blob/main/CODE_OF_CONDUCT.zh-CN.md)。

## 许可证

[Apache License 2.0](https://github.com/ysc070528/granttrace/blob/main/LICENSE)
