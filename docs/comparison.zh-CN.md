# 与同类工具的对比

[English](comparison.md) · [返回项目首页](../README.zh-CN.md)

许多工具都通过以不同用户身份重放请求来测试授权边界。它们的差异在于：请求从哪里来、如何判定访问越权、以及默认做了多少假设。本文依据各工具自身的公开文档，对比 GrantTrace 与四款常用工具的方法论差异。这里比较的是**设计思路**，不是检出率：这四款工具均未在 [VAmPI](case-studies/vampi.zh-CN.md) 与 [crAPI](case-studies/crapi.zh-CN.md) 案例靶场上实测对比。

## 一览

| 维度 | GrantTrace (3.0.0) | Autorize | AuthMatrix | ZAP Access Control Testing | Akto |
|---|---|---|---|---|---|
| 形态 | 命令行工具与 GitHub Action（Python 3.10+ 与免安装 Windows x64 便携包） | Burp Suite 扩展 | Burp Suite 扩展 | OWASP ZAP 插件 | API 安全平台 |
| 请求来源 | OpenAPI 2.0 / 3.x 规范文件 | 经 Burp 代理抓取的高权限用户流量 | 从 Burp 手动送入的请求列表 | ZAP 站点树中属于指定 Context 的 URL | 流量连接器采集或导入 OpenAPI / Postman 生成的资产清单 |
| 测试身份 | Owner、Visitor（带自有资源基线）与 Anonymous；可选命名角色组成角色矩阵；强制校验调用方凭据隔离 | 低权限用户的 Cookie / Header，可选未认证请求 | 绑定到角色的多个测试用户 | Context 内配置的用户 | 原始用户与“攻击者”令牌 |
| 预期权限来源 | 显式策略配置：共享或私有对象、私有字段路径、所需角色、字段级规则 | 无需配置；默认假设访问应被拒绝 | 矩阵勾选哪些角色可发起哪些请求 | 规则声明哪些用户能否访问对应 URL | 由各 YAML 测试模板定义 |
| 判定依据 | Visitor 响应中命中具体的 Owner 私有值或可信资源标识，且对照干净的 Anonymous 拒绝与已获服务端接受的 Visitor 凭据 | 响应比对与拦截指纹（字符串、正则、长度） | 每个请求的成功或失败正则表达式 | 请求是否符合预设访问规则 | 按模板规则对比原始响应与攻击者响应 |
| 不确定情况处理 | 记为 `SUSPICIOUS` 或 `INCONCLUSIVE`，绝不计入确认漏洞 | 未配置指纹前标记为 `"Is enforced???"` | 用独立的“疑似误报”颜色标出 | 所读文档未说明 | 所读文档未说明 |
| 请求方法 | 具备读取证据的 GET / HEAD（`WRITE` / `READ` / `UNKNOWN` 策略）及显式声明 `read_only` 的查询类 POST；拒绝对外部目标写入 | 通过过滤器的任意代理流量 | 表格中的任意请求 | Context 内的任意 URL | 测试模板覆盖的任意方法 |
| 无界面自动化 | 支持：导出 JSON、HTML、SARIF 报告，并提供离线 `granttrace diff` 与 fail-closed CI 回归门禁（`--fail-on-*`） | 不支持；在 Burp 界面内使用 | 不支持；可保存和加载配置 | 需先在桌面端配好规则，再经 ZAP API 调用 | 在平台内运行；自动化方式见其官方文档 |

## GrantTrace 的不同点

- **直接以规范为输入。** 无需浏览器点按或手工抓包：OpenAPI 文档中的每个操作都会先做离线规划，`granttrace init` 会自动起草所需配置与核对清单。相应的代价是：未写进规范的隐藏接口不会被测到，且各身份的资源参数值需要你在配置中提供。
- **确认漏洞看业务数据证据，而不只看状态码差异。** 只有当 Owner 自身请求返回有效数据、Anonymous 被干净拒绝、且 Visitor 响应中确实出现了 Owner 资源的具体值或可信标识（而非仅仅结构相似或返回了 Visitor 自己的数据）时，BOLA 才会判为 `CONFIRMED`。证据不足的一律连同原因记为 `SUSPICIOUS` 或 `INCONCLUSIVE`。这会牺牲一部分覆盖率：例如在 crAPI 案例中，一个真实的 BOLA 因服务端返回非 JSON 的报错文本而保持为 `SUSPICIOUS`。
- **授权策略写成可复审的配置。** 对象是否共享、哪些字段私有、接口要求什么角色，都明确写在配置文件里；同一次扫描可以在 CI 中反复重跑，评审者也能清楚看到扫描依赖了哪些业务前提。代理类工具通常把这一判断留给测试人员在现场人工分辨。
- **先离线规划，再决定是否发包。** `granttrace validate` 与 `granttrace plan` 完全离线运行；缺少读取证据（`UNKNOWN`）或描述了状态变更副作用（`WRITE`）的操作在发包前即跳过；测试身份之间共用调用方凭据会被直接拒绝；对外部目标的主动写入一律阻断。
- **输出面向工程流水线。** SARIF 可直接接入 GitHub Code Scanning；JSON 报告完整保留每条结论背后的判定证据；`granttrace diff` 支持基于密钥指纹做离线版本对比，并提供 fail-closed 的 CI 安全回归门禁（`--fail-on-new`、`--fail-on-coverage-decrease`）。

## 什么时候其他工具更合适

- **配合浏览器手工渗透测试 Web 应用：** Autorize 与 AuthMatrix 直接作用于你实时产生的代理流量（包括未写进 OpenAPI 的接口），AuthMatrix 还可通过请求链处理 CSRF 令牌和自动重登录。
- **测试写操作、任意 HTTP 方法或多步业务流：** Burp 扩展、ZAP 与 Akto 会按你提供的请求表、Context 或模板发送任意方法请求。GrantTrace 3.0.0 只做读取测试：GET / HEAD，以及你显式声明 `read_only` 的查询类 POST。
- **从真实流量自动发现 API 并运行大规模综合漏洞库：** Akto 可从流量连接器持续构建 API 资产清单，并运行越权之外的大量模板化测试。
- **已有成熟的 ZAP 测试体系：** ZAP Access Control Testing 插件可直接复用 ZAP 现有的 Context 与用户配置。

GrantTrace 的定位是与这些工具互补：对已声明在规范中的 API 接口做**可重复、低风险、证据保守**的授权回归检查，适合在每次代码变更时自动运行。

## 参考资料

- Autorize：[README](https://github.com/PortSwigger/autorize)
- AuthMatrix：[README](https://github.com/SecurityInnovation/AuthMatrix)
- ZAP：[Access Control Testing](https://www.zaproxy.org/docs/desktop/addons/access-control-testing/)、[context options](https://www.zaproxy.org/docs/desktop/addons/access-control-testing/contextoptions/)、[status tab](https://www.zaproxy.org/docs/desktop/addons/access-control-testing/tab)
- Akto：[用户配置与攻击者令牌](https://docs.akto.io/testing/create-user-config)、[Postman 导入](https://docs.akto.io/traffic-connections/postman)、[OpenAPI 导入](https://www.akto.io/blog/import-open-api-spec-file-to-akto)、[测试模板库](https://www.akto.io/blog/experience-akto-1000-api-security-tests)

整理于 2026 年 11–12 月（对应 GrantTrace 3.0.0）。上述工具持续演进，最新能力请以各自官方文档为准。
