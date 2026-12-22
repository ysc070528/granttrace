# 命令行、结果与迁移

[English](advanced.md) · [返回项目首页](../README.zh-CN.md)

## 命令

| 命令 | 作用 | 是否发送请求 |
|---|---|---|
| `granttrace demo` | 针对一次性本机 API 运行内置演示；无需规范、配置或凭据 | 只访问自己启动的回环服务 |
| `granttrace init --spec SPEC CONFIG.json` | 根据规范起草配置与核对清单 | 否 |
| `granttrace validate --spec SPEC --config CONFIG` | 对照规范检查配置 | 否 |
| `granttrace plan --spec SPEC --config CONFIG` | 输出请求计划（JSON 写到 stdout 或 `--export-json`） | 否 |
| `granttrace scan --spec SPEC --config CONFIG --target URL` | 执行只读扫描；必须提供 `--target` | 是，向目标发送读取请求 |
| `granttrace diff BASELINE.json CURRENT.json` | 比较两份 JSON 报告，可选 CI 门禁 | 否 |

`granttrace <命令> --help` 列出该命令的选项。每个命令只接受与之相关的选项，拼错的选项或属于其他命令的选项会作为用法错误（退出码 2）报出，而不是被忽略。

2.x 的参数写法仍然可用且行为不变（扫描必须提供目标这一点除外）：`granttrace --spec SPEC --init-config FILE` 等同 `init`，`--validate-config` 等同 `validate`，`--dry-run` 等同 `plan`，三者都不带时等同 `scan`。新脚本请使用命令形式。

## 常用参数

| 参数 | 含义 |
|---|---|
| `--target URL` | 已授权测试 API 的基础地址。`scan` 必须提供，没有默认值。扫描回环地址（`localhost`、`127.0.0.0/8`、`::1`）以外的目标时，还必须由 `--config` 提供 identities；否则拒绝运行、返回 2，且不发送任何请求，而不是改用只适用于自带 mock 的内置 Mock 身份。`plan` 可接受该参数以检查目标路径，省略时计划使用本机回环占位地址 |
| `--config FILE` | 身份、参数与策略配置，见 [配置指南](configuration.zh-CN.md)。`identities` 下的字符串可以用 `${NAME}` 读取环境变量 |
| `--insecure` | 关闭 TLS 证书校验，仅用于隔离测试环境 |
| `--allow-http` | 允许访问非本机的明文 HTTP 目标 |
| `--trust-env-proxy` | 显式信任环境变量中的 `HTTP(S)_PROXY`；默认关闭，防止测试凭据意外经由本机代理转发 |
| `--allow-action-target-path [TARGET_PATH]` | 授权路径中某一段表明动作的 `--target`（如 `/x/delete-all/api/v1`）；默认拒绝该目标。建议给出确切的目标路径，路径不一致仍拒绝；不带值时授权所配置目标的路径。只覆盖目标基础路径，其下每个请求仍逐一检查，计划与报告记录在 `target_path_authorization` |
| `--authorize-unverified-reads` | 显式授权所有缺少一致读取证据（UNKNOWN）的 GET/HEAD 操作；每个操作在计划、报告和终端中以 `operator_blanket` 逐项列出。不授权 POST，也不放行任何写入信号；按操作授权请用配置中的 `read_authorizations`，见 [只读授权](configuration.zh-CN.md#只读授权read_authorizations) |
| `--workers`, `-w` | 并发执行只读检查的线程数，默认 4 |
| `--timeout` | 单个请求的超时秒数（含响应流读取总时限），默认 6 |
| `--delay` | 所有线程共享的最小请求间隔（秒，默认 0.05）。目标返回 HTTP 429（或带 `Retry-After` 的 503）时，GET 读取按 `Retry-After`（无该头时依次等待 1、2 秒）最多重试 2 次，期间所有线程一起暂停；要求等待超过 30 秒时不重试，结果保持不确定。PATCH / PUT 从不重试 |
| `--max-response-bytes` | 单个响应允许读取的最大字节数 |
| `--allow-remote-refs` | 允许经 HTTPS 抓取规范中的远程 `$ref`；默认关闭，须与 `--remote-ref-host` 同时使用。`plan` / `validate` 即使传入也不联网，见 [远程引用说明](remote-references.zh-CN.md) |
| `--remote-ref-host HOST` | 授权一个可抓取远程 `$ref` 的主机，精确匹配，只写主机名；带 `https://`、端口、路径、凭据或通配符的值会报错（退出码 2），非 ASCII 域名须写成 IDNA 形式（`xn--...`），可重复使用 |
| `--output`, `-o` | HTML 报告路径，默认 `granttrace_report.html` |
| `--report-lang {en,zh-CN}` | HTML 报告界面与修复指引语言；默认 `en`（英文），传 `zh-CN` 输出简体中文（`granttrace demo` 同样支持） |
| `--quiet`, `-q` | 抑制终端 ASCII 横幅输出 |
| `--fail-on-vuln` | 确认漏洞时返回退出码 1（若同时触发 `--fail-on-error` 等退出码 2 条件，退出码 2 优先） |
| `--fail-on-error` | 存在错误、不确定结果或零确定性检查时返回退出码 2（优先于退出码 1） |
| `--fail-on-suspicious` | 存在可疑结果时返回退出码 2 |
| `--min-coverage 80` | 确定性端点覆盖率低于指定百分比时返回退出码 2 |
| `--export-json PATH` | 导出机器可读的 JSON 报告（`plan` 导出计划 JSON） |
| `--export-sarif PATH` | 导出 SARIF 2.1.0，仅包含 CONFIRMED 漏洞；仅 `scan` 可用 |
| `--include-sensitive-evidence` | 在 HTML 和 JSON 报告中保留敏感响应证据（响应正文、个人数据、查询值）；默认关闭。扫描器自身的凭据按[报告隐私](#报告隐私与---include-sensitive-evidence)一节所列的回显形式脱敏，并受其中的限制约束 |

写入测试选项（`--allow-write-tests`、`--write-endpoint "PATCH /path"`）仍可用于 `plan` 和 `scan`，但不再显示在 `--help` 中。对命令行指定的外部目标，工具无法核验权威资源状态，主动 PATCH / PUT 检查在任何写入前停止并记为 `INCONCLUSIVE`（`unverified_state_authority`）；完整写入流程只在内置 demo 中运行。`--write-endpoint` 将主动检查限制到指定 PATCH 操作，可重复使用。

扫描结束时，控制台列出确认的漏洞、需要复核的结果（附简短原因代码）以及按原因统计的未测试操作数。这里只显示操作键与固定代码，证据见报告。

## 首次接入与终端引导

完整填写流程见 [配置指南](configuration.zh-CN.md#推荐首次接入流程)。`granttrace init` 生成草稿后，终端保留配置与 checklist 成功路径，并补充人工核对、默认空允许清单和离线下一步提示。草稿仍有 `_granttrace_draft` 或 `__GRANTTRACE_INPUT__:` 时不能用于验证、计划或扫描。以下节选展示 POSIX 平台的引导输出；路径随实际输入变化：

```text
[SAFE DEFAULT] write_allowlist is empty. No active PATCH test has been authorized.
[NOTE] Local-only preparation: no requests were sent.
[NEXT] Validate offline:
       granttrace validate --spec your-openapi.yaml --config config.local.json # POSIX shell
[NEXT] After validation, inspect the local plan:
       granttrace plan --spec your-openapi.yaml --config config.local.json --export-json plan.local.json # POSIX shell
```

OpenAPI 中的候选 PATCH 字段与 GET 路径只是合同提示。工具不推断身份、资源归属、允许访问策略、readback 一致性或写入权限；验证成功也不能证明这些业务事实或目标上的恢复能力。

### 离线验证的两种范围

`validate` 显式指定 `--spec` 时，检查配置与选定 OpenAPI 规范；指定文件无法加载则失败。未指定 `--spec` 而当前目录有默认 `openapi.json` 时，仍使用该默认规范。只有未选择规范且不存在默认文件时，才保留 config-only validation：

```bash
# Spec-aware：同时检查配置与规范
granttrace validate --spec your-openapi.yaml --config config.local.json

# Config-only：在没有默认 openapi.json 的目录中运行
granttrace validate --config config.local.json
```

spec-aware 成功提示说明配置和选定规范共同参与检查；config-only 成功提示明确没有执行 operation/spec 交叉检查，下一步只要求显式提供 `--spec` 重新验证，不直接推荐扫描。两者都不发送请求。成功输出仍保留 Identities、Write allowlist、Readbacks、Parameter values、BOLA policies 的原有数量；新增 scope 和模式说明只描述当前检查范围与配置状态。

spec-aware 检查允许清单、BOLA、operation-level 参数值和 readback 关联的 PATCH 操作是否存在于选定规范；拼错或不存在的操作返回错误。它使用规范中的认证头声明，并按已有 schema 校验子集检查实际生效的显式 path / query 参数值，包括原生 JSON 类型、enum、范围及结构约束。v2.5.0 的历史标量字符串保留兼容：整数须为规范 ASCII 十进制文本，number 须为有限的 JSON 数字且规范化前后请求文本相同，布尔值只接受精确的 `"true"` / `"false"`；不解析容器字符串，规范化后仍检查 enum 和范围，完整规则见 [参数配置](configuration.zh-CN.md#参数值与编码)。身份参数与 operation-level 参数沿用实际覆盖顺序；生成值及运行时读回参数仍须通过请求前检查。这不是完整的 OpenAPI / JSON Schema 验证器。

独立 GET readback 可来自规范外的专用接口，未在选定规范声明时给出 warning，要求人工确认路径与参数，不因未声明而禁止使用。已声明的读回参数及显式配置的读回参数元数据参与支持的 schema 检查；离线检查仍无法证明该接口存在、读回独立性、实际一致性或恢复能力。

```text
[OK] Offline configuration validation passed.
[SCOPE] Configuration + selected OpenAPI specification were checked together: your-openapi.yaml

[OK] Configuration-only validation passed.
[NOTE] No OpenAPI specification was selected; operation/spec cross-checking was not performed.
```

`write_allowlist` 为空时，模式提示推荐只读首次接入；非空时显示允许清单和读回数量，明确主动 PATCH 配置仍不生效，直到真实扫描单独提供 `--allow-write-tests`。离线检查不证明资源归属、预期授权策略、合法测试权限、生产 readback 一致性或真实回滚安全。

warning 仍逐项显示；没有 error 时，即使有 warning 也返回 0，并提示 warning 数量。失败时继续显示具体 `Path`、`Reason`、`Expected`、`Actual`、`Tip`，随后汇总 error / warning 数量，下一步只建议修复并重新验证，不推荐直接扫描。

### 本地计划与首次真实扫描

```bash
granttrace plan --spec your-openapi.yaml --config config.local.json --export-json plan.local.json
```

`plan` 根据本地规范和配置生成计划 JSON，发送 **0 请求**；不会进行 DNS/连接探测、登录、凭据刷新、GET 或 PATCH。新增 stderr 摘要由 `operations` 统计，示意如下：

```text
[PLAN] Local-only dry run complete.
[PLAN] Requests sent: 0 (no GET, PATCH, login, DNS or connectivity probe).
[PLAN] Operations: 5
[PLAN] BOLA checks: 3
[PLAN] Mass Assignment checks: 2
[PLAN] Write-enabled operations in this plan: 0
[MODE] Read-only plan: no active PATCH testing is enabled.
```

同时存在允许清单与 `--allow-write-tests`，且计划条目的 `writes_enabled` 为 true 时，stderr 显示 `[CAUTION]`：计划本身仍发送 0 请求，但对应 PATCH 在真实扫描中会获得主动测试资格。必须继续人工核对专用可丢弃资源、独立 GET readback、`field_map`、一致性和恢复预期；计划不证明运行时条件满足。

无论允许清单是否为空、当前计划是否带写开关，下一步始终推荐不带 `--allow-write-tests` 的首次只读真实扫描：

```bash
granttrace scan --spec your-openapi.yaml --target https://authorized-test.example \
  --config config.local.json --export-json result.local.json
```

终端使用 `<AUTHORIZED_TARGET_URL>` 提醒人工填入已授权目标，不从配置猜测地址。真实扫描会发送读取请求；写模式仍是之后需要显式选择的独立决定。

### 输出与自动化兼容性

NEXT / NOTE / SAFETY / CAUTION / PLAN 引导、`validate` 警告以及 `plan` 的横幅均写入 **stderr**，因此 `granttrace plan` 的 **stdout** 为纯 JSON（也可加 `--quiet` 彻底隐藏横幅，或使用 `--export-json` 直接写入文件）。计划 JSON 含顶层 `read_authorization`（以及授权目标路径时的 `target_path_authorization`），每个操作含 `risk_class` 和 `authorization_source`。

| 结果 | 退出码 |
|---|---|
| 配置检查通过，含只有 warning 的情况 | `0` |
| 配置检查失败 | `2` |
| 计划生成成功 | `0` |
| CLI 用法无效或缺少必需选项 | `2` |
| `scan` 缺少 `--target` | `2` |

成功退出码只说明当前离线检查或计划生成完成。现有扫描自动化仍可组合 `--fail-on-error`、`--fail-on-vuln`、`--fail-on-suspicious`、`--min-coverage`，其含义不变。

引导只展示数量、状态、固定提示和文件路径，不展示 token、Cookie、API key、自定义认证值、资源 ID、payload 或原始 readback 对象。NEXT 命令用于显示，POSIX 使用 `shlex.join`；Windows 使用 **PowerShell 7** 的 `&` 调用运算符和单引号字面量，重复转义 ASCII 单引号及智能单引号，不使用 cmd.exe 格式。每条可复制命令末尾的 `# POSIX shell` / `# PowerShell 7` 是 shell 注释，标明对应终端。例如 Windows 输出：

```powershell
& 'granttrace' 'validate' '--spec' 'API specs/中文.yaml' '--config' 'config.local.json' # PowerShell 7
```

路径显示继续脱敏并转义控制字符，避免文件名伪造日志行。NEXT 命令遇到控制字符时用 `<PATH_WITH_CONTROL_CHARACTERS>` 替代该参数；路径包含被识别为凭据、需要脱敏的片段时，用 `<PATH_REQUIRING_MANUAL_INPUT>` 替代。占位路径和 `<AUTHORIZED_TARGET_URL>` 都需先按实际位置与授权范围手工补全；不能直接当作真实路径或目标执行。

## 对比两次扫描（granttrace diff）

```bash
granttrace diff baseline.json current.json --export-json comparison.json
```

离线读取两份由 `--export-json` 或 `granttrace demo` 生成的扫描报告（`report_schema_version` 2），不发送任何网络请求。确认漏洞按稳定的 Finding ID 对应，分为四类：

| 状态 | 含义 |
|---|---|
| `new` | 当前为 CONFIRMED；基线中同一检查、同一主体为 SECURE / PUBLIC / AUTHORIZED（基线确认无漏洞，当前确认有漏洞） |
| `persisting` | 两份报告都为 CONFIRMED |
| `resolved` | 基线为 CONFIRMED；当前同一检查、同一主体为 SECURE / PUBLIC / AUTHORIZED |
| `not_comparable` | 无法得出以上结论，附原因代码 |

**核心规则：** 只有在两份报告被证明针对同一目标、同一组测试身份，并且该操作的规范定义、策略和资源都没有变化时，才给出 `new`、`persisting` 或 `resolved`。证明不了的部分，要么由你用命令行参数逐项明确声明为假设，要么结论就是 `not_comparable`；每个假设只覆盖它所说的那一项。`resolved` 的含义是「在相同配置下不再复现」，不是「已证明修复」。

SKIPPED、INCONCLUSIVE、ERROR、SUSPICIOUS 或缺失的结果**永远不算已修复**。同一漏洞有多条记录时，只要有一条 CONFIRMED 就按 CONFIRMED 处理，只要有一条不是确定结论就不算已修复。判定还必须有实际发出的请求作支撑：记录中的 `requests_attempted` 至少为 1，这与扫描器自己计算确定覆盖率的规则相同。请求次数为 0、不是整数，或在 2.5.3 及以后版本的报告中缺失时，这条判定不能支持任何结论（原因代码 `baseline_unverified` / `current_unverified`），但 CONFIRMED 仍会列出。2.5.2 及更早的版本不记录请求次数，它们的报告中缺失该字段不受影响。请求 URL 等细节则可以缺失，例如字段策略（BOPLA）会把整份报告所有记录的 URL 都去掉。基线没有检查过的操作或检查上出现的确认漏洞是**首次发现**，不是已证明的回归，不计入 `new`；JSON 的 `summary.current_confirmed_not_comparable` 统计当前已确认、但没有可比基线证据的漏洞，以免它们被忽略。

Finding ID 形如 `gtf_` 加 16 位十六进制，由检查类型、操作模板（如 `GET /api/users/{id}`）和主体（BOPLA 的字段规则与身份、RBAC 的角色、Mass Assignment 的字段）计算，与目标地址、端口、时间、具体资源值和请求标识无关。ID 只用于对应，是否可比较另行判断。

### 让两次扫描可以被验证

在两次扫描中设置同一个比较密钥，并给 `identities` 里的 owner、visitor 和每个角色填写账号 `id`：

```bash
export GRANTTRACE_COMPARISON_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

密钥至少 32 个字符，不能是重复的简单模式，像密码一样保管，不要写进配置文件或报告。不合格的密钥会让扫描在发送任何请求前以退出码 `2` 结束，错误信息不回显密钥。

设置后，JSON 报告增加 `comparison_context`，里面只有带密钥的指纹（PBKDF2 派生密钥后的 HMAC-SHA256，截断为 16 位十六进制）和一个用来识别是否同一密钥的 `key_id`：

| 指纹 | 覆盖内容 |
|---|---|
| `target` | 协议、主机、端口、基础路径 |
| `identities` | 每个身份（含 anonymous 和角色）的 `id`、`role`、`parameters`、header 名称及非凭据的值、`auth_header_names`、角色的请求体 |
| `credentials` | 所有凭据合并计算的一个指纹（token、身份 header 的值、配置中含已知凭据的值） |
| `operations` | 每个操作在 OpenAPI 规范中的定义（参数、安全要求、请求体、安全方案）、`bola` / `bopla` / `readbacks` 策略与写允许清单、`parameter_values` |

`diff` 只比较指纹，不需要密钥。没有密钥的人无法用枚举短 ID、资源值或目标地址的方式反推它们；BOPLA 报告也不会因此写入目标地址。`key_id` 不泄露密钥，但能让人看出两份报告使用了同一个密钥。密钥强度由你保证：派生会让每次猜测的代价提高约 20 万倍，但仍然挡不住对弱口令的离线字典攻击，所以请使用随机生成的密钥。token、cookie 和 header 的值本身从不写入：身份指纹在计算前先遮盖凭据，所以轮换凭据不会被当成「换了身份」；凭据只进入合并的 `credentials` 指纹，它是所有凭据的单一摘要，不能用来单独验证对某一个凭据的猜测——除非猜测者同时持有比较密钥并知道其余所有凭据，所以比较密钥要和凭据一样保管。没有被识别为凭据的值（例如放在名称不像凭据的参数里）不会被遮盖，会和它所在的配置项一起计算指纹。

### 默认不可比较的情况与显式假设

| 情况 | 原因代码 | 处理 |
|---|---|---|
| 目标的协议、主机、**端口**或基础路径不同 | `target_changed` | 确认是同一套部署时加 `--assume-same-target` |
| 目标无法识别（例如 BOPLA 报告隐藏了目标且没有密钥） | `target_unknown` | 设置密钥，或加 `--assume-same-target` |
| 没有密钥、两次密钥不同、身份没有填 `id`，或凭据发生了变化 | `identities_unverified` | 设置密钥并填写 `id`；确认是同一批账号时加 `--assume-same-identities` |
| 没有密钥或两次密钥不同，规范、策略和资源参数无法核对 | `configuration_unverified` | 设置密钥；确认两次扫描使用同一份 OpenAPI 规范和相同的配置（`bola` / `bopla` / `readbacks`、写允许清单、`parameter_values`）时加 `--assume-same-configuration` |
| 身份的声明内容变化（`id`、`role`、参数、非凭据 header、角色增减） | `identities_changed` | 不可覆盖 |
| 可能是确认漏洞的结果记录无法解析 | `unreadable_results` | 不可覆盖 |

端口默认属于目标：同一主机的不同端口可能是不同的服务，只有省略的默认端口与显式写出的相同（`http://host` 等于 `http://host:80`）。本地服务每次重启使用新端口（例如 `granttrace demo`）时，需要 `--assume-same-target`。

凭据变化时，「轮换了同一账号的凭据」和「换成了另一个账号的凭据」从外部无法区分，所以默认不可比较；如果你只是轮换了凭据，用 `--assume-same-identities` 声明。

账号一致不代表配置一致：没有可核对的上下文时，`--assume-same-identities` 只说明账号相同，不说明 OpenAPI 规范和配置相同；规范里多一个带默认值的 header，或者 `parameter_values` 多设置一个 header，都可能让同一个漏洞在第二次扫描中表现为 SECURE，而证据中的请求路径完全一样。所以这种情况还需要单独的 `--assume-same-configuration`。2.7.1 及更早的报告没有 `comparison_context`，同样需要这两项声明（端口变化时再加 `--assume-same-target`）。

三个假设参数必须完整拼写，只解除各自对应的条件，不会覆盖任何已检测到的变化（包括证据中能看到的请求路径和判定依据的变化）。使用后会以 `same_target`、`same_identities`、`same_configuration` 记录在 `comparability.assumptions`，每一条依赖它的结论也带有 `assumptions` 字段，终端输出标注 `[assumed: ...]`，并且整次比较不会被标为完全可比。只在你确实知道时使用。

`comparability.notes` 还可能给出说明：`comparison_keys_differ`（两份报告的密钥不同，指纹未被采用）、`comparison_context_invalid`（上下文格式不合法、被截断或版本不受支持，未被采用）、`unreadable_results_ignored`（有无法解析、但不可能是确认漏洞的记录被忽略）、`read_authorization_missing`（旧报告或输入报告缺少 `read_authorization` 记录，无法从报告证据核对逐操作有效读授权）以及 `read_authorization_invalid`（`read_authorization` 结构不合法而未被采用）。

### 只影响单个操作的变化

| 原因代码 | 含义 |
|---|---|
| `spec_changed` | 该操作在 OpenAPI 规范中的定义或安全方案变化 |
| `policy_changed` | 该操作的 `bola`、`bopla`、`readbacks` 配置、写允许清单或有效读授权状态（`read_authorizations` / `--authorize-unverified-reads` 导致的放行或授权来源变化）变化，或证据显示判定依据（是否要求认证、是否公开、预期访问）不同 |
| `resources_changed` | 该操作的 `parameter_values` 变化，或证据中的请求路径、查询参数不同 |
| `scope_unknown` | 没有密钥时，报告缺少可用来确认范围的请求路径；或者脱敏后的请求路径（两侧都有脱敏标记、标记之间的文字不同）、超过证据上限被截断的查询参数无法说明是否为同一资源，此时有密钥也同样不可比较 |
| `context_incomplete` | `comparison_context` 缺少该操作的指纹；或者扫描给没有配置值的参数生成了每次扫描都不同的值（随机 UUID、当前日期或时间），两次请求无法证明相同。需要比较时，在 `parameter_values` 中固定这些参数的值 |

即使指纹一致，证据中的请求路径和判定依据仍会被比较。这些变化记录在 `comparability.operation_changes`，只影响该操作的结论。

### 针对单条结论的原因代码

| 原因代码 | 含义 |
|---|---|
| `baseline_unverified` / `current_unverified` | 一方的结果是 SKIPPED、INCONCLUSIVE、ERROR、SUSPICIOUS 或未知判定，或者确定判定没有实际发出的请求支撑 |
| `not_checked_in_baseline` | 该操作在基线中存在，但这项检查或这个主体当时没有结果 |
| `operation_not_in_baseline` | 该操作在基线中不存在，当前为首次发现 |
| `missing_in_current` / `operation_not_in_current` | 当前报告没有这项检查、这个主体或这个操作 |
| `subject_unknown` | 一条 CONFIRMED 记录读不出主体（字段、规则、身份或角色），无法与任何记录对应 |

### fully_comparable 的含义和不能证明的事

`comparability.fully_comparable` 只在以下条件全部成立时为 `true`：两份报告都有同一密钥的上下文；目标、身份声明和凭据指纹都未变化，且每个身份都有账号 `id`；没有任何操作的规范、策略或资源变化；两份报告由同一工具版本生成；所有结果记录都能解析；没有使用任何假设。

指纹相等说明**声明的配置没有变化**，不等于报告可信，也不等于漏洞已经消失。每次比较的 `comparability.not_verified` 都会列出工具无法验证的两点：

- `report_integrity`：报告没有签名。能修改报告文件的人可以改判定，也可以复制另一份报告的 `comparison_context`。`diff` 只保证格式不合法或被截断的上下文不会被采用。
- `server_side_test_data`：两次扫描之间，测试账号在服务端的数据和权限可能已经变化（例如 visitor 被移出了某个组织）。这种情况下不再复现不代表其他账号也不受影响。

覆盖率单独呈现，不改变漏洞状态：JSON 的 `coverage` 给出两份报告的覆盖率统计、`conclusive_lost`（基线有确定结论、当前没有的检查）和 `conclusive_gained`，覆盖率下降另行标记。

### 输入和输出

终端摘要，以及可选的 JSON（`comparison_schema_version` 1）。只包含 Finding ID、检查、操作模板、主体、判定和原因代码，不复制证据、响应、URL、凭据或报告中的说明文字；工具版本和生成时间只在格式合法时输出。JSON 文件只含 ASCII 字符，终端中来自报告的文字只输出可打印的 ASCII，其余转义，报告内容无法伪造终端输出。CI runner 会把日志中的工作流命令标记当作指令执行，因此终端输出中的 `##[` 写作 `##\u005b`，行首 `::` 的第一个冒号写作 `\u003a`；这是唯一的兼容性例外，只影响含有这些标记的文字，JSON 保持原值（见 [CI 安全回归门禁](ci-gate.zh-CN.md#github-actions)）。

不加门禁参数时，比较完成即返回退出码 `0`，与是否有新增或不可比较的漏洞无关。要让 CI 在新增漏洞、覆盖率下降或无法比较时阻断，使用 `--fail-on-new`、`--fail-on-coverage-decrease`、`--fail-on-not-comparable`（退出码 `1` 表示发现回归，`3` 表示无法核实），见 [CI 安全回归门禁](ci-gate.zh-CN.md)。以下情况为 `2`：输入不是合法 JSON、含重复的对象键、是 `plan` 生成的计划或 SARIF、schema 不是 2、超过 64 MiB，或 `--export-json` 指向输入文件（包括符号链接和硬链接）。两份接近 64 MiB 的报告大约需要 1 GB 内存。

## SARIF 2.1.0

完成审计后可同时输出 HTML、JSON 与 SARIF：

```bash
granttrace scan --spec openapi.json --config config.local.json --target https://authorized-test.example \
  --export-json result.local.json --export-sarif granttrace.sarif -o report.html
```

- 仅精确为 `CONFIRMED` 的检查结果进入 SARIF；SECURE、PUBLIC、AUTHORIZED、SKIPPED、SUSPICIOUS、INCONCLUSIVE、ERROR 不生成漏洞 result，也不改变原判定。
- 支持全部 5 条规则（覆盖 7 类检查）：`BOLA` 映射为 `GT-BOLA-001` / `CWE-639`，`MASS_ASSIGNMENT` 映射为 `GT-MASS-001` / `CWE-915`，`BROKEN_AUTH` 映射为 `GT-AUTH-001` / `CWE-306`，`BFLA` 与 `RBAC` 映射为 `GT-BFLA-001` / `CWE-285`，`BOPLA` 与 `BOPLA_EXPOSURE` 映射为 `GT-BOPLA-001` / `CWE-200`。所有确认漏洞的 SARIF level 均为 `error`，规则带 `helpUri`、`defaultConfiguration` 与 `properties["security-severity"]`，每条结果带不含敏感信息的稳定 `partialFingerprints["granttraceFindingKey/v1"]`。没有确认漏洞时仍生成合法的 `results=[]`。
- 始终使用现有脱敏能力清理已知凭据，与 `--include-sensitive-evidence` 无关。只保留固定规则信息、可安全表达的 API endpoint 和 HTTP(S) target origin；不复制原始响应、headers、请求 payload 或任意 evidence。无法证明安全的动态字段直接省略。
- 使用 `granttrace.models.parse_operation_key` 验证 canonical OpenAPI operation key，再用现有脱敏函数处理已知凭据。`GET /users/{id}`、`GET /sessions/{id}`、`POST /api/token/introspect`、`GET /api/credentials/{id}` 等合法路由均保留，不按路由名称猜测本机路径或凭据；query / fragment 等非法 operation key 不导出。
- 当前工作目录作为 artifact workspace。真实 OpenAPI spec 经路径解析后仍位于 workspace 内时，CONFIRMED result 增加 `locations[].physicalLocation.artifactLocation.uri`，例如 `openapi.yaml` 或 `specs/api.yaml`；URI 使用相对路径和必要的百分号编码，不添加虚假的 `startLine` / `startColumn`，也不把 API endpoint 当成源码文件。指向 workspace 外的符号链接同样不导出 location。
- 在 GitHub Actions 中从 checkout 的仓库根目录运行 GrantTrace，再用 `github/codeql-action/upload-sarif` 上传结果，spec 应是已提交到仓库的文件。[GitHub Code Scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) 可使用该 artifact location 关联真实 spec。workspace 外部、缺失或无法安全表示的 spec 省略 location，不泄漏绝对本机路径；该类结果仍保留在 SARIF 中，但无法展示为 GitHub Code Scanning alert。
- `plan`、`init` 与 `validate` 不能导出 SARIF；旧写法 `--dry-run --export-sarif` 返回退出码 2，不生成 SARIF，也不发送请求。
- SARIF 输出路径不得为空、纯空白或包含 NUL 等控制字符，以上情况在创建 auditor 或发送请求前返回退出码 2。路径也不得与 HTML / JSON 输出或 spec / config 输入重合。缺失的输出父目录沿用现有逻辑创建；写入失败返回退出码 2、不打印 traceback 或成功提示，已完成的 HTML / JSON 输出保留。

## cURL 复现模板

HTML 的确认漏洞卡片提供 **cURL 复现模板**（默认英文界面显示 **cURL Reproduction Template**，`--report-lang zh-CN` 显示中文），只用于明确授权的测试环境：

- 为能够安全表达的 `CONFIRMED` 漏洞生成，覆盖 `BOLA`（含只读查询 POST）、`BROKEN_AUTH`（无认证头匿名请求）、`BFLA`、`RBAC`、`BOPLA` / `BOPLA_EXPOSURE` 以及 `MASS_ASSIGNMENT`（`PATCH`）；普通端点结果行及其他 verdict 不添加按钮。模板使用实际测试 URL 和 canonical operation，不猜测资源 ID 或请求参数。
- 认证头来自对应低权限主体的有效 header 形状，全部转换为占位符：Visitor 类检查使用 `<VISITOR_TOKEN>`、`<VISITOR_X_API_KEY>`、`<VISITOR_COOKIE>` 等；`RBAC` 角色矩阵按实际角色名生成 `<ROLE_<NAME>_TOKEN>` 等占位符（缺少角色请求头元数据时直接省略模板，不误填 Visitor）；`BROKEN_AUTH` 不附带认证头。原凭据值不会传给报告层，`--include-sensitive-evidence` 也不能解除这个边界。
- PATCH 只使用重新脱敏的已确认注入字段和实际请求 Content-Type，保留 `application/merge-patch+json`。模板不复制 snapshot、rollback payload、恢复数据或响应；无法可靠表达的嵌套/数组字段、缺失或不安全元数据会省略模板。
- URL 凭据、query 值、fragment 和已知 secrets 按现有规则处理；部分值脱敏时会提示人工补全测试值。模板针对 POSIX shell，对参数使用 shell quoting，并关闭 cURL URL glob；不适合作为 PowerShell 命令直接粘贴。
- 命令以 escaped HTML 文本保存在 `<pre>`，按钮通过 `textContent` 读取。优先用浏览器 Clipboard API；在 `file://` 等不可用或失败场景尝试临时 textarea 复制。失败时显示“复制失败，请手动选择”，搜索/筛选继续工作；无 JavaScript 时仍可手动选择模板。
- 主动 PATCH 复现前应自行保存原状态并准备独立 readback、恢复与恢复验证；单条 cURL 模板不会自动执行 GrantTrace 的完整恢复流程。

## 报告隐私与 --include-sensitive-evidence

HTML 和 JSON 报告默认只保留最小化、已脱敏的证据：非 JSON 响应正文替换为摘要，URL 查询值替换为 `[REDACTED]`，敏感字段名和常见模式（邮箱、手机号、JWT、`Bearer` 与 `Basic` 取值、`password=` 赋值，紧挨中文等非 ASCII 文字时同样适用）脱敏，已知的秘密值全部删除。

`--include-sensitive-evidence`（仅 `scan`，默认关闭）为调查保留这些证据：完整响应正文（包括非 JSON 正文）、看起来敏感的字段、个人数据和 URL 查询值。

它不保留 GrantTrace 自己发送的凭据。无论是否开启该选项，HTML、JSON、SARIF 报告、控制台输出和 `granttrace diff` 的输出都会按下文所列的回显形式、在下方限制范围内去除：

- 每个身份和角色的 `token`（Bearer、Basic、Token 或其他方案，带或不带方案名；其他方案名后较短取值的情况见下方限制）；
- 认证头：名称看起来像凭据的头、`apiKey` `in: header` 安全方案声明的头、`auth_header_names` 列出的头，以及所有角色头；
- 会话 Cookie：`Cookie` 头及其中的每个 Cookie（较短取值的情况见下方限制），以及 `apiKey` `in: cookie` 参数；
- 名称表明是凭据的已配置参数和请求体取值（例如 `api_token`、`client_secret`、`password`），包括放在请求 URL 中发送的情况；
- 上述位置中通过 `${NAME}` 读取的环境变量取值。

服务器可能以其他形式回显凭据。URL 编码、表单编码（不论编码器转义哪些字符，十六进制数字为大写或小写，最多重复编码三次）、JSON 转义、base64 编码（标准或 URL 安全字母表，带或不带填充）的回显，百分号编码的 Cookie 解码后的取值（Express 的会话 Cookie 以 `s%3A...` 发送），HTTP Basic 凭据解码后的 `user:password` 及其中的密码，嵌套在 JSON 正文任意位置的取值（包括以 `\uXXXX` 或 `\/` 转义书写的情况），等于数字凭据的 JSON 数字，以及文本正文和 URL 中的凭据，都会替换为 `[REDACTED]`，响应的其余部分保留。每个响应记录的 SHA-256（`sha256`）以及代替被省略正文的摘要，都在这些取值替换之后计算；若 JSON 响应通过转义写出了这些取值，则对其脱敏后的规范化 JSON 形式计算摘要。因此报告中不包含凭据本身的摘要，也不包含以上述形式含有凭据的响应的摘要；不含这些取值的响应仍记录所收到字节的摘要。报告写入前，还会对每条结果、发现和角色矩阵条目再检查一次。

限制：

- base64 形式、HTTP Basic 凭据的组成部分，以及百分号编码的凭据解码后的取值，从 8 个字符起匹配；按配置原样出现的凭据不论长短都会匹配。
- `Cookie` 头中单个 Cookie 的取值从 8 个字符起单独匹配；名称表明是凭据的（如 `session`、`token`）从 4 个字符起。更短的取值通常是 `lang=en` 这类设置，只在完整的 `Cookie` 头中匹配；规范声明为凭据的 Cookie 不受此限制。
- `Bearer`、`Basic`、`Token` 以外的方案名（如 `ApiKey`、`DPoP`）之后的令牌取值，从 8 个字符起才会单独匹配；更短的取值只在与方案名一起出现时匹配。
- 报告自身的字段名和其中的操作名，只有不少于 8 个字符的取值才会改变它们，因此名为 `owner` 的测试账号不会改掉 Owner 证据的字段名。在操作的路径中，更短的取值只在构成完整路径段时替换。
- `\uXXXX` 和 `\/` 转义只在按 JSON 解析的正文中解码；未按 JSON 解析的文本（如 JavaScript 或 HTML 正文，或嵌套在 JSON 字符串中的 JSON）按原样匹配。
- 服务器变换过的凭据（哈希、加密、截断，或编码在更大的 base64 或压缩数据块中）无法识别。
- GrantTrace 无法识别为凭据的配置值（例如名为 `tenant` 或 `signature` 的查询参数）属于业务数据：默认脱敏，开启该选项时保留。
- 报告以进程默认的文件权限写入（例如 umask 为 `022` 时为 `0644`）。开启该选项时，请写入只有有权查看目标数据的人才能读取的目录，不要放入其他人可下载的 CI 制品，不再需要时及时删除。
- 3.0.0 之前的版本在开启该选项时写出的报告可能包含明文凭据，这些版本的默认报告也可能包含凭据编码或解码后的回显；两类报告都可能包含回显凭据的响应的摘要（见[变更日志](../CHANGELOG.md)）。请删除这类报告，或轮换其中包含的凭据。

## 结果解释

本次 JSON 报告 `report_schema_version` 为 2，新增 `AUTHORIZED` 状态及业务授权预期证据。处理状态枚举的外部程序需同时支持该值。

扫描的 JSON 报告（`--export-json`）与内置 `granttrace demo` 均包含顶层 `read_authorization`：列出每个读取操作的 `risk_class`（WRITE、READ、UNKNOWN）与 `authorization_source`，并在 `unverified_authorized` 中逐项列出未凭策略自身读取证据放行的操作（操作者授权、全局授权或规范元数据解除）及实际尝试的请求数；授权目标路径时另有 `target_path_authorization`。这些字段均为向后兼容的新增字段，`report_schema_version` 保持为 2；`granttrace diff` 会核对两份报告中的 `read_authorization`（缺失或无效时记入 `comparability.notes` 的 `read_authorization_missing` / `read_authorization_invalid`，操作级有效读授权变化时记为 `policy_changed`）。HTML 报告仅在存在此类操作时显示对应列表。

- `CONFIRMED`：证据满足确认条件。
- `SECURE`：本次读取检查得到可信拒绝，或全部配置写字段在强一致读回中均未持久化；不是整个系统安全的保证。
- `PUBLIC`：明确声明公开、不要求鉴权，且三种身份的完整 JSON 数据一致。
- `AUTHORIZED`：当前身份与所选资源按显式业务授权预期获得访问；结论只适用于本次配置组合。
- `SUSPICIOUS`：观察到异常，但不足以确认漏洞。
- `INCONCLUSIVE`：缺少有效资源、读回、凭证或其他必要证据。
- `SKIPPED`：当前模式未执行该检查。
- `ERROR`：网络、服务端、配置、回滚或程序错误。

“没有确认漏洞”不等于目标系统安全。报告中的尝试覆盖率、确定性覆盖率、错误和不确定项必须一起查看。

尝试覆盖率按至少尝试一次 HTTP 请求的不同 method/path 端点计数；请求前拦截与配置失败不计入，网络失败计入。确定性覆盖率仅计已尝试且得到 CONFIRMED、SECURE、PUBLIC 或 AUTHORIZED 的不同端点；两者均以全部规范端点为分母，恢复结果不扩大覆盖率。报告保留原有字段，并增加执行分类、请求尝试数和端点计数；[加固说明](authorization-audit-hardening.md) 记录兼容性与安全边界。

## 配置与迁移要点

以下要点自 v2.2 起陆续加入，适用于当前版本。

先用只读模式或本地计划核对范围：

```bash
granttrace plan --spec openapi.json --config config.json --export-json plan.json
```

- 显式 CLI `--write-endpoint` **替换**配置允许清单，可选择原清单之外的操作；配置清单不是 CLI 选择的上限，也不会与 CLI 选择合并。每个选定 PATCH 仍须有独立读回映射，并经人工核对和计划审阅；操作路径区分大小写。`plan` 退出码 0 只代表本地计划生成成功，不是扫描通过。
- CI 可同时使用 `--fail-on-error --fail-on-vuln --fail-on-suspicious --min-coverage 80`；阈值按期望检查范围设置。错误门槛优先返回 2，漏洞门槛返回 1。空规范、全部不支持的检查不能通过错误门槛。
- 身份比较基于最终发送的认证头，头名称忽略大小写；token 覆盖 Authorization。trace 头不算认证。自定义认证头需用 `auth_header_names: ["X-Session"]`，或在规范 header API Key 安全方案中声明。
- `consistency: "strong"` 是操作者对读回接口的约定，不是工具自动证明的属性；确认读回绕过缓存并反映已提交状态后才能设置。未设置时，未观察到修改归为 INCONCLUSIVE，不能为了通过 CI 随意声明。
- baseline_payload 只选择额外字段，其业务值取自写前读快照，不再发送生成器的示例值。无法快照的字段不会写入。
- 嵌套字段支持 `members[0].role`。工具发送和恢复完整的 members 容器；读回包装不一致时，可配置 `snapshot_path: "data"` 或 `snapshot_field_map: {"members": "data.team"}` 映射请求根字段。
- 恢复核验默认比较**完整读回文档**，会发现请求字段以外的派生权限变化。对已知无安全影响的时间戳可配置 `ignore_readback_paths: ["updatedAt"]`；禁止忽略任何实际写入字段/容器。不要忽略权限、派生权限或业务状态；无法恢复的变动会停写并要求人工处置。
- 公开接口需显式 `security: []`，或在 bola 策略中设置 expected_public: true；这不能覆盖规范已声明的鉴权要求。403 正文含业务数据、历史日志中的拒绝词、匿名公开投影之外的私有增量，均不被误当作安全。
- RFC 9457（RFC 7807）Problem Details 形式的 401/403（`application/problem+json`，connexion 默认如此，ASP.NET Core、Spring 可配置为如此）视为干净拒绝的条件：只含 `type`、`title`、`status`、`detail` 和追踪 ID；`status` 为 401 或 403；`type` 为 `about:blank` 或 HTTP RFC 状态码链接；`title`、`detail` 为拒绝语句。出现其他扩展成员、自定义 type URI 或说明性文字时仍按可疑处理；带 `instance` 的拒绝（如 Spring 默认附带请求路径）也按可疑处理，因为检查不知道请求路径，无法区分它指向本次请求的资源还是其他用户的资源。
- 默认不把任意 *_id 视为资源归属证据。仅在确认业务含义后配置 `{"bola": {"GET /records/{id}": {"resource_id_paths": ["data.id"]}}}`；支持 items[].id，已知请求回显/metadata/trace 路径始终排除。
- OpenAPI 3.1 schema $ref siblings 分别按来源解析、按约束交集处理；3.0/Swagger 结构性 siblings 明确拒绝，请改写为 allOf。缺失引用不再静默转成空 schema；自 3.0 起，路径项的 `$ref` 形成循环或没有指向对象时同样报错，不再被直接略过。
- readOnly 特权字段仍属于攻击候选，但普通基线不包含 readOnly。生成器递归验证样本，无法合成的复杂 schema 显式失败，不以非法样本证明安全。
- 默认省略非 JSON、损坏/截断的正文，仅保留摘要；URL 查询值、错误文本、camelCase 密钥、已知凭据也会清理。任意业务自由文本无法保证完全脱敏，报告仍是敏感资料。
- 本工具不是数据库事务：强制终止进程、并发业务修改、迟到异步任务、通知/邮件/审计日志，以及读回未暴露的状态无法通用撤销。必须使用专用、可丢弃且隔离的测试资源。

## 从 2.x 升级到 3.0

| 2.x | 3.0 |
|---|---|
| `granttrace --spec S --init-config C` | `granttrace init --spec S C` |
| `granttrace --spec S --config C --validate-config` | `granttrace validate --spec S --config C` |
| `granttrace --spec S --config C --dry-run` | `granttrace plan --spec S --config C` |
| `granttrace --spec S --config C --target URL` | `granttrace scan --spec S --config C --target URL` |
| 扫描不带 `--target` 时使用 `http://127.0.0.1:8080` | 必须提供 `--target`；缺少时以退出码 2 停止 |
| `import core.auditor`、`import api_sentinel` | `import granttrace`（`granttrace.GrantTraceAuditor`、`granttrace.ConfigValidator`、`granttrace.main`）；模块位于 `granttrace.*` |
| `python mock_server/server.py` | `python -m granttrace.mock_server`，规范与配置位于 `examples/mock-server/` |
| 凭据直接写在配置中 | 仍然支持；也可在 `identities` 下用 `${NAME}` 从环境变量读取 |
| 配置或规范中键重复时只有最后一个取值生效，其余被忽略 | 报错并给出行列号，不发送任何请求 |
| 没有 `openapi` 或 `swagger` 字段的规范文件按“没有接口”处理 | 报错，不发送任何请求 |
| Python 3.9 | Python 3.10 及以上 |

除扫描必须提供 `--target` 外，2.x 参数写法继续可用。完整列表见 [CHANGELOG](../CHANGELOG.md)。
