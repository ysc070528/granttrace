# 示例报告与靶场脚本

[English](README.md) · [返回项目首页](../README.zh-CN.md)

`sample_report.html` 与 `sample_result.json` 是内置演示命令 `granttrace demo` 单次运行生成的真实报告。该命令会在本机回环地址启动一个使用虚构数据的临时服务，对比 Owner、Visitor 与 Anonymous 三种身份的访问结果，并针对自身持有的数据执行 PATCH 检查，从而独立核验状态持久化与完整回滚。演示靶场有意预置了 1 处 BOLA 漏洞和 1 处批量赋值（Mass Assignment）漏洞。

可通过以下命令重新生成这两个文件：

```bash
python scripts/verify_examples.py --update-examples
```

该脚本会先验证针对内置 mock 靶场的只读与主动模式 JSON/YAML CLI 扫描，随后运行一次全新的 `granttrace demo` 并将生成的报告复制到本目录。若仓库中已提交的示例报告与最新 `granttrace demo` 输出不一致，`tests/test_committed_examples.py` 会直接报错拦截。

当前这两份示例报告由 3.0.0 内置 demo 生成，报告内声明版本号为 `3.0.0`；自 2.8.1 以来的变更详见 [CHANGELOG.md](../CHANGELOG.md)。生成时未设置 `GRANTTRACE_COMPARISON_KEY`，因此 JSON 报告中不含 `comparison_context`。演示检查项按完成先后顺序写入，不同运行间的排列顺序可能略有差异；JSON 中记录了生成的 UTC 时间，且回环端口由系统当次动态分配，因此目标地址并非固定端口。

预期的汇总指标如下：

- 共检查 5 个操作：3 项 BOLA 检查 + 2 项 Mass Assignment 检查
- 确认 2 处预置测试漏洞：`GET /api/users/{user_id}/profile` 的 BOLA，以及 `PATCH /api/users/{user_id}/settings` 中 `role` 字段的越权批量赋值
- 1 项 `PUBLIC`、2 项 `SECURE`；无 `SUSPICIOUS`、`INCONCLUSIVE`、`SKIPPED` 或 `ERROR`
- 确定性覆盖率 100%
- 共发送 21 个 HTTP 请求（仅含 GET 与 PATCH）；回滚已独立验证通过，演示数据库已完整恢复原状

如果通过普通 CLI 命令加 `--allow-write-tests` 去扫描同一个 mock 服务，结果会有所不同：由于 GrantTrace 无法直接观测外部目标的权威内部状态，它会在任何写入发生前停止 PATCH 检查，并将其标记为 `INCONCLUSIVE`（附带安全信号 `unverified_state_authority`）。该外部扫描仅确认 BOLA 漏洞，确定性覆盖率为 60%。

HTML 报告默认使用英文界面（可通过 `--report-lang zh-CN` 生成简体中文报告），在原始报文证据之前提供身份/资源对照摘要与字段/回滚摘要，附带修复建议、复测步骤、离线 `Content-Security-Policy` 以及纯离线可用的端点搜索与状态筛选器。JSON 报告遵循 `report_schema_version: 2`，包含顶层 `read_authorization` 只读授权摘要及用于显式允许共享访问的 `AUTHORIZED` 状态（本演示靶场未涉及）。完整测试范围见 [VERIFICATION.md](../VERIFICATION.md)。

上述数字仅描述内置演示靶场的表现，不代表对任何其他真实 API 的覆盖率、误报率或漏报率承诺。

## VAmPI 辅助脚本

`vampi/` 目录存放 [VAmPI 实测案例](../docs/case-studies/vampi.zh-CN.md)（英文版：[vampi.md](../docs/case-studies/vampi.md)）使用的辅助脚本：`run_vampi.py` 在 `127.0.0.1` 启动禁用 Flask 调试器的 VAmPI 实例，`prepare_config.py` 在其中创建两个测试账号及各自书籍，并自动填充由 `granttrace init` 生成的配置草稿。**请仅针对你在本机自行启动的 VAmPI 实例运行它们。**

## crAPI 辅助脚本

`crapi/` 目录存放 [crAPI 实测案例](../docs/case-studies/crapi.zh-CN.md)（英文版：[crapi.md](../docs/case-studies/crapi.md)）使用的辅助文件：`no-chatbot.compose.yml` 允许 crAPI 网关在不启动 LLM 聊天机器人的情况下运行，`prepare_config.py` 自动创建测试用户及关联业务对象并填充 `granttrace init` 生成的配置草稿。**请仅针对你在本机自行启动的 crAPI 实例运行它们。**

## GitHub Actions 工作流示例

[`github-actions/granttrace-security-gate.yml`](github-actions/granttrace-security-gate.yml) 是一份可直接参考的 Pull Request 安全门禁工作流示例：它在作业内部本机启动被测服务，分别扫描基线分支与当前 PR，使用 `granttrace diff` 在出现新增确认漏洞或确定性覆盖率下降时阻断合并。在将其接入你的项目前，请先阅读 [CI 安全回归门禁指南](../docs/ci-gate.zh-CN.md)（英文版：[ci-gate.md](../docs/ci-gate.md)）。

[`github-actions/granttrace-scan.yml`](github-actions/granttrace-scan.yml) 演示如何用 GrantTrace Action（`uses: ysc070528/granttrace@v3.0.0`）执行一次只读扫描：配置文件通过 `${OWNER_TOKEN}` 这类引用从仓库 Secrets 读取测试凭据，凭据本身不进入仓库。

## Mock 靶场

`mock-server/` 目录存放测试与验证脚本所扫描的本地 mock 靶场的 OpenAPI 规范与配置，说明见 [mock-server/README.md](mock-server/README.md)。

## 共享网关密钥示例（Shared gateway key）

`shared-gateway-key/` 目录提供了一套针对“应用级网关密钥 + 调用者独立 Bearer 令牌”双层架构的示例规范与配置：所有接口既要求统一的应用级 API 网关密钥（所有测试账号共用同一个值），又依靠各自的 Bearer 令牌区分真实调用身份。该共用请求头必须列在 `identity_isolation.shared_gateway_headers` 中，否则配置校验会作为凭据复用直接拒绝。启用后，报告会将该次扫描标记为 `"backend_identity_binding": "unverified"`——提醒审阅者 GrantTrace 校验的是规范与响应差异，无法替服务端证明其确实按内层令牌而非外层网关密钥识别用户。目录中的所有密钥均为占位符。
