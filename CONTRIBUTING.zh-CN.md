# 参与 GrantTrace 贡献指南

[English](CONTRIBUTING.md) · [返回项目首页](README.zh-CN.md)

所有参与本项目的成员与贡献者均须遵守[贡献者行为准则](CODE_OF_CONDUCT.zh-CN.md)（英文版：[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)）。如发现 GrantTrace 自身的安全问题，请按 [SECURITY.zh-CN.md](SECURITY.zh-CN.md)（英文版：[SECURITY.md](SECURITY.md)）说明的方式私下报告，切勿提交公开 Issue。

全部代码都位于 `granttrace` 包内：`granttrace/cli.py` 是命令行入口，`granttrace/auditor.py` 是扫描引擎（类名沿用早期的 `APISentinelAuditor`，公开别名为 `granttrace.GrantTraceAuditor`），`granttrace/mock_server.py` 是测试使用的本机 mock 靶场（`python -m granttrace.mock_server`，对应的规范与配置位于 `examples/mock-server/`）。回归测试统一位于 `tests/` 目录。

## 开发环境准备

请使用 Python 3.10 或更高版本。从最新的 `main` 分支拉出工作分支，并安装开发依赖：

```bash
git switch -c your-change
python -m pip install -e ".[dev]" "setuptools>=77" wheel
```

在提交 Pull Request 之前，请完整运行回归测试套件、CI 执行的全部核验脚本以及 Ruff 静态检查：

```bash
python -m unittest discover -s tests
python scripts/verify_pr42_adversarial.py
python scripts/verify_pr43_integration.py
python scripts/verify_authorization_coverage.py
python scripts/verify_authorization_coverage.py --generic-http
python scripts/verify_business_scenarios.py
python scripts/verify_examples.py
python scripts/verify_ci_gate.py
python scripts/verify_install.py
python -m ruff check .
```

使用实际回归测试套件测量代码覆盖率：

```bash
python -m coverage erase
python -m coverage run -m unittest discover -s tests
python -m coverage report
python -m coverage xml
python -m coverage json
```

Mypy 类型检查是阻断式 CI 门禁，必须保持 0 错误；测试覆盖率不得低于 80%：

```bash
python -m mypy
```

## 提交准则

请保持每个 PR 聚焦单一主题：清晰说明所解决的问题、变更后的行为以及你实际运行过的核验命令。请严格保留现有的证据判定语义，以及写入白名单、独立读回核验与异常恢复等安全护栏。针对行为变更补充有实际约束力的回归测试，不要纯粹为了凑覆盖率数字而编写空洞测试。所有测试仅可使用仓库内置的本机回环 mock 靶场，或你明确获得测试授权的隔离环境。

严禁提交任何真实 Token、Cookie、API Key、账号凭据、生产环境数据或敏感身份信息；分享示例与报告前请先完成脱敏。安全漏洞请通过 GitHub 的 [Private Vulnerability Reporting](https://github.com/ysc070528/granttrace/security/advisories/new) 私下提交。

## 输出快照与不变量检查

仓库中有若干测试专门将 GrantTrace 的运行输出或核心方法源码与已提交的基线文件比对，因此任何改变扫描输出或核心安全方法的修改都会有意触发失败：

- `tests/test_output_snapshot.py` 通过 CLI 扫描内置 mock 靶场，在归一化运行时间和随机回环端口后，将 JSON 报告、HTML 报告和终端输出与 `tests/snapshots/` 比对。纯重构不得改变快照；若某次修改有意调整了输出格式或措辞，请重新生成快照并在 PR diff 中逐行审阅：

  ```bash
  GRANTTRACE_UPDATE_SNAPSHOTS=1 python -m pytest tests/test_output_snapshot.py
  ```

- `tests/test_committed_examples.py` 将 `examples/sample_report.html` 与 `examples/sample_result.json` 同全新运行的 `granttrace demo` 结果比对（校验版本号、判定结论、原因、漏洞条目与汇总统计）。当输出结构或版本号变更后，请重新生成示例报告，并同步更新 `examples/README.md` 与 `examples/README.zh-CN.md` 中的说明：

  ```bash
  python scripts/verify_examples.py --update-examples
  ```

- `tests/test_real_spec_snapshot.py` 锁定了 `tests/data/real_specs/` 下 8 份真实公开 OpenAPI 规范（crAPI、VAmPI、Petstore、GitHub、Stripe、NetBox、Azure Compute、Azure Storage）全部 GET 与 HEAD 操作的只读分类结果（`READ`、`UNKNOWN`、`WRITE`）。任何改变分类结果的规则调整都会令该测试失败，其中从 `WRITE` 变为 `READ` 或 `UNKNOWN` 的降级项会被优先列出。当分类迁移符合预期时，请更新快照并在 diff 中逐条审查所有变动操作：

  ```bash
  python scripts/update_real_spec_snapshot.py
  ```

- `scripts/verify_pr43_integration.py` 通过 `PR42_METHOD_SHA256` 锁定了 `granttrace/auditor.py` 中 7 个写入安全核心方法的源码哈希，改动其中任意一个都会阻断 CI。`tests/test_module_boundaries.py` 禁止生产代码跨模块访问以下划线开头的私有成员——如需跨模块复用辅助函数，请将其改为公开接口。

## 版本策略

GrantTrace 自 3.0.0 起遵循[语义化版本](https://semver.org/lang/zh-CN/)。公开接口包括：命令行（命令、选项、退出码）、配置格式、JSON 报告（`report_schema_version`）、比较结果 JSON（`comparison_schema_version`）、SARIF 输出，以及 `import granttrace` 导出的名称。

- **主版本**（4.0.0）：删除已有命令、选项或配置键，或改变其含义；曾通过校验的配置被拒绝；JSON 报告字段被删除或改变类型；退出码含义改变。
- **次版本**（3.1.0）：新增命令、选项、检查项、配置键或报告字段；检查变得更保守。
- **修订版本**（3.0.1）：不改变接口的缺陷修复。

安全修复是例外：让 GrantTrace 少发请求，或把错误的 `SECURE`、`CONFIRMED` 结果改为 `INCONCLUSIVE` 的修复，可以在次版本或修订版本中发布，变更日志会在 **Upgrade notes** 中写明需要调整的地方。内部模块（`granttrace/__init__.py` 未导出的部分）在任何版本中都可能变化。

## 分支命名规范

请使用表达变更性质的前缀加简短主题命名分支：

- `feat/<topic>`：新功能
- `fix/<topic>`：缺陷修复
- `docs/<topic>`：文档更新
- `refactor/<topic>`：代码重构
- `test/<topic>`：测试补充与调整
- `chore/<topic>`：工程与维护杂项
- `release/vX.Y.Z`：版本发布准备

示例：`fix/openapi-array-validation`、`docs/windows-installation`、`chore/release-metadata`。

请避免在新建分支名中使用与特定工具绑定的前缀。
