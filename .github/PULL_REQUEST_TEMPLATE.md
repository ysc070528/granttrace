## 变更说明 / Summary

<!-- 简要说明本次解决的问题、变更后的行为及设计取舍 / Explain the problem, the resulting behavior, and key trade-offs. -->

## 本地验证 / Verification

<!-- 请勾选你实际运行过的检查（详见 CONTRIBUTING.zh-CN.md / CONTRIBUTING.md） -->

- [ ] `python -m pytest` / `python -m unittest discover -s tests`
- [ ] `python -m ruff check .`
- [ ] `python -m mypy`
- [ ] 相关验证脚本或快照检查 / Relevant `scripts/verify_*.py` or snapshot checks

## 安全与合规自检 / Safety checklist

- [ ] 未包含任何真实凭据、生产数据或敏感身份信息 / No real credentials, production data, or sensitive identity information included
- [ ] 未削弱只读安全策略、身份隔离或证据判定语义 / Read-only safety policy, identity isolation, and evidence invariants preserved
