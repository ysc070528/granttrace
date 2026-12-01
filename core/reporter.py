# -*- coding: utf-8 -*-
"""Offline HTML report generation with explicit coverage and error states."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from core import __version__
from core.bopla import confirmation_supported
from core.evidence import (
    PROPERTY_EVIDENCE_LOCK,
    sanitize_operation_id,
    sanitize_operation_key,
    sanitize_property_record,
    sanitize_url,
)
from core.reproduction import CurlTemplate


class SecurityReportGenerator:
    VERDICT_COLORS = {
        "CONFIRMED": "#dc2626",
        "SECURE": "#059669",
        "PUBLIC": "#0284c7",
        "AUTHORIZED": "#0e7490",
        "SUSPICIOUS": "#d97706",
        "INCONCLUSIVE": "#7c3aed",
        "SKIPPED": "#64748b",
        "ERROR": "#b91c1c",
    }
    VERDICT_LABELS = {
        "CONFIRMED": "确认漏洞", "SECURE": "所测检查通过", "PUBLIC": "允许公开访问",
        "AUTHORIZED": "按策略获准访问", "SUSPICIOUS": "可疑", "INCONCLUSIVE": "证据不足", "SKIPPED": "已跳过", "ERROR": "错误",
    }
    REASON_CATEGORY_LABELS = {
        "detector_unimplemented": "检测器尚未实现",
        "safety_policy": "安全策略阻止执行",
        "missing_resource_id": "缺少有效资源 ID",
        "missing_baseline": "缺少身份或访问基线",
        "not_applicable": "不适用当前检测类型",
        "invalid_input": "配置或请求参数无效",
        "insufficient_evidence": "已尝试请求但证据不足",
        "conclusive": "已完成有效检查并获得确定结论",
        "error": "检查错误",
    }

    @staticmethod
    def _escape(value: Any) -> str:
        return html.escape(str(value), quote=True)

    @classmethod
    def _json_pre(cls, value: Any) -> str:
        rendered = json.dumps(value, ensure_ascii=False, indent=2, default=str)
        return cls._escape(rendered)

    @classmethod
    def _execution_summary(cls, item: Dict[str, Any]) -> str:
        evidence = item.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}
        category = evidence.get("reason_category")
        label = cls.REASON_CATEGORY_LABELS.get(str(category), str(category)) if category else "未记录执行分类"
        attempts = evidence.get("requests_attempted")
        if isinstance(attempts, int) and not isinstance(attempts, bool) and attempts >= 0:
            if category == "insufficient_evidence" and attempts == 0:
                label = "证据不足，未尝试请求"
            return f"执行分类：{label} · 请求尝试：{attempts} 次。"
        return f"执行分类：{label} · 请求尝试：未记录；不能据此判断是否发送请求。"

    @classmethod
    def _summarize(cls, item: Dict[str, Any]) -> Dict[str, Any]:
        """Explain recorded evidence without inferring account IDs or response values.

        Finding records have no verdict field; their presence means CONFIRMED. A
        missing recovery flag is unknown, rather than a successful rollback.
        """
        evidence = item.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}
        verdict = str(item.get("verdict", "CONFIRMED")).upper()
        check = str(item.get("check", ""))
        target = evidence.get("target_url") or item.get("target_url")
        resource = sanitize_url(str(target)) if target else "具体请求目标未记录"
        cwe = item.get("cwe")
        if check == "BOPLA" or (cwe == "CWE-200" and str(item.get("type", "")).startswith("BOPLA")):
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            field = decision.get("field_path", "未记录字段路径")
            subject = decision.get("subject_identity", "未记录身份")
            summary = f"字段读取检查：{subject} 对 {field} 的许可；目标：{resource}。"
            if verdict == "CONFIRMED" and confirmation_supported(decision):
                verification = ("已确认字段级越权：明确禁止该身份读取的字段返回了相同的 Owner 私有值；"
                                "已核对有效 Owner 基线、完整私有值与同一资源绑定。")
            elif verdict == "CONFIRMED":
                verification = ("报告结论为确认漏洞；当前字段许可、资源绑定或私有值摘要不足，"
                                "字段名、成功响应或对象可读不能单独证明字段泄露。")
            elif verdict == "SECURE":
                verification = "本次所选字段、身份与资源的读取被干净拒绝；不能据此宣称整个对象或接口安全。"
            elif verdict == "AUTHORIZED":
                verification = "该身份按明确字段策略获准读取本次所选数据；不代表其他字段或身份也被授权。"
            else:
                verification = ("本次字段检查结论：" + cls.VERDICT_LABELS.get(verdict, verdict)
                                + "；不同值、缺失或脱敏不能单独证明字段或整个对象安全。")
            return {
                "summary": summary, "verification": verification,
                "remediation": "对象允许公开或共享时仍须逐字段校验读取权限；服务端仅返回该身份获准读取的属性。",
                "retest": [
                    "由业务方核定本次身份、资源和字段许可；对象级允许访问不替代字段级许可。",
                    "使用有效 Owner 基线与同资源锚点，以所选低权身份只读 GET 同一资源，核对完整响应和精确字段。",
                    "验证公开及合法共享字段仍获准读取；缺少可信私有值、响应无效或绑定不符时保持不确定。",
                ],
            }
        if check == "BOLA" or cwe == "CWE-639":
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            if target and isinstance(evidence.get("visitor_cross"), dict):
                summary = f"Visitor 身份访问配置为 Owner 的资源：{resource}。"
            else:
                summary = "检查目标：Visitor 能否访问配置为 Owner 的资源；具体请求对照未记录。"
            signal_labels = {
                "matching_resource_identifier": "双方响应的资源标识一致",
                "exact_business_value_match": "双方响应的业务值一致",
                "high_business_value_overlap": "双方响应存在较高的非公开业务值重合",
            }
            signals = decision.get("confirmation_signals")
            signals = signals if isinstance(signals, list) else []
            confirmations = [signal_labels[signal] for signal in signals
                             if isinstance(signal, str) and signal in signal_labels]
            if decision.get("owner_baseline_valid") is True and decision.get("matched_private_data_paths"):
                confirmations.append("Visitor 响应包含操作员明确指定为 Owner 私有的相同业务值")
            if verdict == "CONFIRMED" and confirmations:
                verification = "已确认对象级越权：" + "；".join(confirmations) + "。"
            elif verdict == "CONFIRMED":
                verification = "报告结论为确认漏洞；响应对照摘要不足，请复核下方证据。"
            elif verdict == "PUBLIC":
                verification = "本次结果为按配置允许公开访问，请核对该资源的公开范围。"
            elif verdict == "SECURE":
                verification = "本次对照显示未授权身份的访问被拒绝；结论仅限所测身份和资源。"
            elif verdict == "AUTHORIZED":
                verification = "当前 Visitor 按配置获准读取所选 Owner 资源；仅适用于本次配置的身份与资源组合。"
            else:
                verification = "本次结论：" + cls.VERDICT_LABELS.get(verdict, verdict) + "。"
            if decision.get("anonymous_authentication_violation") is True:
                verification += "记录显示 Anonymous 在要求认证的接口取得有效响应；匿名访问与对象级授权分别评估。"
                if (decision.get("anonymous_owner_value_match") is True
                        or decision.get("anonymous_owner_identifier_match") is True):
                    verification += "匿名响应与 Owner 响应存在相同业务值或可信资源标识。"
            missing_labels = {
                "owner_baseline": "有效 Owner 访问基线",
                "visitor_self_baseline": "有效 Visitor 自有资源基线",
                "distinct_visitor_self_resource": "与 Owner 不同的 Visitor 自有资源",
                "anonymous_denial_baseline": "有效匿名拒绝基线",
                "clean_anonymous_denial_body": "不含业务数据的匿名拒绝响应",
                "clean_visitor_denial_body": "不含业务数据的 Visitor 拒绝响应",
                "visitor_cross_response": "有效 Visitor 跨资源响应",
                "owner_resource_match": "响应与 Owner 资源相符的具体证据",
                "public_response_equivalence": "公开访问响应等价性证据",
                "configured_owner_private_data": "操作员明确指定且实际存在的 Owner 私有数据",
                "owner_private_data_match": "响应中的 Owner 私有值匹配",
                "explicit_privilege_boundary": "明确的操作所需角色与两个身份角色",
                "accepted_credential_baseline": "本批次中服务端已接受被测身份凭据的证据（如有效的自有资源基线）",
                "application_anonymous_denial": "可归因于应用而非网关的匿名拒绝",
            }
            missing = decision.get("missing_evidence")
            if verdict in {"SUSPICIOUS", "INCONCLUSIVE"} and isinstance(missing, list):
                labels = [missing_labels.get(code, code) for code in missing if isinstance(code, str)]
                if labels:
                    verification += "所缺证据：" + "；".join(labels) + "。"
            return {
                "summary": summary, "verification": verification,
                "remediation": "服务端按当前登录身份校验资源归属、团队共享和管理员权限；未获授权时拒绝返回资源数据。",
                "retest": [
                    "在测试环境准备 Owner、Visitor 两个独立账户和各自的有效资源；先明确各身份按业务策略应被允许还是拒绝。",
                    "分别用 Owner、Visitor 和 Anonymous 读取 Owner 的同一资源，核对允许与拒绝结果及响应数据。凭据从本地安全配置加载。",
                    "同时验证 Visitor 可访问自身资源，以及合法团队共享、管理员访问按策略成功；重新扫描并比较结论。",
                ],
            }
        if check in {"MASS_ASSIGNMENT", "ROLLBACK"} or cwe == "CWE-915":
            field = evidence.get("field")
            read_field = evidence.get("readback_field")
            tested_fields = evidence.get("tested_fields")
            if not field and isinstance(tested_fields, list):
                field = ", ".join(name for name in tested_fields if isinstance(name, str))
            if field:
                summary = f"写入检查：Visitor 提交字段 {field}；测试资源：{resource}。"
                if read_field and read_field != field:
                    summary += f"独立读回字段：{read_field}。"
            else:
                summary = "写入检查：核对配置字段是否被持久保存；具体变更字段未记录。"
            after = evidence.get("after")
            readback_recorded = isinstance(after, dict) and isinstance(after.get("status"), int) and 200 <= after["status"] < 300
            authority_recorded = str(evidence.get("verification_scope", "")).startswith("Authoritatively checked")
            if verdict == "CONFIRMED" and field and readback_recorded and authority_recorded:
                verification = "记录显示独立读回确认该字段的测试值已持久保存，并与独立权威状态核对。"
            elif verdict == "CONFIRMED" and field and readback_recorded:
                verification = "独立读回确认需要权威状态证据；当前摘要只有成功响应，不能单独证明持久变化。"
            elif verdict == "CONFIRMED":
                verification = "报告结论为字段持久变化；当前记录的独立读回摘要不足，请复核下方证据。"
            elif verdict == "SECURE":
                verification = "记录结论为所测字段未出现持久变化；需核对权威状态证据，普通 GET 和一致性声明不能单独支持该结论。"
            else:
                verification = "本次结论：" + cls.VERDICT_LABELS.get(verdict, verdict) + "。"
            rollback = evidence.get("rollback_verified")
            if rollback is True:
                verification += ("记录显示原状态已通过读回核验，并与独立权威状态核对。" if authority_recorded else
                                 "记录称原状态已通过读回核验；该声明仍需独立权威状态证据支持，普通 GET 或恢复请求 ACK 不构成证明。")
                if evidence.get("ignored_readback_paths"):
                    verification += "核验范围不含配置中忽略的易变字段。"
            elif rollback is False:
                verification += "恢复未通过核验；暂停写入测试，先人工核对并恢复该测试资源。"
            else:
                verification += "记录未提供恢复核验结果，不能据此认为原状态已恢复。"
            untested = evidence.get("untested_fields")
            if isinstance(untested, list) and untested:
                verification += f"另有 {len(untested)} 个配置字段未执行。"
            return {
                "summary": summary, "verification": verification,
                "remediation": "为当前身份明确允许更新的字段；在服务端拒绝或忽略权限、角色等未授权字段，并按业务策略校验更新权限。",
                "retest": [
                    "仅在自己持有且可丢弃的内部测试资源上复验；先确认独立权威状态观察能力、完整原状态和恢复路径可用。普通外部 API 的 PATCH / PUT 保持阻断。",
                    "核对该字段的测试值、完整快照和独立权威实际状态；PUT 必须使用完整替换文档，不能复制局部字段作为 PUT 请求。",
                    "恢复原状态并核对独立权威实际状态；若结果不一致或无法核验，保留 rollback_verified=false 并暂停后续写入测试。",
                ],
            }
        if check == "BROKEN_AUTH" or cwe == "CWE-306":
            summary = f"匿名访问检查：核对 Anonymous 响应与配置的认证要求；目标：{resource}。"
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            if (verdict == "CONFIRMED" and decision.get("owner_baseline_valid") is True
                    and decision.get("requires_auth") is True and decision.get("matched_private_data_paths")):
                verification = "匿名有效响应包含操作员明确指定为 Owner 私有的相同业务值；已核对有效 Owner 基线与接口认证要求。"
            elif verdict == "CONFIRMED":
                verification = "报告结论为确认漏洞；当前私有数据与认证边界摘要不足，HTTP 200 或合法 JSON 不能单独证明未授权敏感数据暴露。"
            elif verdict == "SECURE":
                verification = "匿名访问被干净拒绝，响应不含业务数据；状态码见证据。"
            else:
                verification = "本次结论：" + cls.VERDICT_LABELS.get(verdict, verdict) + "。"
            return {
                "summary": summary, "verification": verification,
                "remediation": "在 API 网关或服务端中间件中强制校验认证凭据（Token/Session）；未携带凭据的请求应立即返回 HTTP 401 Unauthorized，禁止返回受保护的业务数据。",
                "retest": [
                    "在测试环境中不携带任何 Authorization 请求头或 Cookie，直接向该端点发送请求。",
                    "验证服务端返回 HTTP 401 或 403，且响应正文中不包含任何敏感业务数据或资源信息。",
                ],
            }
        if check == "BFLA" or cwe == "CWE-285":
            summary = f"功能级权限检查：核对 Visitor 角色、操作所需角色与受保护数据；目标：{resource}。"
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            roles = decision.get("role_policy")
            roles = roles if isinstance(roles, dict) else {}
            if (verdict == "CONFIRMED" and roles.get("required_role")
                    and roles.get("owner_role") == roles["required_role"]
                    and roles.get("visitor_role") and roles["visitor_role"] != roles["required_role"]
                    and decision.get("owner_baseline_valid") is True
                    and decision.get("anonymous_denial_body_clean") is True
                    and decision.get("matched_private_data_paths")):
                verification = "记录显示 Visitor 不具备配置所需角色，却取得特权 Owner 的指定私有值；已核对角色边界、Owner 基线与匿名无数据拒绝。"
            elif verdict == "CONFIRMED":
                verification = "报告结论为确认漏洞；当前角色边界与受保护数据摘要不足，管理路径关键词或成功响应不能单独证明垂直越权。"
            elif verdict == "SECURE":
                verification = "Visitor 访问被干净拒绝，响应不含业务数据；角色边界与状态码见证据。"
            else:
                verification = "本次结论：" + cls.VERDICT_LABELS.get(verdict, verdict) + "。"
            return {
                "summary": summary, "verification": verification,
                "remediation": "在服务端业务层或网关中按实际业务角色实施访问控制（RBAC/ABAC）；仅允许具备操作所需角色或相应权限的身份访问，拒绝未获授权的用户。",
                "retest": [
                    "先明确该操作所需角色及 Owner、Visitor 实际角色；Owner 身份本身不表示管理员。",
                    "核对具有所需角色的 Owner 能访问指定受保护数据，匿名被拒绝且正文不含这些数据。",
                    "用不具备所需角色的 Visitor 读取同一目标，核对拒绝及数据隔离；另验证具有所需角色的 Visitor 按策略可访问。",
                ],
            }
        return {
            "summary": "本项检查：" + str(item.get("check") or item.get("type") or "未记录检查类型") + "。",
            "verification": "本次结论：" + cls.VERDICT_LABELS.get(verdict, verdict) + "；身份、字段和恢复信息以已有证据为准。",
            "remediation": "结合接口业务策略核对已有证据；先排除配置或请求错误，再修复所确认的问题。",
            "retest": ["在测试环境使用有效身份和资源重复该检查，核对预期允许与拒绝结果；涉及写入时保存并核验原状态。"],
        }

    @classmethod
    def _guidance_html(cls, explanation: Dict[str, Any]) -> str:
        return (
            "<div class='guidance'><p><strong>修复方向：</strong>" + cls._escape(explanation["remediation"]) + "</p>"
            "<strong>安全复验步骤</strong><ol>" + "".join(
                "<li>" + cls._escape(step) + "</li>" for step in explanation["retest"]
            ) + "</ol></div>"
        )

    @classmethod
    def _curl_html(cls, template: CurlTemplate) -> str:
        return (
            "<section class='reproduction' aria-label='cURL 复现模板'>"
            "<p><strong>cURL 复现模板（请填入授权测试凭据）</strong></p>"
            "<button type='button' data-copy-curl aria-live='polite'>复制 cURL</button>"
            "<pre class='curl-template'>" + cls._escape(template.command) + "</pre>"
            "<p class='meta'>POSIX shell cURL template · 仅用于明确授权的测试环境。</p>"
            "<p class='meta'>" + cls._escape(template.note) + "</p></section>"
        )

    @staticmethod
    def _property_safe(record: Dict[str, Any], secrets: Tuple[str, ...]) -> Dict[str, Any]:
        """A property-safe record whose operation template and operationId use the operation-key rules."""
        safe = sanitize_property_record(record, secrets, omit_responses=True)
        if isinstance(record.get("endpoint"), str):
            safe["endpoint"] = sanitize_operation_key(record["endpoint"], secrets)
        if "operation_id" in record:
            safe["operation_id"] = sanitize_operation_id(record["operation_id"], secrets)
        return safe

    @classmethod
    def generate(
        cls,
        stats: Dict[str, Any],
        findings: List[Dict[str, Any]],
        target_url: str,
        output_path: str = "granttrace_report.html",
        results: Optional[List[Dict[str, Any]]] = None,
        reproduction_templates: Optional[Mapping[int, CurlTemplate]] = None,
        secret_values: Iterable[str] = (),
        rbac_matrix: Optional[Dict[str, Any]] = None,
        read_authorization: Optional[Mapping[str, Any]] = None,
        isolation_notice: Optional[Mapping[str, Any]] = None,
    ) -> None:
        with PROPERTY_EVIDENCE_LOCK:
            stats = dict(stats)
            results = list(results or [])
            findings = list(findings)
            secrets = tuple(secret_values)
            pending = any(isinstance(item.get("evidence"), Mapping)
                          and item["evidence"].get("property_privacy_pending") for item in [*results, *findings])
            if any(item.get("check") == "BOPLA" or (isinstance(item.get("evidence"), Mapping)
                   and item["evidence"].get("property_privacy_pending"))
                   for item in [*results, *findings]):
                # Pending observations must be safe before a late Owner baseline
                # can identify their private values. Snapshot atomically with
                # history redaction, and never serialize recoverable body hashes.
                results = [cls._property_safe(item, secrets) for item in results]
                findings = [cls._property_safe(item, secrets) for item in findings]
            if pending:
                # A caller can retain a template built before a later private
                # reference was observed. Do not reintroduce its concrete URL.
                reproduction_templates = {}
        target_url = sanitize_url("[BOPLA TARGET OMITTED]" if pending else target_url, secret_values=secrets)
        generated_at = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")

        cards_html = cls._summary_cards_html(stats, findings)
        accounting_html = cls._accounting_html(stats, results)
        warning_html = cls._isolation_notice_html(isolation_notice) + cls._scope_warnings_html(stats)
        results_html = cls._results_html(results)
        findings_html = cls._findings_html(findings, reproduction_templates)
        rbac_html = cls._rbac_matrix_html(rbac_matrix) + cls._read_authorization_html(read_authorization)
        document = cls._render_document(
            target_url=target_url, generated_at=generated_at, results=results, findings=findings,
            cards_html=cards_html, accounting_html=accounting_html, warning_html=warning_html,
            results_html=results_html, findings_html=findings_html, rbac_html=rbac_html,
        )
        with open(output_path, "w", encoding="utf-8", newline="") as handle:
            handle.write(document)

    @classmethod
    def _summary_cards_html(cls, stats: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
        """Headline counts and coverage percentages."""
        cards = [
            ("规范端点", stats.get("total_endpoints", 0), "#0f172a"),
            ("确认漏洞", stats.get("confirmed", len(findings)), "#dc2626"),
            ("扫描错误", stats.get("error_count", 0), "#b91c1c"),
            ("结论不确定", stats.get("inconclusive_count", 0), "#7c3aed"),
            ("尝试覆盖率", f"{stats.get('coverage_pct', 0.0):.1f}%", "#0284c7"),
            ("确定性覆盖率", f"{stats.get('conclusive_coverage_pct', 0.0):.1f}%", "#059669"),
        ]
        cards_html = "".join(
            f"""
            <div class="card">
              <div class="label">{cls._escape(label)}</div>
              <div class="value" style="color:{color}">{cls._escape(value)}</div>
            </div>
            """
            for label, value, color in cards
        )
        return cards_html

    @classmethod
    def _accounting_html(cls, stats: Dict[str, Any], results: List[Dict[str, Any]]) -> str:
        """How endpoints, checks and coverage are counted, with the recorded totals."""
        accounting = (
            "端点按 HTTP 方法与规范路径的组合计数；结果记录数可以多于端点数。"
            "尝试覆盖率按至少尝试一次 HTTP 请求的端点计算，包含网络失败；"
            "请求前的安全拦截、配置或参数失败不算请求尝试。"
            "确定性覆盖率要求端点上每种已选主检查均有 CONFIRMED、SECURE、PUBLIC 或 AUTHORIZED 结论，"
            "SUSPICIOUS 与 INCONCLUSIVE 不计入。两种覆盖率均以全部规范端点为分母，"
            "确认漏洞数量不代表检测成功率。"
        )
        attempted_endpoints = stats.get("attempted_endpoints")
        conclusive_endpoints = stats.get("conclusive_endpoints")
        if all(isinstance(value, int) and not isinstance(value, bool) and value >= 0
               for value in (attempted_endpoints, conclusive_endpoints)):
            accounting += (
                f"本次尝试端点 {attempted_endpoints}/{stats.get('total_endpoints', 0)}，"
                f"确定性端点 {conclusive_endpoints}/{stats.get('total_endpoints', 0)}。"
            )
        else:
            accounting = (
                "此报告未记录端点级请求计数；覆盖率沿用已有统计，"
                "不能从结果状态推断实际请求数量或重建覆盖率。"
            ) + accounting
        check_counts = (
            f"检查结果记录 {stats.get('total_checks', len(results))} 条"
            f"（包含单独记录的恢复核验结果）；"
            f"已尝试的主检查 {stats.get('audited_count', '未记录')} 条，"
            f"确定性主检查 {stats.get('conclusive_count', '未记录')} 条。"
        )
        verdict_counts = " · ".join(
            f"{verdict}: {stats.get(key, '未记录')}"
            for verdict, key in (
                ("CONFIRMED", "confirmed"), ("SECURE", "secure_endpoints"),
                ("PUBLIC", "public_endpoints"), ("AUTHORIZED", "authorized_endpoints"),
                ("SUSPICIOUS", "suspicious_count"), ("INCONCLUSIVE", "inconclusive_count"),
                ("SKIPPED", "skipped_count"), ("ERROR", "error_count"),
            )
        )
        accounting_html = (
            "<p class='meta' id='coverage-definition'>" + cls._escape(accounting) + "</p>"
            "<p class='meta'>" + cls._escape(check_counts) + "</p>"
            "<p class='meta' id='verdict-counts'>" + cls._escape(verdict_counts) + "</p>"
        )

        if any(item.get("check") == "BOPLA" for item in results):
            field_counts = (
                f"BOPLA 字段 {stats.get('bopla_fields_checked', '未记录')} 个；"
                f"字段身份检查 {stats.get('bopla_field_checks', '未记录')} 条；"
                f"确认泄露字段 {stats.get('bopla_fields_confirmed', '未记录')} 个；"
                f"不确定 {stats.get('bopla_inconclusive_count', '未记录')} 条；"
                f"跳过 {stats.get('bopla_skipped_count', '未记录')} 条。"
                f"已收到响应的实际发送 HTTP 请求 {stats.get('http_requests_sent', '未记录')} 次；"
                f"去重确认漏洞 {stats.get('unique_confirmed_vulnerabilities', '未记录')} 个。"
                "连接失败或超时不能证明请求未到达服务端；已收到响应数是可证实的发送下界，"
                "传输尝试次数另按请求尝试统计。"
                "同一资源和未授权身份的多字段、多标签共享观察不作为独立漏洞重复计数。"
                "字段缺失或不同值不表示整个对象安全。"
            )
            accounting_html += "<p class='meta' id='bopla-field-counts'>" + cls._escape(field_counts) + "</p>"
        return accounting_html

    @classmethod
    def _isolation_notice_html(cls, notice: Optional[Mapping[str, Any]]) -> str:
        """Notice for shared gateway headers authorized by configuration: the backend binding is unverified.

        Receives header names only (the report's identity_isolation entry), never identity material.
        """
        if not notice:
            return ""
        configured = ", ".join(str(name) for name in notice.get("shared_gateway_headers", []))
        in_scan = ", ".join(str(name) for name in notice.get("shared_in_scan", [])) or "无"
        return (
            "<div class='notice' id='identity-isolation-notice'><strong>身份隔离提示：共享网关请求头已获配置授权，"
            "但后端身份绑定未验证</strong><ul>"
            f"<li>{cls._escape('identity_isolation.shared_gateway_headers 授权共享：' + configured)}</li>"
            f"<li>{cls._escape('本次扫描中由多个身份以相同值发送：' + in_scan)}</li>"
            "<li>规范要求这些请求头与每个身份自己的凭据同时出现；GrantTrace 不验证服务端是否按该独立凭据识别调用者。"
            "CONFIRMED 或 SUSPICIOUS 结论可能来自服务端把多个身份当成同一调用者，需人工确认。"
            "Owner 发送这些请求头而 Anonymous 未以相同值发送时，网关可能因缺少请求头拒绝 Anonymous，"
            "因此这些操作上的 BROKEN_AUTH 和 Anonymous 的 BOPLA 字段规则记为 INCONCLUSIVE，不记为 SECURE。"
            "其他 SECURE 结论要求发送相同共享请求头的身份得到不同的授权结果，"
            "仅按共享请求头识别调用者的服务端不会产生这种结果。</li>"
            "</ul></div>"
        )

    @classmethod
    def _scope_warnings_html(cls, stats: Dict[str, Any]) -> str:
        """Notices that keep errors, gaps and suspicious results from reading as a pass."""
        warnings: List[str] = []
        if stats.get("error_count", 0):
            warnings.append("扫描中存在错误；不能把未完成的检查解释为安全。")
        if stats.get("inconclusive_count", 0):
            warnings.append("部分检查证据不足，需要补充有效资源、身份或读回配置。")
        if stats.get("skipped_count", 0):
            warnings.append("部分检查被跳过；请按每条记录的执行分类和原因核对未覆盖范围。")
        if stats.get("suspicious_count", 0):
            warnings.append("存在可疑结果，尚未确认或排除风险，需要人工复核。")
        if not stats.get("conclusive_count", 0):
            warnings.append("本次没有形成任何确定性检查结论，不能视为安全通过。")
        warning_html = ""
        if warnings:
            warning_html = "<div class='notice'><strong>范围提示</strong><ul>" + "".join(
                f"<li>{cls._escape(item)}</li>" for item in warnings
            ) + "</ul></div>"
        return warning_html

    @classmethod
    def _results_html(cls, results: List[Dict[str, Any]]) -> str:
        """One table row per check result."""
        result_rows = []
        for item in results:
            verdict = str(item.get("verdict", "INCONCLUSIVE")).upper()
            color = cls.VERDICT_COLORS.get(verdict, "#64748b")
            explanation = cls._summarize({**item, "verdict": verdict})
            result_rows.append(
                f"<tr data-audit-item='result' data-verdict='{cls._escape(verdict)}' "
                f"data-endpoint='{cls._escape(item.get('endpoint', ''))}'>"
                f"<td><span class='pill' style='background:{color}' title='{cls._escape(cls.VERDICT_LABELS.get(verdict, verdict))}'>{cls._escape(verdict)}</span></td>"
                f"<td>{cls._escape(item.get('check', ''))}</td>"
                f"<td><code>{cls._escape(item.get('endpoint', ''))}</code></td>"
                f"<td><p class='result-summary'>{cls._escape(explanation['summary'])}</p>"
                f"<p class='result-summary'>{cls._escape(explanation['verification'])}</p>"
                f"<p class='meta'>{cls._escape(cls._execution_summary(item))}</p>"
                f"<p class='meta'>依据：{cls._escape(item.get('reason', ''))}</p>"
                "<details><summary>修复方向、复验步骤和证据</summary>"
                f"{cls._guidance_html(explanation)}"
                f"<pre>{cls._json_pre(item.get('evidence', {}))}</pre></details></td>"
                "</tr>"
            )
        results_html = "".join(result_rows) or (
            "<tr><td colspan='4'>没有端点级结果；本报告不能用于安全结论。</td></tr>"
        )
        return results_html

    @classmethod
    def _findings_html(
        cls, findings: List[Dict[str, Any]], reproduction_templates: Optional[Mapping[int, CurlTemplate]],
    ) -> str:
        """One article per confirmed finding, with its cURL template when one applies."""
        finding_html_parts: List[str] = []
        for index, finding in enumerate(findings, 1):
            severity = str(finding.get("severity", "High"))
            evidence = finding.get("evidence", {})
            explanation = cls._summarize({**finding, "verdict": "CONFIRMED"})
            template = (reproduction_templates or {}).get(index - 1)
            curl_html = (
                cls._curl_html(template)
                if template is not None and finding.get("verdict", "CONFIRMED") == "CONFIRMED"
                and finding.get("cwe") in {"CWE-639", "CWE-915", "CWE-306", "CWE-285", "CWE-200"} else ""
            )
            finding_html_parts.append(
                f"""
                <article class="finding" data-audit-item="finding" data-verdict="CONFIRMED"
                         data-endpoint="{cls._escape(finding.get('endpoint', ''))}">
                  <div class="finding-head">
                    <div>
                      <span class="index">#{index} · {cls._escape(finding.get('cwe', 'CWE-Unknown'))}</span>
                      <h3>{cls._escape(finding.get('type', 'Finding'))}</h3>
                      <code>{cls._escape(finding.get('endpoint', ''))}</code>
                    </div>
                    <span class="severity">{cls._escape(severity)}</span>
                  </div>
                  <p>{cls._escape(explanation['summary'])}</p>
                  <p class="verification">{cls._escape(explanation['verification'])}</p>
                  <p class="meta">依据：{cls._escape(finding.get('details', ''))}</p>
                  {cls._guidance_html(explanation)}
                  {curl_html}
                  <details>
                    <summary>查看已最小化的证据</summary>
                    <pre>{cls._json_pre(evidence)}</pre>
                  </details>
                </article>
                """
            )
        findings_html = "".join(finding_html_parts)
        if not findings_html:
            findings_html = (
                "<div class='empty'>本次没有确认漏洞。请结合覆盖率、错误和不确定项判断结果。</div>"
            )
        return findings_html

    # Matrix cells describe the observed response; VIOLATION is shown only for a
    # CONFIRMED decision, so the table never claims more than the results do.
    _RBAC_COLORS = {
        "VIOLATION": "#dc2626", "ALLOWED": "#16a34a", "DENIED": "#475569", "UNPROVEN": "#d97706",
        "EMPTY": "#64748b", "UNREADABLE": "#64748b", "ERROR": "#991b1b",
    }

    @classmethod
    def _read_authorization_html(cls, record: Optional[Mapping[str, Any]]) -> str:
        """The read operations sent without the policy's own read evidence (RC-3); empty when there are none."""
        items = list((record or {}).get("unverified_authorized") or [])
        if not items:
            return ""
        rows = "".join(
            f"<tr><td><code>{cls._escape(item.get('endpoint', ''))}</code></td>"
            f"<td>{cls._escape(item.get('authorization_source', ''))}</td>"
            f"<td>{cls._escape(item.get('requests_attempted', 0))}</td></tr>" for item in items)
        return f"""
  <h2 id="read-authorization">未经读证据确认而获授权的读操作</h2>
  <p class="meta">下列读操作没有策略自身的一致读证据，经操作者授权（operator_authorization / operator_blanket）或规范元数据
  （specification_metadata_clearance，不可信的语义证据，不是无副作用的证明）放行。请确认它们确实只读。</p>
  <div style="overflow:auto" role="region" aria-label="获授权的读操作" tabindex="0"><table>
    <thead><tr><th>操作</th><th>authorization_source</th><th>已尝试请求</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>"""

    @classmethod
    def _rbac_matrix_html(cls, rbac_matrix: Optional[Dict[str, Any]]) -> str:
        if not rbac_matrix or not isinstance(rbac_matrix, dict):
            return ""
        all_roles: List[str] = []
        for ep_data in rbac_matrix.values():
            for r_name in (ep_data.get("roles", {}) if isinstance(ep_data, dict) else {}):
                if r_name not in all_roles:
                    all_roles.append(r_name)
        if not all_roles:
            return ""
        role_headers = "".join(f"<th>{cls._escape(str(r).upper())}</th>" for r in all_roles)
        rows = []
        for ep_key, ep_data in sorted(rbac_matrix.items()):
            cells = []
            for r_name in all_roles:
                r_info = ep_data.get("roles", {}).get(r_name)
                if not isinstance(r_info, dict):
                    cells.append("<td>–</td>")
                    continue
                access = str(r_info.get("access", "N/A"))
                color = cls._RBAC_COLORS.get(access, "#475569")
                badge = f'<span class="pill" style="background:{color}">{cls._escape(access)}</span>'
                status = r_info.get("status")
                if status:
                    badge += f" <small>(HTTP {cls._escape(str(status))})</small>"
                verdict = r_info.get("verdict")
                if r_info.get("baseline"):
                    badge += " <small>特权基线</small>"
                elif verdict:
                    badge += f" <small>{cls._escape(str(verdict))}</small>"
                cells.append(f"<td>{badge}</td>")
            rows.append(f"<tr><td><code>{cls._escape(ep_key)}</code></td>{''.join(cells)}</tr>")
        return f"""
  <h2 id="rbac-matrix">角色权限矩阵（RBAC）</h2>
  <p class="meta">每格为该角色对同一请求得到的响应与结论。VIOLATION 仅在特权角色基线有效、匿名请求被干净拒绝、
  且低权限角色的有效响应包含配置的 private_data_paths 受保护数据时出现；UNPROVEN 表示返回了数据但缺少受保护数据证据，不计为漏洞。</p>
  <div style="overflow:auto" role="region" aria-label="角色权限矩阵，可横向滚动" tabindex="0"><table>
    <thead><tr><th>端点</th>{role_headers}</tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table></div>"""

    @classmethod
    def _render_document(
        cls,
        *,
        target_url: str,
        generated_at: str,
        results: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
        cards_html: str,
        accounting_html: str,
        warning_html: str,
        results_html: str,
        findings_html: str,
        rbac_html: str = "",
    ) -> str:
        """The complete HTML page around the rendered sections."""
        status_options = "".join(
            f"<option value='{verdict}'>{cls._escape(label)} · {verdict}</option>"
            for verdict, label in cls.VERDICT_LABELS.items()
        )

        document = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>GrantTrace 审计报告</title>
  <style>
    :root {{ color-scheme: light; font-family: Inter, "Segoe UI", Arial, sans-serif; }}
    body {{ margin:0; background:#f8fafc; color:#0f172a; }}
    main {{ max-width:1180px; margin:0 auto; padding:32px 20px 56px; }}
    header {{ display:flex; justify-content:space-between; gap:24px; align-items:flex-start;
              border-bottom:1px solid #cbd5e1; padding-bottom:20px; }}
    h1 {{ margin:0 0 8px; font-size:28px; }} h2 {{ margin-top:32px; }} h3 {{ margin:8px 0; }}
    .meta {{ color:#475569; font-size:14px; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:14px; margin:24px 0; }}
    .card,.finding,.empty,.notice {{ background:white; border:1px solid #e2e8f0; border-radius:12px;
                                   padding:18px; box-shadow:0 1px 3px rgba(15,23,42,.06); }}
    .label {{ color:#64748b; font-size:12px; font-weight:700; text-transform:uppercase; }}
    .value {{ margin-top:7px; font-size:27px; font-weight:800; }}
    .notice {{ border-left:5px solid #d97706; background:#fffbeb; }}
    table {{ width:100%; min-width:900px; border-collapse:collapse; background:white; border:1px solid #e2e8f0; }}
    th:nth-child(3),td:nth-child(3) {{ min-width:210px; }}
    th,td {{ padding:11px; border-bottom:1px solid #e2e8f0; text-align:left; vertical-align:top; font-size:13px; }}
    th {{ background:#f1f5f9; }} .pill,.severity {{ color:white; padding:4px 9px; border-radius:999px;
                                                  font-size:11px; font-weight:800; display:inline-block;
                                                  line-height:1.4; white-space:nowrap; }}
    .severity {{ background:#dc2626; align-self:flex-start; flex-shrink:0; }}
    .finding {{ margin-bottom:16px; border-left:5px solid #dc2626; }}
    .finding-head {{ display:flex; justify-content:space-between; gap:20px; align-items:flex-start; }}
    .index {{ color:#64748b; font-size:12px; }} code {{ color:#0369a1; overflow-wrap:anywhere; }}
    pre {{ white-space:pre-wrap; overflow-wrap:anywhere; background:#0f172a; color:#e2e8f0;
           padding:14px; border-radius:8px; max-height:360px; overflow:auto; }}
    summary {{ cursor:pointer; color:#334155; font-weight:700; }}
    .filters {{ display:flex; flex-wrap:wrap; gap:16px; margin:24px 0 12px; }}
    .filters label {{ display:flex; flex-direction:column; gap:6px; font-size:13px; font-weight:700; }}
    input,select {{ border:1px solid #cbd5e1; border-radius:6px; padding:9px; font:inherit; background:white; }}
    input {{ min-width:240px; max-width:100%; box-sizing:border-box; }}
    .result-summary {{ margin:0 0 7px; }} .verification {{ font-weight:600; }}
    .guidance {{ margin:16px 0; font-size:14px; line-height:1.6; }}
    .guidance li {{ margin:6px 0; }} [hidden] {{ display:none !important; }}
    .reproduction {{ border-top:1px solid #e2e8f0; margin-top:18px; padding-top:6px; }}
    [data-copy-curl] {{ border:1px solid #cbd5e1; border-radius:6px; padding:7px 12px;
                       background:#f1f5f9; color:#334155; font:inherit; cursor:pointer; }}
    [data-copy-curl]:focus-visible {{ outline:2px solid #0284c7; outline-offset:3px; }}
    [data-copy-curl]:disabled {{ cursor:wait; opacity:.7; }}
    @media (max-width:640px) {{ main {{ padding:20px 12px; }} header {{ flex-wrap:wrap; }} }}
  </style>
</head>
<body><main>
  <header>
    <div><h1>GrantTrace 审计报告</h1>
      <div class="meta">目标：<strong>{cls._escape(target_url)}</strong></div>
      <div class="meta">生成时间：{cls._escape(generated_at)}</div>
    </div>
    <span class="pill" style="background:#334155">v{cls._escape(__version__)}</span>
  </header>
  <section class="grid">{cards_html}</section>
  {accounting_html}
  {warning_html}
  <div class="filters">
    <label for="endpoint-search">搜索端点
      <input id="endpoint-search" type="search" placeholder="例如 GET /users" autocomplete="off">
    </label>
    <label for="verdict-filter">按状态筛选
      <select id="verdict-filter"><option value="">全部状态</option>{status_options}</select>
    </label>
  </div>
  <noscript><p class="meta">启用浏览器 JavaScript 后可使用搜索和筛选；全部报告内容已保存在此文件中。</p></noscript>
  <p class="meta" id="filter-count" role="status" aria-live="polite">端点结果 {len(results)}/{len(results)} 条 · 确认漏洞 {len(findings)}/{len(findings)} 条</p>
  <h2>端点结果</h2>
  <div style="overflow:auto" role="region" aria-label="端点结果，可横向滚动" tabindex="0"><table>
    <thead><tr><th>结论</th><th>检查</th><th>端点</th><th>访问与变化说明</th></tr></thead>
    <tbody>{results_html}</tbody>
  </table></div>
  <p id="no-matching-results" class="empty" hidden>没有匹配的端点结果。</p>
  <h2>确认的漏洞</h2>
  {findings_html}
  <p id="no-matching-findings" class="empty" hidden>没有匹配的确认漏洞。</p>{rbac_html}
</main>
<script>
  (() => {{
    function fallbackCopy(text) {{
      let area;
      const previousFocus = document.activeElement;
      try {{
        area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.setAttribute('aria-hidden', 'true');
        area.style.position = 'fixed';
        area.style.opacity = '0';
        document.body.appendChild(area);
        area.focus();
        area.select();
        area.setSelectionRange(0, text.length);
        return document.execCommand('copy') === true;
      }} catch {{
        return false;
      }} finally {{
        if (area && area.parentNode) area.parentNode.removeChild(area);
        if (previousFocus && typeof previousFocus.focus === 'function') {{
          try {{ previousFocus.focus(); }} catch {{ /* Copy status remains available. */ }}
        }}
      }}
    }}
    document.querySelectorAll('[data-copy-curl]').forEach(button => {{
      let resetTimer;
      button.addEventListener('click', async () => {{
        if (resetTimer) clearTimeout(resetTimer);
        const restoreButtonFocus = document.activeElement === button;
        button.disabled = true;
        let copied = false;
        try {{
          const text = button.parentElement.querySelector('.curl-template').textContent;
          try {{
            const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : null;
            if (clipboard && typeof clipboard.writeText === 'function') {{
              await clipboard.writeText(text);
              copied = true;
            }}
          }} catch {{ /* Try offline fallback. */ }}
          if (!copied) copied = fallbackCopy(text);
        }} catch {{ /* Manual selection remains available in the report. */ }}
        finally {{
          button.disabled = false;
          if (restoreButtonFocus && typeof button.focus === 'function') {{
            try {{ button.focus(); }} catch {{ /* Preserve the copy status. */ }}
          }}
          button.textContent = copied ? '已复制' : '复制失败，请手动选择';
          resetTimer = setTimeout(() => {{ button.textContent = '复制 cURL'; }}, 2500);
        }}
      }});
    }});
    const search = document.getElementById('endpoint-search');
    const filter = document.getElementById('verdict-filter');
    const items = Array.from(document.querySelectorAll('[data-audit-item]'));
    const totals = {{result: {len(results)}, finding: {len(findings)}}};
    function applyFilters() {{
      const query = search.value.trim().toLowerCase();
      const visible = {{result: 0, finding: 0}};
      items.forEach(item => {{
        item.hidden = !item.dataset.endpoint.toLowerCase().includes(query) ||
          Boolean(filter.value && item.dataset.verdict !== filter.value);
        if (!item.hidden) visible[item.dataset.auditItem] += 1;
      }});
      document.getElementById('filter-count').textContent =
        `端点结果 ${{visible.result}}/${{totals.result}} 条 · 确认漏洞 ${{visible.finding}}/${{totals.finding}} 条`;
      document.getElementById('no-matching-results').hidden = !totals.result || visible.result > 0;
      document.getElementById('no-matching-findings').hidden = !totals.finding || visible.finding > 0;
    }}
    search.addEventListener('input', applyFilters);
    filter.addEventListener('change', applyFilters);
    applyFilters();
  }})();
</script></body></html>"""
        return document

