# -*- coding: utf-8 -*-
"""Offline HTML report generation with explicit coverage and error states."""

from __future__ import annotations

import base64
import hashlib
import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from granttrace import __version__
from granttrace.bopla import confirmation_supported
from granttrace.evidence import (
    PROPERTY_EVIDENCE_LOCK,
    sanitize_operation_id,
    sanitize_operation_key,
    sanitize_property_record,
    sanitize_url,
)
from granttrace.reproduction import SUPPORTED_REPORT_LANGS, CurlTemplate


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
    VERDICT_LABELS_ZH = {
        "CONFIRMED": "确认漏洞", "SECURE": "所测检查通过", "PUBLIC": "允许公开访问",
        "AUTHORIZED": "按策略获准访问", "SUSPICIOUS": "可疑", "INCONCLUSIVE": "证据不足", "SKIPPED": "已跳过", "ERROR": "错误",
    }
    VERDICT_LABELS_EN = {
        "CONFIRMED": "Confirmed vulnerability",
        "SECURE": "Tested check passed",
        "PUBLIC": "Public by policy",
        "AUTHORIZED": "Authorized by policy",
        "SUSPICIOUS": "Suspicious",
        "INCONCLUSIVE": "Inconclusive",
        "SKIPPED": "Skipped",
        "ERROR": "Error",
    }
    VERDICT_LABELS = VERDICT_LABELS_ZH
    REASON_CATEGORY_LABELS_ZH = {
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
    REASON_CATEGORY_LABELS_EN = {
        "detector_unimplemented": "Detector not implemented",
        "safety_policy": "Blocked by safety policy",
        "missing_resource_id": "Missing valid resource ID",
        "missing_baseline": "Missing identity or access baseline",
        "not_applicable": "Not applicable to check",
        "invalid_input": "Invalid configuration or request input",
        "insufficient_evidence": "Requests attempted; insufficient evidence",
        "conclusive": "Completed with conclusive verdict",
        "error": "Execution error",
    }
    REASON_CATEGORY_LABELS = REASON_CATEGORY_LABELS_ZH

    @staticmethod
    def _validate_lang(lang: str) -> str:
        if lang not in SUPPORTED_REPORT_LANGS:
            raise ValueError(f"Unsupported report language: {lang!r}")
        return lang

    @classmethod
    def _verdict_labels(cls, lang: str) -> Dict[str, str]:
        return cls.VERDICT_LABELS_ZH if lang == "zh-CN" else cls.VERDICT_LABELS_EN

    @classmethod
    def _reason_category_labels(cls, lang: str) -> Dict[str, str]:
        return cls.REASON_CATEGORY_LABELS_ZH if lang == "zh-CN" else cls.REASON_CATEGORY_LABELS_EN

    @staticmethod
    def _escape(value: Any) -> str:
        return html.escape(str(value), quote=True)

    @classmethod
    def _json_pre(cls, value: Any) -> str:
        rendered = json.dumps(value, ensure_ascii=False, indent=2, default=str)
        return cls._escape(rendered)

    @classmethod
    def _execution_summary(cls, item: Dict[str, Any], lang: str = "en") -> str:
        cls._validate_lang(lang)
        evidence = item.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}
        category = evidence.get("reason_category")
        labels = cls._reason_category_labels(lang)
        attempts = evidence.get("requests_attempted")
        if lang == "zh-CN":
            label = labels.get(str(category), str(category)) if category else "未记录执行分类"
            if isinstance(attempts, int) and not isinstance(attempts, bool) and attempts >= 0:
                if category == "insufficient_evidence" and attempts == 0:
                    label = "证据不足，未尝试请求"
                return f"执行分类：{label} · 请求尝试：{attempts} 次。"
            return f"执行分类：{label} · 请求尝试：未记录；不能据此判断是否发送请求。"
        label = labels.get(str(category), str(category)) if category else "Unrecorded execution category"
        if isinstance(attempts, int) and not isinstance(attempts, bool) and attempts >= 0:
            if category == "insufficient_evidence" and attempts == 0:
                label = "Insufficient evidence; no request attempted"
            return f"Category: {label} · Requests attempted: {attempts}."
        return f"Category: {label} · Requests attempted: unrecorded; cannot infer whether requests were sent."

    @classmethod
    def _summarize(cls, item: Dict[str, Any], lang: str = "en") -> Dict[str, Any]:
        """Explain recorded evidence without inferring account IDs or response values.

        Finding records have no verdict field; their presence means CONFIRMED. A
        missing recovery flag is unknown, rather than a successful rollback.
        """
        cls._validate_lang(lang)
        if lang == "zh-CN":
            return cls._summarize_zh(item)
        return cls._summarize_en(item)

    @classmethod
    def _summarize_zh(cls, item: Dict[str, Any]) -> Dict[str, Any]:
        evidence = item.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}
        verdict = str(item.get("verdict", "CONFIRMED")).upper()
        check = str(item.get("check", ""))
        target = evidence.get("target_url") or item.get("target_url")
        resource = sanitize_url(str(target)) if target else "具体请求目标未记录"
        cwe = item.get("cwe")
        item_type = str(item.get("type", ""))
        if check == "BOPLA_EXPOSURE" or item_type == "BOPLA (Excessive Sensitive Data Exposure)":
            raw_paths = evidence.get("exposed_sensitive_paths")
            exposed = [str(p) for p in raw_paths if isinstance(p, str)] if isinstance(raw_paths, list) else []
            paths_label = ", ".join(exposed[:8]) if exposed else "未记录敏感字段路径"
            summary = f"敏感属性暴露检查：Visitor 读取 Owner 资源时暴露敏感命名字段（{paths_label}）；目标：{resource}。"
            missing = evidence.get("missing_evidence")
            missing_list = [str(m) for m in missing if isinstance(m, str)] if isinstance(missing, list) else []
            if verdict == "CONFIRMED" and exposed and not missing_list:
                verification = (
                    f"已确认敏感属性暴露：对象级越权读取已确认，且响应向 Visitor 返回了与 Visitor 自有记录不同的"
                    f"未脱敏敏感字段（{paths_label}）。"
                )
            elif verdict == "CONFIRMED":
                verification = "报告结论为确认漏洞；当前敏感字段路径或对象级对照摘要不足，请复核下方证据。"
            else:
                suffix = f"（缺少：{', '.join(missing_list)}）" if missing_list else ""
                verification = f"启发式敏感字段线索：{cls.VERDICT_LABELS_ZH.get(verdict, verdict)}{suffix}；需结合业务字段策略人工复核。"
            return {
                "summary": summary,
                "verification": verification,
                "remediation": "在服务端输出 DTO / 序列化层按调用者身份裁剪或脱敏敏感属性，并先修复底层对象级越权。",
                "retest": [
                    "先修复对象级访问控制，确保未授权 Visitor 无法读取 Owner 资源。",
                    "对合法共享或公开视图使用显式 DTO 白名单，移除密码、薪资、令牌、身份证号等敏感属性。",
                    "分别核对 Owner、Visitor 跨资源请求与 Visitor 自有资源基线的返回字段。",
                ],
            }
        if check == "BOPLA" or (cwe == "CWE-200" and item_type.startswith("BOPLA")):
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
                verification = ("本次字段检查结论：" + cls.VERDICT_LABELS_ZH.get(verdict, verdict)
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
                verification = "本次结论：" + cls.VERDICT_LABELS_ZH.get(verdict, verdict) + "。"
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
            elif verdict == "SECURE" and authority_recorded:
                verification = "记录显示独立读回已与独立权威状态核对，确认所测字段未出现持久变化。"
            elif verdict == "SECURE":
                verification = "记录结论为所测字段未出现持久变化；需核对权威状态证据，普通 GET 和一致性声明不能单独支持该结论。"
            else:
                verification = "本次结论：" + cls.VERDICT_LABELS_ZH.get(verdict, verdict) + "。"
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
                verification = "本次结论：" + cls.VERDICT_LABELS_ZH.get(verdict, verdict) + "。"
            return {
                "summary": summary, "verification": verification,
                "remediation": "在 API 网关或服务端中间件中强制校验认证凭据（Token/Session）；未携带凭据的请求应立即返回 HTTP 401 Unauthorized，禁止返回受保护的业务数据。",
                "retest": [
                    "在测试环境中不携带任何 Authorization 请求头或 Cookie，直接向该端点发送请求。",
                    "验证服务端返回 HTTP 401 或 403，且响应正文中不包含任何敏感业务数据或资源信息。",
                ],
            }
        if check == "RBAC" or item_type.startswith("BFLA (RBAC"):
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            roles = decision.get("role_policy")
            roles = roles if isinstance(roles, dict) else {}
            role_name = str(evidence.get("rbac_role") or "未记录角色")
            logical_role = str(evidence.get("role") or roles.get("visitor_role") or role_name)
            required_role = str(evidence.get("required_role") or roles.get("required_role") or "未记录所需角色")
            priv_role = str(evidence.get("privileged_role") or required_role)
            role_desc = f"{role_name}（角色：{logical_role}）" if logical_role != role_name else role_name
            summary = f"角色矩阵检查：核对被测身份 {role_desc} 与操作所需角色 {required_role}；目标：{resource}。"
            if (verdict == "CONFIRMED" and roles.get("required_role")
                    and roles.get("owner_role") == roles["required_role"]
                    and roles.get("visitor_role") and roles["visitor_role"] != roles["required_role"]
                    and decision.get("owner_baseline_valid") is True
                    and decision.get("anonymous_denial_body_clean") is True
                    and decision.get("matched_private_data_paths")):
                verification = (
                    f"记录显示被测角色 {role_desc} 不具备配置所需角色 {required_role}，"
                    f"却取得特权基线（{priv_role}）的指定受保护数据；已核对角色边界、特权基线与匿名无数据拒绝。"
                )
            elif verdict == "CONFIRMED":
                verification = "报告结论为确认漏洞；当前角色边界与受保护数据摘要不足，管理路径关键词或成功响应不能单独证明垂直越权。"
            elif verdict == "SECURE":
                verification = f"被测角色 {role_desc} 的访问被干净拒绝，响应不含受保护数据；状态码见证据。"
            else:
                verification = f"被测角色 {role_desc} 的本次结论：{cls.VERDICT_LABELS_ZH.get(verdict, verdict)}。"
            return {
                "summary": summary, "verification": verification,
                "remediation": "在服务端业务层或网关中按实际业务角色实施访问控制（RBAC/ABAC）；仅允许具备操作所需角色的身份访问受保护接口。",
                "retest": [
                    f"确认该操作所需角色为 {required_role}，并核实特权基线（{priv_role}）与被测角色（{role_name}）的实际权限。",
                    "核对特权基线能正常读取配置的 private_data_paths 受保护数据，且匿名请求被干净拒绝。",
                    f"使用角色 {role_name} 请求同一目标，验证服务端返回 403 且正文不含特权数据。",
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
                verification = "本次结论：" + cls.VERDICT_LABELS_ZH.get(verdict, verdict) + "。"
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
            "verification": "本次结论：" + cls.VERDICT_LABELS_ZH.get(verdict, verdict) + "；身份、字段和恢复信息以已有证据为准。",
            "remediation": "结合接口业务策略核对已有证据；先排除配置或请求错误，再修复所确认的问题。",
            "retest": ["在测试环境使用有效身份和资源重复该检查，核对预期允许与拒绝结果；涉及写入时保存并核验原状态。"],
        }

    @classmethod
    def _summarize_en(cls, item: Dict[str, Any]) -> Dict[str, Any]:
        evidence = item.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}
        verdict = str(item.get("verdict", "CONFIRMED")).upper()
        check = str(item.get("check", ""))
        target = evidence.get("target_url") or item.get("target_url")
        resource = sanitize_url(str(target)) if target else "target URL not recorded"
        cwe = item.get("cwe")
        item_type = str(item.get("type", ""))
        if check == "BOPLA_EXPOSURE" or item_type == "BOPLA (Excessive Sensitive Data Exposure)":
            raw_paths = evidence.get("exposed_sensitive_paths")
            exposed = [str(p) for p in raw_paths if isinstance(p, str)] if isinstance(raw_paths, list) else []
            paths_label = ", ".join(exposed[:8]) if exposed else "unrecorded field paths"
            summary = (
                f"Sensitive property exposure check: Visitor accessed the Owner resource and received "
                f"sensitive-named fields ({paths_label}); target: {resource}."
            )
            missing = evidence.get("missing_evidence")
            missing_list = [str(m) for m in missing if isinstance(m, str)] if isinstance(missing, list) else []
            if verdict == "CONFIRMED" and exposed and not missing_list:
                verification = (
                    f"Confirmed sensitive property exposure: object-level unauthorized access was confirmed, and "
                    f"the response exposed unmasked sensitive-named Owner fields differing from the Visitor's own "
                    f"baseline ({paths_label})."
                )
            elif verdict == "CONFIRMED":
                verification = (
                    "Reported as confirmed, but sensitive field paths or object-level comparison evidence is "
                    "incomplete; review the minimized evidence below."
                )
            else:
                suffix = f" (missing: {', '.join(missing_list)})" if missing_list else ""
                verification = (
                    f"Heuristic sensitive-field lead: {cls.VERDICT_LABELS_EN.get(verdict, verdict)}{suffix}; "
                    "review against your intended field-level authorization policy."
                )
            return {
                "summary": summary,
                "verification": verification,
                "remediation": (
                    "Enforce explicit response DTO allowlists or field-level serialization rules per caller identity, "
                    "and fix the underlying object-level authorization flaw."
                ),
                "retest": [
                    "Fix object-level access control first so unauthorized Visitors cannot read the Owner's resource.",
                    "Apply explicit response DTO serialization allowlists to omit secrets, salaries, tokens, or PII.",
                    "Re-verify Owner, Visitor cross-resource, and Visitor own-resource responses in an authorized test environment.",
                ],
            }
        if check == "BOPLA" or (cwe == "CWE-200" and item_type.startswith("BOPLA")):
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            field = decision.get("field_path", "unrecorded field path")
            subject = decision.get("subject_identity", "unrecorded identity")
            summary = f"Field-level read check: permission of '{subject}' on '{field}'; target: {resource}."
            if verdict == "CONFIRMED" and confirmation_supported(decision):
                verification = (
                    "Confirmed property-level authorization flaw: an explicitly forbidden field returned the same "
                    "identifiable Owner-private value on the bound resource, backed by a valid Owner baseline."
                )
            elif verdict == "CONFIRMED":
                verification = (
                    "Reported as confirmed, but field permission, resource binding, or private-value evidence is "
                    "incomplete; field names, HTTP 200, or object readability alone do not prove field disclosure."
                )
            elif verdict == "SECURE":
                verification = (
                    "Read access to the selected field, identity, and resource was cleanly denied or omitted; "
                    "this does not prove the entire object or endpoint is secure."
                )
            elif verdict == "AUTHORIZED":
                verification = (
                    "This identity is authorized by explicit field policy to read the selected property; "
                    "other fields or identities are not implied."
                )
            else:
                verification = (
                    f"Field check verdict: {cls.VERDICT_LABELS_EN.get(verdict, verdict)}; "
                    "differing, omitted, or masked values alone do not prove object-wide security."
                )
            return {
                "summary": summary,
                "verification": verification,
                "remediation": (
                    "Enforce per-field read authorization even when an object is public or shared; serialize only "
                    "attributes explicitly permitted for the requesting identity."
                ),
                "retest": [
                    "Confirm the intended identity, resource binding, and field-level policy with the API owner.",
                    "With a valid Owner baseline and matching resource anchor, issue a read-only GET as the lower-privileged identity and inspect the exact field.",
                    "Verify public and legitimately shared fields remain readable while unauthorized fields are omitted.",
                ],
            }
        if check == "BOLA" or cwe == "CWE-639":
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            if target and isinstance(evidence.get("visitor_cross"), dict):
                summary = f"Visitor requested a resource configured as belonging to Owner: {resource}."
            else:
                summary = "Object-level check: whether Visitor can read a resource configured as Owner's; exact request pair not recorded."
            signal_labels = {
                "matching_resource_identifier": "matching resource identifier in both responses",
                "exact_business_value_match": "exact non-public business value match",
                "high_business_value_overlap": "high overlap of non-public business values",
            }
            signals = decision.get("confirmation_signals")
            signals = signals if isinstance(signals, list) else []
            confirmations = [signal_labels[signal] for signal in signals
                             if isinstance(signal, str) and signal in signal_labels]
            if decision.get("owner_baseline_valid") is True and decision.get("matched_private_data_paths"):
                confirmations.append("Visitor response contained values at operator-configured Owner private_data_paths")
            if verdict == "CONFIRMED" and confirmations:
                verification = "Confirmed object-level authorization flaw: " + "; ".join(confirmations) + "."
            elif verdict == "CONFIRMED":
                verification = "Reported as confirmed, but response comparison summary is incomplete; review the evidence below."
            elif verdict == "PUBLIC":
                verification = "Resource is marked expected_public by configuration; verify intended public exposure scope."
            elif verdict == "SECURE":
                verification = "Unauthorized cross-identity access was cleanly denied; scoped to the tested identities and resource."
            elif verdict == "AUTHORIZED":
                verification = "Visitor is authorized by policy to read the selected Owner resource; scoped to this configured pair."
            else:
                verification = f"Verdict: {cls.VERDICT_LABELS_EN.get(verdict, verdict)}."
            if decision.get("anonymous_authentication_violation") is True:
                verification += (
                    " Anonymous also received a valid response on an operation requiring authentication; "
                    "anonymous access and object-level authorization are evaluated separately."
                )
                if (decision.get("anonymous_owner_value_match") is True
                        or decision.get("anonymous_owner_identifier_match") is True):
                    verification += " Anonymous response matched Owner business values or trusted resource identifiers."
            missing_labels = {
                "owner_baseline": "valid Owner baseline",
                "visitor_self_baseline": "valid Visitor own-resource baseline",
                "distinct_visitor_self_resource": "Visitor own resource distinct from Owner's",
                "anonymous_denial_baseline": "valid Anonymous denial baseline",
                "clean_anonymous_denial_body": "Anonymous denial body free of Owner data",
                "clean_visitor_denial_body": "Visitor denial body free of Owner data",
                "visitor_cross_response": "valid Visitor cross-resource response",
                "owner_resource_match": "positive match to Owner resource data",
                "public_response_equivalence": "public response equivalence across identities",
                "configured_owner_private_data": "configured Owner private_data_paths present in baseline",
                "owner_private_data_match": "Owner private value match in response",
                "explicit_privilege_boundary": "explicit required_role and distinct identity roles",
                "accepted_credential_baseline": "proof in the same batch that the server accepted the tested credential",
                "application_anonymous_denial": "Anonymous denial attributable to the application rather than a shared gateway key",
            }
            missing = decision.get("missing_evidence")
            if verdict in {"SUSPICIOUS", "INCONCLUSIVE"} and isinstance(missing, list):
                labels = [missing_labels.get(code, code) for code in missing if isinstance(code, str)]
                if labels:
                    verification += " Missing evidence: " + "; ".join(labels) + "."
            return {
                "summary": summary,
                "verification": verification,
                "remediation": (
                    "Verify resource ownership, team sharing, and administrative scope against the authenticated "
                    "caller on every request; reject unauthorized access before returning resource data."
                ),
                "retest": [
                    "Provision two distinct test accounts (Owner and Visitor), each with its own valid resource.",
                    "Request the Owner's resource as Owner, Visitor, and Anonymous, verifying both status codes and response bodies.",
                    "Confirm Visitor still reads its own resource and intended shared/admin access continues to work.",
                ],
            }
        if check in {"MASS_ASSIGNMENT", "ROLLBACK"} or cwe == "CWE-915":
            field = evidence.get("field")
            read_field = evidence.get("readback_field")
            tested_fields = evidence.get("tested_fields")
            if not field and isinstance(tested_fields, list):
                field = ", ".join(name for name in tested_fields if isinstance(name, str))
            if field:
                summary = f"Write check: Visitor submitted field '{field}'; target resource: {resource}."
                if read_field and read_field != field:
                    summary += f" Independent readback field: '{read_field}'."
            else:
                summary = "Write check: verifying whether unauthorized fields persist; exact mutated field not recorded."
            after = evidence.get("after")
            readback_recorded = isinstance(after, dict) and isinstance(after.get("status"), int) and 200 <= after["status"] < 300
            authority_recorded = str(evidence.get("verification_scope", "")).startswith("Authoritatively checked")
            if verdict == "CONFIRMED" and field and readback_recorded and authority_recorded:
                verification = (
                    "Independent readback confirmed that the injected field persisted, verified against "
                    "independent authoritative state."
                )
            elif verdict == "CONFIRMED" and field and readback_recorded:
                verification = (
                    "Readback confirmation requires independent state authority; an HTTP 200 response alone "
                    "does not prove persisted state mutation."
                )
            elif verdict == "CONFIRMED":
                verification = "Reported as persisted mutation, but independent readback summary is incomplete; review evidence below."
            elif verdict == "SECURE" and authority_recorded:
                verification = (
                    "Independent readback checked against authoritative state confirmed that the tested field "
                    "did not persist."
                )
            elif verdict == "SECURE":
                verification = (
                    "Recorded as no persisted field change; requires independent state authority—an ordinary GET "
                    "and consistency declaration alone cannot prove non-persistence."
                )
            else:
                verification = f"Verdict: {cls.VERDICT_LABELS_EN.get(verdict, verdict)}."
            rollback = evidence.get("rollback_verified")
            if rollback is True:
                verification += (
                    " Original state restoration was verified by readback against independent authoritative state."
                    if authority_recorded else
                    " Original state restoration was reported by readback, which still requires independent state "
                    "authority; an ordinary GET or restore ACK is not proof."
                )
                if evidence.get("ignored_readback_paths"):
                    verification += " Verification excludes volatile paths listed in ignored_readback_paths."
            elif rollback is False:
                verification += " Rollback verification failed; active write checks were halted—inspect and restore the test resource manually."
            else:
                verification += " No rollback verification record is present; do not assume original state was restored."
            untested = evidence.get("untested_fields")
            if isinstance(untested, list) and untested:
                verification += f" {len(untested)} additional configured field(s) were not executed."
            return {
                "summary": summary,
                "verification": verification,
                "remediation": (
                    "Bind incoming PATCH/PUT payloads to an explicit allowlist of user-editable fields and reject or "
                    "ignore privileged attributes such as role, permissions, or ownership."
                ),
                "retest": [
                    "Re-test only against disposable internal fixtures with independent authoritative state verification; external --target PATCH/PUT checks remain blocked.",
                    "Compare the injected field against full snapshots and authoritative backend state; never replay a partial probe as a PUT replacement.",
                    "Restore the original state and verify authoritative backend restoration before running further checks.",
                ],
            }
        if check == "BROKEN_AUTH" or cwe == "CWE-306":
            summary = f"Broken authentication check: comparing Anonymous response against declared auth requirements; target: {resource}."
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            if (verdict == "CONFIRMED" and decision.get("owner_baseline_valid") is True
                    and decision.get("requires_auth") is True and decision.get("matched_private_data_paths")):
                verification = (
                    "Anonymous received a valid response containing operator-configured Owner private values on an "
                    "authenticated operation, backed by a valid Owner baseline."
                )
            elif verdict == "CONFIRMED":
                verification = (
                    "Reported as confirmed, but private-data and authentication-boundary evidence is incomplete; "
                    "HTTP 200 or valid JSON alone does not prove unauthorized sensitive disclosure."
                )
            elif verdict == "SECURE":
                verification = "Anonymous request was cleanly denied without exposing business data; see status in evidence."
            else:
                verification = f"Verdict: {cls.VERDICT_LABELS_EN.get(verdict, verdict)}."
            return {
                "summary": summary,
                "verification": verification,
                "remediation": (
                    "Enforce authentication middleware at the API gateway or handler layer and reject unauthenticated "
                    "requests with HTTP 401 Unauthorized before executing business logic."
                ),
                "retest": [
                    "Send a request without Authorization headers or session cookies in an authorized test environment.",
                    "Verify the server responds with HTTP 401 or 403 and an error body containing no protected business data.",
                ],
            }
        if check == "RBAC" or item_type.startswith("BFLA (RBAC"):
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, dict) else {}
            roles = decision.get("role_policy")
            roles = roles if isinstance(roles, dict) else {}
            role_name = str(evidence.get("rbac_role") or "unrecorded role")
            logical_role = str(evidence.get("role") or roles.get("visitor_role") or role_name)
            required_role = str(evidence.get("required_role") or roles.get("required_role") or "unrecorded required role")
            priv_role = str(evidence.get("privileged_role") or required_role)
            role_desc = f"{role_name} (role: {logical_role})" if logical_role != role_name else role_name
            summary = (
                f"RBAC matrix check: testing identity '{role_desc}' against required role '{required_role}'; "
                f"target: {resource}."
            )
            if (verdict == "CONFIRMED" and roles.get("required_role")
                    and roles.get("owner_role") == roles["required_role"]
                    and roles.get("visitor_role") and roles["visitor_role"] != roles["required_role"]
                    and decision.get("owner_baseline_valid") is True
                    and decision.get("anonymous_denial_body_clean") is True
                    and decision.get("matched_private_data_paths")):
                verification = (
                    f"Identity '{role_desc}' lacks required role '{required_role}' yet received configured protected "
                    f"data from privileged baseline '{priv_role}', with a clean Anonymous denial."
                )
            elif verdict == "CONFIRMED":
                verification = (
                    "Reported as confirmed, but role-boundary and protected-data evidence is incomplete; admin path "
                    "keywords or HTTP 200 alone do not prove privilege escalation."
                )
            elif verdict == "SECURE":
                verification = f"Access by role '{role_desc}' was cleanly denied without protected data; see status in evidence."
            else:
                verification = f"Verdict for role '{role_desc}': {cls.VERDICT_LABELS_EN.get(verdict, verdict)}."
            return {
                "summary": summary,
                "verification": verification,
                "remediation": (
                    "Enforce server-side role-based access control (RBAC/ABAC) and restrict the operation to callers "
                    "holding the required role."
                ),
                "retest": [
                    f"Confirm the operation requires role '{required_role}' and verify the assigned roles of '{priv_role}' and '{role_name}'.",
                    "Verify the privileged baseline receives configured private_data_paths while Anonymous is cleanly denied.",
                    f"Replay the request as '{role_name}' and confirm HTTP 403 with no protected data in the body.",
                ],
            }
        if check == "BFLA" or cwe == "CWE-285":
            summary = f"Function-level authorization check: comparing Visitor role against required_role and protected data; target: {resource}."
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
                verification = (
                    "Visitor lacks the configured required_role yet received configured protected data from the "
                    "privileged Owner baseline, with role boundaries and clean Anonymous denial verified."
                )
            elif verdict == "CONFIRMED":
                verification = (
                    "Reported as confirmed, but role-boundary and protected-data evidence is incomplete; admin path "
                    "keywords or HTTP 200 alone do not prove vertical privilege escalation."
                )
            elif verdict == "SECURE":
                verification = "Visitor access was cleanly denied without protected business data; see role boundary and status in evidence."
            else:
                verification = f"Verdict: {cls.VERDICT_LABELS_EN.get(verdict, verdict)}."
            return {
                "summary": summary,
                "verification": verification,
                "remediation": (
                    "Enforce server-side RBAC/ABAC checks on privileged operations and reject callers lacking the "
                    "required role with HTTP 403."
                ),
                "retest": [
                    "Confirm the operation's required_role and actual Owner/Visitor roles; Owner alone does not imply administrator.",
                    "Verify the privileged Owner receives configured protected data while Anonymous is cleanly denied.",
                    "Request the same endpoint as an unprivileged Visitor and verify denial and data isolation.",
                ],
            }
        return {
            "summary": "Check: " + str(item.get("check") or item.get("type") or "unrecorded check type") + ".",
            "verification": (
                f"Verdict: {cls.VERDICT_LABELS_EN.get(verdict, verdict)}; "
                "identity, field, and rollback details follow the recorded evidence."
            ),
            "remediation": "Review the recorded evidence against your API authorization policy and rule out configuration or transport errors first.",
            "retest": ["Repeat the check in an authorized test environment with valid identities and resources, preserving original state if writes are involved."],
        }

    @classmethod
    def _guidance_html(cls, explanation: Dict[str, Any], lang: str = "en") -> str:
        rem_label = "修复方向：" if lang == "zh-CN" else "Remediation: "
        retest_label = "安全复验步骤" if lang == "zh-CN" else "Safe Retest Steps"
        return (
            f"<div class='guidance'><p><strong>{rem_label}</strong>" + cls._escape(explanation["remediation"]) + "</p>"
            f"<strong>{retest_label}</strong><ol>" + "".join(
                "<li>" + cls._escape(step) + "</li>" for step in explanation["retest"]
            ) + "</ol></div>"
        )

    @classmethod
    def _curl_html(cls, template: CurlTemplate, lang: str = "en") -> str:
        if lang == "zh-CN":
            return (
                "<section class='reproduction' aria-label='cURL 复现模板'>"
                "<p><strong>cURL 复现模板（请填入授权测试凭据）</strong></p>"
                "<button type='button' data-copy-curl aria-live='polite'>复制 cURL</button>"
                "<pre class='curl-template'>" + cls._escape(template.command) + "</pre>"
                "<p class='meta'>POSIX shell cURL template · 仅用于明确授权的测试环境。</p>"
                "<p class='meta'>" + cls._escape(template.note) + "</p></section>"
            )
        return (
            "<section class='reproduction' aria-label='cURL reproduction template'>"
            "<p><strong>cURL Reproduction Template (supply authorized test credentials)</strong></p>"
            "<button type='button' data-copy-curl aria-live='polite'>Copy cURL</button>"
            "<pre class='curl-template'>" + cls._escape(template.command) + "</pre>"
            "<p class='meta'>POSIX shell cURL template · Use only against explicitly authorized test environments.</p>"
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
        *,
        lang: str = "en",
        tls_verified: bool = True,
    ) -> None:
        cls._validate_lang(lang)
        with PROPERTY_EVIDENCE_LOCK:
            stats = dict(stats or {})
            results = list(results or [])
            findings = list(findings or [])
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

        cards_html = cls._summary_cards_html(stats, findings, lang=lang)
        accounting_html = cls._accounting_html(stats, results, lang=lang)
        warning_html = cls._isolation_notice_html(isolation_notice, lang=lang) + cls._scope_warnings_html(
            stats, lang=lang, tls_verified=tls_verified,
        )
        results_html = cls._results_html(results, lang=lang)
        findings_html = cls._findings_html(findings, reproduction_templates, lang=lang)
        rbac_html = cls._rbac_matrix_html(rbac_matrix, lang=lang) + cls._read_authorization_html(
            read_authorization, lang=lang,
        )
        document = cls._render_document(
            target_url=target_url, generated_at=generated_at, results=results, findings=findings,
            cards_html=cards_html, accounting_html=accounting_html, warning_html=warning_html,
            results_html=results_html, findings_html=findings_html, rbac_html=rbac_html, lang=lang,
        )
        with open(output_path, "w", encoding="utf-8", newline="") as handle:
            handle.write(document)

    @classmethod
    def _summary_cards_html(cls, stats: Dict[str, Any], findings: List[Dict[str, Any]], lang: str = "en") -> str:
        """Headline counts and coverage percentages."""
        total_endpoints = stats.get("total_endpoints")
        confirmed = stats.get("confirmed")
        error_count = stats.get("error_count")
        inconclusive_count = stats.get("inconclusive_count")
        coverage_pct = float(stats.get("coverage_pct") or 0.0)
        conclusive_pct = float(stats.get("conclusive_coverage_pct") or 0.0)
        labels = (
            ("规范端点", "确认漏洞", "扫描错误", "结论不确定", "尝试覆盖率", "确定性覆盖率")
            if lang == "zh-CN"
            else ("Spec Endpoints", "Confirmed Flaws", "Scan Errors", "Inconclusive", "Attempted Coverage", "Conclusive Coverage")
        )
        cards = [
            (labels[0], 0 if total_endpoints is None else total_endpoints, "#0f172a"),
            (labels[1], len(findings) if confirmed is None else confirmed, "#dc2626"),
            (labels[2], 0 if error_count is None else error_count, "#b91c1c"),
            (labels[3], 0 if inconclusive_count is None else inconclusive_count, "#7c3aed"),
            (labels[4], f"{coverage_pct:.1f}%", "#0284c7"),
            (labels[5], f"{conclusive_pct:.1f}%", "#059669"),
        ]
        return "".join(
            f"""
            <div class="card">
              <div class="label">{cls._escape(label)}</div>
              <div class="value" style="color:{color}">{cls._escape(value)}</div>
            </div>
            """
            for label, value, color in cards
        )

    @classmethod
    def _accounting_html(cls, stats: Dict[str, Any], results: List[Dict[str, Any]], lang: str = "en") -> str:
        """How endpoints, checks and coverage are counted, with the recorded totals."""
        attempted_endpoints = stats.get("attempted_endpoints")
        conclusive_endpoints = stats.get("conclusive_endpoints")
        total_ep = stats.get("total_endpoints") if stats.get("total_endpoints") is not None else 0
        total_checks = stats.get("total_checks") if stats.get("total_checks") is not None else len(results)
        unrecorded = "未记录" if lang == "zh-CN" else "unrecorded"
        audited_val = stats.get("audited_count") if stats.get("audited_count") is not None else unrecorded
        conclusive_val = stats.get("conclusive_count") if stats.get("conclusive_count") is not None else unrecorded
        if lang == "zh-CN":
            accounting = (
                "端点按 HTTP 方法与规范路径的组合计数；结果记录数可以多于端点数。"
                "尝试覆盖率按至少尝试一次 HTTP 请求的端点计算，包含网络失败；"
                "请求前的安全拦截、配置或参数失败不算请求尝试。"
                "确定性覆盖率要求端点上每种已选主检查均有 CONFIRMED、SECURE、PUBLIC 或 AUTHORIZED 结论，"
                "SUSPICIOUS 与 INCONCLUSIVE 不计入。两种覆盖率均以全部规范端点为分母，"
                "确认漏洞数量不代表检测成功率。"
            )
            if all(isinstance(value, int) and not isinstance(value, bool) and value >= 0
                   for value in (attempted_endpoints, conclusive_endpoints)):
                accounting += f"本次尝试端点 {attempted_endpoints}/{total_ep}，确定性端点 {conclusive_endpoints}/{total_ep}。"
            else:
                accounting = (
                    "此报告未记录端点级请求计数；覆盖率沿用已有统计，"
                    "不能从结果状态推断实际请求数量或重建覆盖率。"
                ) + accounting
            check_counts = (
                f"检查结果记录 {total_checks} 条（包含单独记录的恢复核验结果）；"
                f"已尝试的主检查 {audited_val} 条，确定性主检查 {conclusive_val} 条。"
            )
        else:
            accounting = (
                "Endpoints are counted per (HTTP method, specification path); check records may exceed endpoint count. "
                "Attempted coverage counts endpoints where at least one HTTP request was attempted (including network "
                "errors); pre-request safety blocks, configuration gaps, or serialization errors do not count as "
                "attempts. Conclusive coverage requires every selected primary check on an endpoint to reach "
                "CONFIRMED, SECURE, PUBLIC, or AUTHORIZED (excluding SUSPICIOUS and INCONCLUSIVE). Both percentages "
                "use total specification endpoints as the denominator."
            )
            if all(isinstance(value, int) and not isinstance(value, bool) and value >= 0
                   for value in (attempted_endpoints, conclusive_endpoints)):
                accounting += f" Attempted endpoints: {attempted_endpoints}/{total_ep}; conclusive endpoints: {conclusive_endpoints}/{total_ep}."
            else:
                accounting = (
                    "Endpoint-level request counts were not recorded in this report; coverage reflects supplied "
                    "statistics and cannot be reconstructed from verdicts alone. "
                ) + accounting
            check_counts = (
                f"Check records: {total_checks} (including standalone rollback records); "
                f"attempted primary checks: {audited_val}; conclusive primary checks: {conclusive_val}."
            )
        verdict_counts = " · ".join(
            f"{verdict}: {stats.get(key) if stats.get(key) is not None else unrecorded}"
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
            def _stat(k: str) -> Any:
                return stats.get(k) if stats.get(k) is not None else unrecorded

            if lang == "zh-CN":
                field_counts = (
                    f"BOPLA 字段 {_stat('bopla_fields_checked')} 个；"
                    f"字段身份检查 {_stat('bopla_field_checks')} 条；"
                    f"确认泄露字段 {_stat('bopla_fields_confirmed')} 个；"
                    f"不确定 {_stat('bopla_inconclusive_count')} 条；"
                    f"跳过 {_stat('bopla_skipped_count')} 条。"
                    f"已收到响应的实际发送 HTTP 请求 {_stat('http_requests_sent')} 次；"
                    f"去重确认漏洞 {_stat('unique_confirmed_vulnerabilities')} 个。"
                    "连接失败或超时不能证明请求未到达服务端；已收到响应数是可证实的发送下界，"
                    "传输尝试次数另按请求尝试统计。"
                    "同一资源和未授权身份的多字段、多标签共享观察不作为独立漏洞重复计数。"
                    "字段缺失或不同值不表示整个对象安全。"
                )
            else:
                field_counts = (
                    f"BOPLA fields: {_stat('bopla_fields_checked')}; "
                    f"field-identity checks: {_stat('bopla_field_checks')}; "
                    f"confirmed exposed fields: {_stat('bopla_fields_confirmed')}; "
                    f"inconclusive: {_stat('bopla_inconclusive_count')}; "
                    f"skipped: {_stat('bopla_skipped_count')}. "
                    f"HTTP requests with received responses: {_stat('http_requests_sent')}; "
                    f"deduplicated confirmed vulnerabilities: {_stat('unique_confirmed_vulnerabilities')}. "
                    "Connection errors or timeouts do not prove a request never reached the server; received-response "
                    "count is a lower bound while transport attempts are tracked per check. Shared observations across "
                    "multiple fields on the same resource and caller are deduplicated."
                )
            accounting_html += "<p class='meta' id='bopla-field-counts'>" + cls._escape(field_counts) + "</p>"
        return accounting_html

    @classmethod
    def _isolation_notice_html(cls, notice: Optional[Mapping[str, Any]], lang: str = "en") -> str:
        """Notice for shared gateway headers authorized by configuration: the backend binding is unverified."""
        if not notice or not isinstance(notice, Mapping):
            return ""
        configured = ", ".join(str(name) for name in (notice.get("shared_gateway_headers") or ()))
        if lang == "zh-CN":
            in_scan = ", ".join(str(name) for name in (notice.get("shared_in_scan") or ())) or "无"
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
        in_scan = ", ".join(str(name) for name in (notice.get("shared_in_scan") or ())) or "none"
        return (
            "<div class='notice' id='identity-isolation-notice'><strong>Identity Isolation Notice: shared gateway "
            "headers authorized by configuration; backend identity binding is unverified</strong><ul>"
            f"<li>{cls._escape('Authorized by identity_isolation.shared_gateway_headers: ' + configured)}</li>"
            f"<li>{cls._escape('Sent with identical values across identities in this scan: ' + in_scan)}</li>"
            "<li>The specification pairs these headers with per-identity credentials, but GrantTrace cannot verify "
            "that the backend binds caller identity to the per-identity credential. CONFIRMED or SUSPICIOUS findings "
            "can arise if the server treats multiple identities as one caller; verify manually. Where Owner sends "
            "these headers and Anonymous does not, BROKEN_AUTH and Anonymous BOPLA field rules are marked "
            "INCONCLUSIVE rather than SECURE because the gateway may reject Anonymous for the missing key alone.</li>"
            "</ul></div>"
        )

    @classmethod
    def _scope_warnings_html(cls, stats: Dict[str, Any], lang: str = "en", tls_verified: bool = True) -> str:
        """Notices that keep errors, gaps and suspicious results from reading as a pass."""
        warnings: List[str] = []
        if lang == "zh-CN":
            if not tls_verified:
                warnings.append("本次扫描禁用了 TLS 证书校验（--insecure），传输层服务端身份未经验证。")
            if stats.get("error_count") or 0:
                warnings.append("扫描中存在错误；不能把未完成的检查解释为安全。")
            if stats.get("inconclusive_count") or 0:
                warnings.append("部分检查证据不足，需要补充有效资源、身份或读回配置。")
            if stats.get("skipped_count") or 0:
                warnings.append("部分检查被跳过；请按每条记录的执行分类和原因核对未覆盖范围。")
            if stats.get("suspicious_count") or 0:
                warnings.append("存在可疑结果，尚未确认或排除风险，需要人工复核。")
            if not (stats.get("conclusive_count") or 0):
                warnings.append("本次没有形成任何确定性检查结论，不能视为安全通过。")
            heading = "范围提示"
        else:
            if not tls_verified:
                warnings.append("TLS certificate verification was disabled (--insecure); server transport authenticity was not verified.")
            if stats.get("error_count") or 0:
                warnings.append("Scan errors occurred; incomplete checks cannot be interpreted as secure.")
            if stats.get("inconclusive_count") or 0:
                warnings.append("Some checks were inconclusive; supply valid resource IDs, baselines, or readback mappings.")
            if stats.get("skipped_count") or 0:
                warnings.append("Some checks were skipped; review each row's category and reason for uncovered scope.")
            if stats.get("suspicious_count") or 0:
                warnings.append("Suspicious results remain unconfirmed and require manual review.")
            if not (stats.get("conclusive_count") or 0):
                warnings.append("No check reached a conclusive verdict; do not treat this report as a clean pass.")
            heading = "Scope Notices"
        if not warnings:
            return ""
        return f"<div class='notice'><strong>{heading}</strong><ul>" + "".join(
            f"<li>{cls._escape(item)}</li>" for item in warnings
        ) + "</ul></div>"

    @classmethod
    def _results_html(cls, results: List[Dict[str, Any]], lang: str = "en") -> str:
        """One table row per check result."""
        labels = cls._verdict_labels(lang)
        basis_prefix = "依据：" if lang == "zh-CN" else "Basis: "
        details_summary = "修复方向、复验步骤和证据" if lang == "zh-CN" else "Remediation, Retest Steps & Evidence"
        empty_row = (
            "<tr><td colspan='4'>没有端点级结果；本报告不能用于安全结论。</td></tr>"
            if lang == "zh-CN"
            else "<tr><td colspan='4'>No endpoint results recorded; this report cannot support security conclusions.</td></tr>"
        )
        result_rows = []
        for item in results:
            verdict = str(item.get("verdict", "INCONCLUSIVE")).upper()
            color = cls.VERDICT_COLORS.get(verdict, "#64748b")
            explanation = cls._summarize({**item, "verdict": verdict}, lang=lang)
            result_rows.append(
                f"<tr data-audit-item='result' data-verdict='{cls._escape(verdict)}' "
                f"data-endpoint='{cls._escape(item.get('endpoint', ''))}'>"
                f"<td><span class='pill' style='background:{color}' title='{cls._escape(labels.get(verdict, verdict))}'>{cls._escape(verdict)}</span></td>"
                f"<td>{cls._escape(item.get('check', ''))}</td>"
                f"<td><code>{cls._escape(item.get('endpoint', ''))}</code></td>"
                f"<td><p class='result-summary'>{cls._escape(explanation['summary'])}</p>"
                f"<p class='result-summary'>{cls._escape(explanation['verification'])}</p>"
                f"<p class='meta'>{cls._escape(cls._execution_summary(item, lang=lang))}</p>"
                f"<p class='meta'>{basis_prefix}{cls._escape(item.get('reason', ''))}</p>"
                f"<details><summary>{details_summary}</summary>"
                f"{cls._guidance_html(explanation, lang=lang)}"
                f"<pre>{cls._json_pre(item.get('evidence', {}))}</pre></details></td>"
                "</tr>"
            )
        return "".join(result_rows) or empty_row

    @classmethod
    def _findings_html(
        cls,
        findings: List[Dict[str, Any]],
        reproduction_templates: Optional[Mapping[int, CurlTemplate]],
        lang: str = "en",
    ) -> str:
        """One article per confirmed finding, with its cURL template when one applies."""
        basis_prefix = "依据：" if lang == "zh-CN" else "Basis: "
        evidence_label = "查看已最小化的证据" if lang == "zh-CN" else "View Minimized Evidence"
        finding_html_parts: List[str] = []
        for index, finding in enumerate(findings, 1):
            severity = str(finding.get("severity", "High"))
            evidence = finding.get("evidence", {})
            explanation = cls._summarize({**finding, "verdict": "CONFIRMED"}, lang=lang)
            template = (reproduction_templates or {}).get(index - 1)
            curl_html = (
                cls._curl_html(template, lang=lang)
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
                  <p class="meta">{basis_prefix}{cls._escape(finding.get('details', ''))}</p>
                  {cls._guidance_html(explanation, lang=lang)}
                  {curl_html}
                  <details>
                    <summary>{evidence_label}</summary>
                    <pre>{cls._json_pre(evidence)}</pre>
                  </details>
                </article>
                """
            )
        findings_html = "".join(finding_html_parts)
        if not findings_html:
            findings_html = (
                "<div class='empty'>本次没有确认漏洞。请结合覆盖率、错误和不确定项判断结果。</div>"
                if lang == "zh-CN"
                else "<div class='empty'>No vulnerabilities were confirmed in this run. Interpret alongside coverage, errors, and inconclusive checks.</div>"
            )
        return findings_html

    _RBAC_COLORS = {
        "VIOLATION": "#dc2626", "ALLOWED": "#16a34a", "DENIED": "#475569", "UNPROVEN": "#d97706",
        "EMPTY": "#64748b", "UNREADABLE": "#64748b", "ERROR": "#991b1b",
    }

    @classmethod
    def _read_authorization_html(cls, record: Optional[Mapping[str, Any]], lang: str = "en") -> str:
        """The read operations sent without the policy's own read evidence (RC-3); empty when there are none."""
        items = list((record or {}).get("unverified_authorized") or []) if isinstance(record, Mapping) else []
        if not items:
            return ""
        rows = "".join(
            f"<tr><td><code>{cls._escape(item.get('endpoint', ''))}</code></td>"
            f"<td>{cls._escape(item.get('authorization_source', ''))}</td>"
            f"<td>{cls._escape(item.get('requests_attempted', 0))}</td></tr>"
            for item in items if isinstance(item, Mapping)
        )
        if lang == "zh-CN":
            return f"""
  <h2 id="read-authorization">未经读证据确认而获授权的读操作</h2>
  <p class="meta">下列读操作没有策略自身的一致读证据，经操作者授权（operator_authorization / operator_blanket）或规范元数据
  （specification_metadata_clearance，不可信的语义证据，不是无副作用的证明）放行。请确认它们确实只读。</p>
  <div style="overflow:auto" role="region" aria-label="获授权的读操作" tabindex="0"><table>
    <thead><tr><th>操作</th><th>authorization_source</th><th>已尝试请求</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>"""
        return f"""
  <h2 id="read-authorization">Read Operations Authorized Without Direct Read Evidence</h2>
  <p class="meta">The operations below lacked primary operationId read evidence and were released via explicit operator
  authorization (operator_authorization / operator_blanket) or specification metadata clearance
  (specification_metadata_clearance, untrusted semantic context rather than proof of side-effect freedom). Verify they are side-effect free.</p>
  <div style="overflow:auto" role="region" aria-label="Authorized read operations" tabindex="0"><table>
    <thead><tr><th>Operation</th><th>authorization_source</th><th>Requests Attempted</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>"""

    @classmethod
    def _rbac_matrix_html(cls, rbac_matrix: Optional[Dict[str, Any]], lang: str = "en") -> str:
        if not rbac_matrix or not isinstance(rbac_matrix, dict):
            return ""
        all_roles: List[str] = []
        for ep_data in rbac_matrix.values():
            roles_map = (ep_data.get("roles") or {}) if isinstance(ep_data, dict) else {}
            if not isinstance(roles_map, dict):
                continue
            for r_name in roles_map:
                if r_name not in all_roles:
                    all_roles.append(r_name)
        if not all_roles:
            return ""
        role_headers = "".join(f"<th>{cls._escape(str(r).upper())}</th>" for r in all_roles)
        baseline_label = "特权基线" if lang == "zh-CN" else "privileged baseline"
        rows = []
        for ep_key, ep_data in sorted(rbac_matrix.items()):
            roles_map = (ep_data.get("roles") or {}) if isinstance(ep_data, dict) else {}
            if not isinstance(roles_map, dict):
                roles_map = {}
            cells = []
            for r_name in all_roles:
                r_info = roles_map.get(r_name)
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
                    badge += f" <small>{baseline_label}</small>"
                elif verdict:
                    badge += f" <small>{cls._escape(str(verdict))}</small>"
                cells.append(f"<td>{badge}</td>")
            rows.append(f"<tr><td><code>{cls._escape(ep_key)}</code></td>{''.join(cells)}</tr>")
        if lang == "zh-CN":
            return f"""
  <h2 id="rbac-matrix">角色权限矩阵（RBAC）</h2>
  <p class="meta">每格为该角色对同一请求得到的响应与结论。VIOLATION 仅在特权角色基线有效、匿名请求被干净拒绝、
  且低权限角色的有效响应包含配置的 private_data_paths 受保护数据时出现；UNPROVEN 表示返回了数据但缺少受保护数据证据，不计为漏洞。</p>
  <div style="overflow:auto" role="region" aria-label="角色权限矩阵，可横向滚动" tabindex="0"><table>
    <thead><tr><th>端点</th>{role_headers}</tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table></div>"""
        return f"""
  <h2 id="rbac-matrix">Role Authorization Matrix (RBAC)</h2>
  <p class="meta">Each cell records that role's response and verdict on the same request. VIOLATION appears only when a
  valid privileged baseline, a clean Anonymous denial, and configured private_data_paths matches in the lower role's
  response all agree; UNPROVEN indicates a valid response without protected-data proof and is not counted as a vulnerability.</p>
  <div style="overflow:auto" role="region" aria-label="Role authorization matrix, horizontally scrollable" tabindex="0"><table>
    <thead><tr><th>Endpoint</th>{role_headers}</tr></thead>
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
        lang: str = "en",
    ) -> str:
        """The complete HTML page around the rendered sections, with a SHA-256 CSP for the inline script."""
        verdict_labels = cls._verdict_labels(lang)
        status_options = "".join(
            f"<option value='{verdict}'>{cls._escape(label)} · {verdict}</option>"
            for verdict, label in verdict_labels.items()
        )
        if lang == "zh-CN":
            ui = {
                "title": "GrantTrace 审计报告",
                "target_label": "目标：",
                "generated_label": "生成时间：",
                "search_label": "搜索端点",
                "search_placeholder": "例如 GET /users",
                "filter_label": "按状态筛选",
                "all_statuses": "全部状态",
                "noscript": "启用浏览器 JavaScript 后可使用搜索和筛选；全部报告内容已保存在此文件中。",
                "initial_count": f"端点结果 {len(results)}/{len(results)} 条 · 确认漏洞 {len(findings)}/{len(findings)} 条",
                "results_h2": "端点结果",
                "results_aria": "端点结果，可横向滚动",
                "th_verdict": "结论",
                "th_check": "检查",
                "th_endpoint": "端点",
                "th_details": "访问与变化说明",
                "no_results": "没有匹配的端点结果。",
                "findings_h2": "确认的漏洞",
                "no_findings": "没有匹配的确认漏洞。",
                "copied_ok": "已复制",
                "copied_fail": "复制失败，请手动选择",
                "copy_btn": "复制 cURL",
                "count_tpl": "端点结果 ${visible.result}/${totals.result} 条 · 确认漏洞 ${visible.finding}/${totals.finding} 条",
            }
        else:
            ui = {
                "title": "GrantTrace Audit Report",
                "target_label": "Target: ",
                "generated_label": "Generated: ",
                "search_label": "Search Endpoints",
                "search_placeholder": "e.g. GET /users",
                "filter_label": "Filter by Verdict",
                "all_statuses": "All verdicts",
                "noscript": "Enable JavaScript for instant search and filtering; all report data is already embedded offline in this file.",
                "initial_count": f"Endpoint results {len(results)}/{len(results)} · Confirmed findings {len(findings)}/{len(findings)}",
                "results_h2": "Endpoint Results",
                "results_aria": "Endpoint results, horizontally scrollable",
                "th_verdict": "Verdict",
                "th_check": "Check",
                "th_endpoint": "Endpoint",
                "th_details": "Authorization & State Evidence",
                "no_results": "No matching endpoint results.",
                "findings_h2": "Confirmed Vulnerabilities",
                "no_findings": "No matching confirmed vulnerabilities.",
                "copied_ok": "Copied",
                "copied_fail": "Copy failed; select manually",
                "copy_btn": "Copy cURL",
                "count_tpl": "Endpoint results ${visible.result}/${totals.result} · Confirmed findings ${visible.finding}/${totals.finding}",
            }

        script_body = f"""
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
          button.textContent = copied ? '{ui["copied_ok"]}' : '{ui["copied_fail"]}';
          resetTimer = setTimeout(() => {{ button.textContent = '{ui["copy_btn"]}'; }}, 2500);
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
        `{ui["count_tpl"]}`;
      document.getElementById('no-matching-results').hidden = !totals.result || visible.result > 0;
      document.getElementById('no-matching-findings').hidden = !totals.finding || visible.finding > 0;
    }}
    search.addEventListener('input', applyFilters);
    filter.addEventListener('change', applyFilters);
    applyFilters();
  }})();
"""
        script_sha256 = base64.b64encode(hashlib.sha256(script_body.encode("utf-8")).digest()).decode("ascii")
        csp = (
            f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_sha256}'; "
            "img-src data:; base-uri 'none'; form-action 'none'"
        )

        document = f"""<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{csp}">
  <title>{ui["title"]}</title>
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
    .index {{ color:#64748b; font-size:12px; }}
    code,pre {{ font-family: ui-monospace, SFMono-Regular, "Cascadia Mono", Consolas, "Liberation Mono", Menlo, monospace; font-size:13px; }}
    code {{ color:#0369a1; overflow-wrap:anywhere; }}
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
    <div><h1>{ui["title"]}</h1>
      <div class="meta">{ui["target_label"]}<strong>{cls._escape(target_url)}</strong></div>
      <div class="meta">{ui["generated_label"]}{cls._escape(generated_at)}</div>
    </div>
    <span class="pill" style="background:#334155">v{cls._escape(__version__)}</span>
  </header>
  <section class="grid">{cards_html}</section>
  {accounting_html}
  {warning_html}
  <div class="filters">
    <label for="endpoint-search">{ui["search_label"]}
      <input id="endpoint-search" type="search" placeholder="{ui["search_placeholder"]}" autocomplete="off">
    </label>
    <label for="verdict-filter">{ui["filter_label"]}
      <select id="verdict-filter"><option value="">{ui["all_statuses"]}</option>{status_options}</select>
    </label>
  </div>
  <noscript><p class="meta">{ui["noscript"]}</p></noscript>
  <p class="meta" id="filter-count" role="status" aria-live="polite">{ui["initial_count"]}</p>
  <h2>{ui["results_h2"]}</h2>
  <div style="overflow:auto" role="region" aria-label="{ui["results_aria"]}" tabindex="0"><table>
    <thead><tr><th>{ui["th_verdict"]}</th><th>{ui["th_check"]}</th><th>{ui["th_endpoint"]}</th><th>{ui["th_details"]}</th></tr></thead>
    <tbody>{results_html}</tbody>
  </table></div>
  <p id="no-matching-results" class="empty" hidden>{ui["no_results"]}</p>
  <h2>{ui["findings_h2"]}</h2>
  {findings_html}
  <p id="no-matching-findings" class="empty" hidden>{ui["no_findings"]}</p>{rbac_html}
</main>
<script>{script_body}</script></body></html>"""
        return document
