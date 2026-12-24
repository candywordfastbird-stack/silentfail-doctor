"""Diagnostic rules.

Each rule is a small, deterministic function that takes normalized inputs and
returns a list of findings with evidence. Rules never guess: when evidence is
missing they either decline or emit a lower-confidence finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ..models import Evidence, EvidenceType, Finding, Severity


STOPWORDS = {
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had", "her",
    "was", "one", "our", "out", "day", "get", "has", "him", "his", "how", "its",
    "may", "new", "now", "old", "see", "two", "who", "boy", "did", "she", "use",
    "her", "oil", "sit", "set", "run", "eat", "far", "sea", "eye", "ago", "off",
    "too", "any", "say", "man", "try", "ask", "end", "why", "let", "put", "say",
    "she", "try", "way", "own", "say", "too", "old", "tell", "very", "when", "come",
    "here", "just", "like", "long", "make", "many", "over", "such", "take", "them",
    "well", "were", "will", "with", "have", "this", "that", "from", "they", "know",
    "been", "good", "much", "some", "time", "very", "what", "would", "there",
    "their", "said", "each", "which", "about", "could", "other", "after", "first",
    "never", "these", "think", "where", "being", "every", "great", "might",
    "shall", "still", "those", "quick", "before", "small", "through", "should",
    "where", "which", "while", "would", "right", "think", "three", "thing",
    "china", "chinese", "us", "usa", "united states", "america", "american",
    "americas", "global", "world", "worldwide", "international", "news",
}


@dataclass
class RuleContext:
    project_root: Path
    config_files: list[Any] = field(default_factory=list)
    log_events: list[Any] = field(default_factory=list)
    state_files: list[Any] = field(default_factory=list)
    task_files: list[Any] = field(default_factory=list)
    custom: dict[str, Any] = field(default_factory=dict)


_CHINESE_RUN = re.compile(r"[\u4e00-\u9fff]{2,}")
_ALNUM_RUN = re.compile(r"[a-z0-9_]+")


def _has_chinese(text: str) -> bool:
    return bool(_CHINESE_RUN.search(str(text)))


def tokenize(text: str) -> list[str]:
    """Split text into normalized tokens, dropping stopwords and short noise.

    Chinese runs of two or more characters are kept whole so that compounds
    such as 芬太尼 or 电池热管理 are not broken into meaningless single
    characters. English and alphanumeric runs are split on non-alphanumeric
    boundaries.
    """
    text = str(text).lower()
    tokens: list[str] = []
    for match in re.finditer(r"[\u4e00-\u9fff]{2,}|[a-z0-9_]+", text):
        chunk = match.group(0)
        if _CHINESE_RUN.fullmatch(chunk):
            tokens.append(chunk)
            continue
        if len(chunk) < 2 or chunk.isdigit() or chunk in STOPWORDS:
            continue
        tokens.append(chunk)
    return tokens


def token_set(text: str) -> set[str]:
    return set(tokenize(text))


def terms_overlap(query: str, term: str) -> bool:
    """Return True when a query term and a filter/code term share meaning.

    For Chinese text we cannot rely on exact token equality, because a query
    such as 电动车电池热管理 and a vocabulary term such as 电池热管理 share
    content without being identical. We therefore fall back to substring
    containment whenever either side contains CJK characters.
    """
    left = str(query).strip().lower()
    right = str(term).strip().lower()
    if not left or not right:
        return False
    if _has_chinese(left) or _has_chinese(right):
        return right in left or left in right
    return bool(token_set(left) & token_set(right))


_QUERY_KEYS = ("queries", "query", "keywords", "search", "search_terms", "topics")
_FILTER_KEYS = (
    "must_all_groups", "must_groups", "filter_groups", "include_groups",
    "must_any", "include", "filters", "match_terms", "required_terms", "topics",
)


def collect_query_terms(config: Any) -> list[str]:
    """Extract query-like terms from a config structure.

    Dict items inside list values are recursed into, so a structure such as
    {"topics": [{"queries": [...]}]} is visited exactly once. The separate
    topics recursion that used to follow this loop has been removed to avoid
    double counting.
    """
    terms: list[str] = []
    if isinstance(config, dict):
        for key in _QUERY_KEYS:
            value = config.get(key)
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, str):
                        terms.append(item)
                    elif isinstance(item, dict):
                        terms.extend(collect_query_terms(item))
            elif isinstance(value, str):
                terms.append(value)
    return terms


def collect_filter_terms(config: Any) -> list[str]:
    """Extract filter-like terms from a config structure."""
    terms: list[str] = []
    if isinstance(config, dict):
        for key in _FILTER_KEYS:
            value = config.get(key)
            if isinstance(value, list):
                for group in value:
                    if isinstance(group, str):
                        terms.append(group)
                    elif isinstance(group, list):
                        terms.extend(str(x) for x in group if isinstance(x, str))
                    elif isinstance(group, dict):
                        terms.extend(collect_filter_terms(group))
            elif isinstance(value, str):
                terms.append(value)
    return terms


def collect_extra_terms(config: Any) -> dict[str, str]:
    """Collect user-supplied extra vocabulary that should extend the code defaults."""
    extra: dict[str, str] = {}
    if isinstance(config, dict):
        raw = config.get("extra_terms") or config.get("vocabulary") or {}
        if isinstance(raw, dict):
            for key, value in raw.items():
                if isinstance(key, str) and isinstance(value, str):
                    extra[key.strip().lower()] = value.strip()
        topics = config.get("topics")
        if isinstance(topics, list):
            for topic in topics:
                if isinstance(topic, dict):
                    extra.update(collect_extra_terms(topic))
        elif isinstance(topics, dict):
            extra.update(collect_extra_terms(topics))
    return extra


def find_config_files(context: RuleContext) -> list[Any]:
    return list(context.config_files)


def aggregate_pipeline(log_events: Iterable[Any]) -> dict[str, dict[str, int]]:
    """Aggregate log events into per-stage input/output/drop counts.

    Each line usually reports one number, so we map it to the most meaningful
    field for that stage rather than trying to read three numbers per line.
    """
    stages: dict[str, dict[str, int]] = {}
    for event in log_events:
        stage = getattr(event, "stage", None) or "unknown"
        bucket = stages.setdefault(stage, {"input": 0, "output": 0, "drop": 0})
        input_count = getattr(event, "input_count", None)
        output_count = getattr(event, "output_count", None)
        drop_count = getattr(event, "drop_count", None)
        if drop_count is not None:
            bucket["drop"] += drop_count
        if output_count is not None and drop_count is None:
            bucket["output"] += output_count
        if input_count is not None and output_count is None and drop_count is None:
            bucket["input"] += input_count
    return stages


def finding(
    rule_id: str,
    severity: Severity,
    score: float,
    confidence: float,
    title: str,
    category: str,
    evidence: list[Evidence],
    impact: str,
    remediation_ids: list[str] | None = None,
    can_auto_fix: bool = False,
    location: str | None = None,
) -> Finding:
    return Finding(
        id=rule_id,
        severity=severity,
        severity_score=max(0.0, min(1.0, score)),
        confidence=max(0.0, min(1.0, confidence)),
        title=title,
        category=category,
        location=location,
        evidence=evidence,
        impact=impact,
        remediation_ids=remediation_ids or [],
        can_auto_fix=can_auto_fix,
    )


def rule_config_001_disjoint_query_filter(context: RuleContext) -> list[Finding]:
    """Detect query terms and filter terms that no longer intersect."""
    findings: list[Finding] = []
    for cfg in find_config_files(context):
        queries = collect_query_terms(cfg.data if hasattr(cfg, "data") else cfg)
        filters = collect_filter_terms(cfg.data if hasattr(cfg, "data") else cfg)
        if not queries or not filters:
            continue
        matched_queries = sum(
            1 for q in queries if any(terms_overlap(q, f) for f in filters)
        )
        matched_filters = sum(
            1 for f in filters if any(terms_overlap(q, f) for q in queries)
        )
        if matched_queries == 0 or matched_filters == 0:
            evidence = [
                Evidence(type=EvidenceType.config, fact=f"queries {len(queries)} 条，命中过滤词 {matched_queries} 条"),
                Evidence(type=EvidenceType.config, fact=f"filters {len(filters)} 条，命中查询词 {matched_filters} 条"),
                Evidence(type=EvidenceType.config, fact="查询词和过滤词没有有效交集"),
            ]
            findings.append(finding(
                "CONFIG-001",
                Severity.high,
                0.82,
                0.95,
                "查询词和过滤词没有有效交集",
                "configuration",
                evidence,
                "抓到的内容可能在过滤层被全部丢弃，表现为程序在跑但一条都不推。",
                remediation_ids=["FIX-001"],
                location=str(getattr(cfg, "path", "config")),
            ))
    return findings


def rule_config_002_vocabulary_drift(context: RuleContext) -> list[Finding]:
    """Detect hardcoded vocabulary that has drifted from the configured topic.

    The rule compares the configured query terms against a baseline vocabulary.
    The baseline comes from extra_terms in the config, or from the filter terms
    that the project already uses. If no baseline exists we cannot prove drift,
    so we stay silent instead of inventing a finding.

    CONFIG-002 is intentionally muted when the baseline shares no tokens with
    the queries at all. That case is CONFIG-001's territory: the filters were
    written for a completely different topic, not a stale copy of the old one.
    """
    findings: list[Finding] = []
    for cfg in find_config_files(context):
        queries = collect_query_terms(cfg.data if hasattr(cfg, "data") else cfg)
        if len(queries) < 2:
            continue
        data = cfg.data if hasattr(cfg, "data") else cfg
        extra = collect_extra_terms(data)
        if extra:
            code_terms: list[str] = list(extra.keys())
            baseline_source = "extra_terms"
        else:
            code_terms = list(collect_filter_terms(data))
            baseline_source = "filters"
        if not code_terms:
            continue
        # Only mute CONFIG-002 when the baseline came from filters and shares
        # nothing with the queries. That case belongs to CONFIG-001: the
        # filters were written for a completely different topic. When the
        # vocabulary was declared explicitly via extra_terms, zero coverage is
        # exactly the drift CONFIG-002 exists to catch.
        if baseline_source == "filters" and not any(
            any(terms_overlap(q, c) for c in code_terms) for q in queries
        ):
            continue
        hits = 0
        for query in queries:
            if any(terms_overlap(query, c) for c in code_terms):
                hits += 1
        coverage = hits / len(queries)
        if coverage < 0.5:
            severity = Severity.high
            score = 0.72
            evidence = [
                Evidence(type=EvidenceType.config, fact=f"查询项 {len(queries)} 条，命中词表 {hits} 条"),
                Evidence(type=EvidenceType.config, fact=f"覆盖率: {coverage:.2f}"),
                Evidence(type=EvidenceType.config, fact="代码词表可能未随配置主题更新"),
            ]
            findings.append(finding(
                "CONFIG-002",
                severity,
                score,
                0.80,
                "硬编码词表与配置主题脱节",
                "configuration",
                evidence,
                "依赖词表的功能可能静默失效，例如去重、打分或聚类。",
                remediation_ids=["FIX-002"],
                location=str(getattr(cfg, "path", "config")),
            ))
    return findings


def rule_runtime_001_zero_output(context: RuleContext) -> list[Finding]:
    """Detect runs where upstream data exists but final output is zero."""
    findings: list[Finding] = []
    pipeline = aggregate_pipeline(context.log_events)
    if not pipeline:
        return findings
    total_input = sum(b["input"] for b in pipeline.values())
    total_output = sum(b["output"] for b in pipeline.values())
    if total_input >= 5 and total_output == 0:
        zero_stages = [name for name, b in pipeline.items() if b["input"] >= 5 and b["output"] == 0]
        first_zero = zero_stages[0] if zero_stages else "unknown"
        evidence = [
            Evidence(type=EvidenceType.runtime, fact=f"总输入: {total_input}"),
            Evidence(type=EvidenceType.runtime, fact=f"总输出: {total_output}"),
            Evidence(type=EvidenceType.runtime, fact=f"首个零输出阶段: {first_zero}"),
        ]
        for name, b in pipeline.items():
            evidence.append(Evidence(
                type=EvidenceType.runtime,
                fact=f"阶段 {name}: 输入 {b['input']} 输出 {b['output']} 丢弃 {b['drop']}",
            ))
        findings.append(finding(
            "RUNTIME-001",
            Severity.high,
            0.80,
            0.90,
            "抓取有数据但最终零产出",
            "runtime",
            evidence,
            "上游有内容，但结果在某一层被全部丢弃，最终不会形成任何推送。",
            remediation_ids=["FIX-003"],
        ))
    return findings


def rule_state_001_dry_run_side_effect(context: RuleContext) -> list[Finding]:
    """Detect dry-run or preview actions that modify persistent state."""
    findings: list[Finding] = []
    pre = context.custom.get("state_hash_before")
    post = context.custom.get("state_hash_after")
    command = context.custom.get("probe_command")
    state_paths = context.custom.get("state_paths") or []
    if not command or pre is None or post is None:
        return findings
    if pre == post:
        return findings
    severity_map = {
        "cursor": Severity.critical,
        "send": Severity.critical,
        "dedup": Severity.high,
        "memory": Severity.high,
        "seen": Severity.high,
        "log": Severity.low,
    }
    # Take the highest severity across all matched files. Iterating in order
    # and letting each file overwrite the previous one made the result depend
    # on argument order: ['log.json', 'cursor.json'] and
    # ['cursor.json', 'log.json'] reported different severities.
    severity_rank = {
        Severity.info: 0, Severity.low: 1, Severity.medium: 2,
        Severity.high: 3, Severity.critical: 4,
    }
    default_severity = Severity.medium
    matched_severities: list[Severity] = []
    for path in state_paths:
        name = Path(path).name.lower()
        for keyword, sev in severity_map.items():
            if keyword in name:
                matched_severities.append(sev)
                break
    matched = (
        max(matched_severities, key=lambda s: severity_rank[s])
        if matched_severities
        else default_severity
    )
    score = 0.85 if matched == Severity.critical else (0.72 if matched == Severity.high else 0.5)
    evidence = [
        Evidence(type=EvidenceType.state, fact=f"命令: {command}"),
        Evidence(type=EvidenceType.state, fact=f"状态文件哈希变化: {pre[:12]} -> {post[:12]}"),
        Evidence(type=EvidenceType.state, fact=f"涉及文件: {', '.join(state_paths) or '未指定'}"),
    ]
    findings.append(finding(
        "STATE-001",
        matched,
        score,
        0.88,
        "预览或试跑动作修改了持久化状态",
        "state",
        evidence,
        "正式运行时这些项目可能已经被标记为已发送或已消费，不会再出现。",
        remediation_ids=["FIX-004"],
        can_auto_fix=False,
    ))
    return findings


def rule_delivery_001_send_chain(context: RuleContext) -> list[Finding]:
    """Detect generated results that never reach the delivery channel.

    A successful send line reports the number of delivered items. A failed send
    line reports an HTTP status code or an error message. We therefore look at
    the send stage events directly rather than only the aggregated count.
    """
    findings: list[Finding] = []
    pipeline = aggregate_pipeline(context.log_events)
    generate = pipeline.get("generate", {"input": 0, "output": 0})
    send_events = [e for e in context.log_events if getattr(e, "stage", None) == "send"]
    delivered = _extract_sent_count(send_events)
    failed = any(_is_send_failure(e) for e in send_events)
    if generate.get("output", 0) >= 2 and (delivered == 0 or failed):
        evidence = [
            Evidence(type=EvidenceType.runtime, fact=f"生成成功: {generate['output']}"),
            Evidence(type=EvidenceType.runtime, fact=f"发送成功: {delivered}"),
            Evidence(type=EvidenceType.runtime, fact="内容已生成但发送链路没有成功确认"),
        ]
        for event in send_events[:3]:
            evidence.append(Evidence(type=EvidenceType.runtime, fact=event.message))
        findings.append(finding(
            "DELIVERY-001",
            Severity.high,
            0.78,
            0.85,
            "结果生成但发送链路失效",
            "delivery",
            evidence,
            "内容已经产生，但渠道、凭据、路由或重试让结果在最后一公里消失。",
            remediation_ids=["FIX-005"],
        ))
    return findings


def _extract_sent_count(send_events: list[Any]) -> int:
    """Extract the number of successfully sent items from send-stage log lines.

    Supports both Chinese (发送 10 条) and English (sent 10 items / delivered 10)
    log formats. English-only projects previously reported zero delivered
    items, which made every healthy English log look like a delivery failure.
    """
    delivered = 0
    patterns = (
        re.compile(r"发送\s*(\d+)\s*条"),
        re.compile(r"sent\s*(\d+)\s*(?:items?|条|records?|messages?)?", re.IGNORECASE),
        re.compile(r"delivered\s*(\d+)\s*(?:items?|条|records?|messages?)?", re.IGNORECASE),
        re.compile(r"pushed\s*(\d+)\s*(?:items?|条|records?|messages?)?", re.IGNORECASE),
        re.compile(r"delivery\s*(?:ok|success|completed).*?(\d+)\s*(?:items?|条)?", re.IGNORECASE),
    )
    for event in send_events:
        message = str(getattr(event, "message", ""))
        for pattern in patterns:
            match = pattern.search(message)
            if match:
                delivered += int(match.group(1))
                break
    return delivered


# HTTP status codes are only treated as a send failure when they appear in a
# status-like context. "发送 500 条" reports a count, not a status, and must
# not be misread as a 500 error.
_SEND_FAILURE_STATUS = re.compile(
    r"(?:返回|status\s*[=:]|http\s*|code\s*[=:])\s*(?:4\d\d|5\d\d)", re.IGNORECASE
)
_SEND_FAILURE_KEYWORDS = (
    "error", "fail", "timeout", "unauthorized", "forbidden",
    "exception", "traceback", "refused", "unreachable",
)


def _is_send_failure(event: Any) -> bool:
    message = str(getattr(event, "message", "")).lower()
    if any(token in message for token in _SEND_FAILURE_KEYWORDS):
        return True
    return bool(_SEND_FAILURE_STATUS.search(message))


def rule_config_003_unreachable_threshold(context: RuleContext) -> list[Finding]:
    """Detect thresholds that can never be reached given historical observations."""
    findings: list[Finding] = []
    for cfg in find_config_files(context):
        data = cfg.data if hasattr(cfg, "data") else cfg
        if not isinstance(data, dict):
            continue
        thresholds = _collect_thresholds(data)
        if not thresholds:
            continue
        observations = context.custom.get("metric_observations") or {}
        for label, threshold in thresholds.items():
            values = observations.get(label) or observations.get(label.rsplit(".", 1)[-1])
            if not values or len(values) < 5:
                continue
            feasible = sum(1 for v in values if v >= threshold) / len(values)
            if feasible == 0:
                evidence = [
                    Evidence(type=EvidenceType.config, fact=f"阈值: {threshold}"),
                    Evidence(type=EvidenceType.config, fact=f"历史样本: {len(values)} 条"),
                    Evidence(type=EvidenceType.config, fact=f"可达比例: {feasible:.2f}"),
                ]
                findings.append(finding(
                    "CONFIG-003",
                    Severity.medium,
                    0.55,
                    0.82,
                    "阈值在历史数据中不可能达到",
                    "configuration",
                    evidence,
                    "过滤或告警条件永远不会被满足，表现为静默跳过。",
                    remediation_ids=["FIX-006"],
                    location=str(getattr(cfg, "path", "config")),
                ))
    return findings


def rule_config_004_silent_fallback(context: RuleContext) -> list[Finding]:
    """Detect configuration keys that are never read, or reads that fall back to defaults."""
    findings: list[Finding] = []
    for cfg in find_config_files(context):
        data = cfg.data if hasattr(cfg, "data") else cfg
        if not isinstance(data, dict):
            continue
        read_keys = set(context.custom.get("read_keys") or [])
        if not read_keys:
            continue
        declared = _flatten_keys(data)
        unused = sorted(declared - read_keys)
        missing = sorted(read_keys - declared)
        if unused or missing:
            facts: list[str] = []
            if unused:
                facts.append(f"配置中存在但未被读取的键: {', '.join(unused[:8])}")
            if missing:
                facts.append(f"代码读取但配置中未声明的键: {', '.join(missing[:8])}")
            evidence = [Evidence(type=EvidenceType.config, fact=f) for f in facts]
            findings.append(finding(
                "CONFIG-004",
                Severity.medium,
                0.50,
                0.75,
                "配置键可能未被读取，存在静默回退",
                "configuration",
                evidence,
                "程序可能在使用默认值而不是用户配置的值，或配置键名写错后被忽略。",
                remediation_ids=["FIX-007"],
                location=str(getattr(cfg, "path", "config")),
            ))
    return findings


def _collect_thresholds(data: dict[str, Any], prefix: str = "") -> dict[str, int | float]:
    thresholds: dict[str, int | float] = {}
    threshold_keys = {
        "threshold", "min_score", "max_score", "min_severity", "min_count",
        "max_items", "limit", "min_relevance", "score_threshold",
    }
    for key, value in data.items():
        # bool is a subclass of int in Python, so ``limit_enabled: true`` would
        # otherwise be collected as a threshold of 1.
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and any(t in key.lower() for t in threshold_keys)
        ):
            thresholds[f"{prefix}{key}" if prefix else key] = value
        elif isinstance(value, dict):
            thresholds.update(_collect_thresholds(value, f"{prefix}{key}."))
    return thresholds


def _flatten_keys(data: dict[str, Any], prefix: str = "") -> set[str]:
    """Return only leaf keys.

    Including parent keys such as ``digest`` when the config has
    ``digest.max_items`` produced false positives: the program reads the
    nested key, so the parent is implicitly consumed, but the set difference
    still flagged it as unused.
    """
    keys: set[str] = set()
    for key, value in data.items():
        full = f"{prefix}{key}" if prefix else key
        if isinstance(value, dict):
            keys.update(_flatten_keys(value, f"{full}."))
        else:
            keys.add(full)
    return keys


def rule_config_005_unparseable(context: RuleContext) -> list[Finding]:
    """Report configuration files that could not be parsed.

    A malformed file is itself a silent failure: the program may fall back to
    defaults, skip the file, or crash at startup without the user ever seeing
    an explanation. This rule makes that visible instead.
    """
    findings: list[Finding] = []
    for cfg in context.config_files:
        if getattr(cfg, "format", None) != "unparseable":
            continue
        error = getattr(cfg, "error", None) or "未知解析错误"
        evidence = [
            Evidence(type=EvidenceType.config, fact=f"文件: {getattr(cfg, 'path', '?')}"),
            Evidence(type=EvidenceType.config, fact=f"解析错误: {error}"),
            Evidence(type=EvidenceType.config, fact="该文件无法被解析，程序可能使用了默认值或直接跳过"),
        ]
        findings.append(finding(
            "CONFIG-005",
            Severity.high,
            0.85,
            0.95,
            "配置文件无法解析",
            "configuration",
            evidence,
            "格式错误的配置不会报错，只会让程序静默使用默认值或跳过该文件。",
            remediation_ids=["FIX-008"],
            location=str(getattr(cfg, "path", "config")),
        ))
    return findings


ALL_RULES = [
    rule_config_001_disjoint_query_filter,
    rule_config_002_vocabulary_drift,
    rule_runtime_001_zero_output,
    rule_state_001_dry_run_side_effect,
    rule_delivery_001_send_chain,
    rule_config_003_unreachable_threshold,
    rule_config_004_silent_fallback,
    rule_config_005_unparseable,
]


# Public catalog of rule IDs. These are the IDs that appear on findings, and
# they are what agents and humans ask about, so they are exposed separately
# from the internal function names.
RULE_CATALOG: dict[str, dict[str, str]] = {
    "CONFIG-001": {"function": "rule_config_001_disjoint_query_filter", "title": "查询词和过滤词没有有效交集"},
    "CONFIG-002": {"function": "rule_config_002_vocabulary_drift", "title": "硬编码词表与配置主题脱节"},
    "CONFIG-003": {"function": "rule_config_003_unreachable_threshold", "title": "阈值在历史数据中不可能达到"},
    "CONFIG-004": {"function": "rule_config_004_silent_fallback", "title": "配置键可能未被读取，存在静默回退"},
    "CONFIG-005": {"function": "rule_config_005_unparseable", "title": "配置文件无法解析"},
    "RUNTIME-001": {"function": "rule_runtime_001_zero_output", "title": "抓取有数据但最终零产出"},
    "STATE-001": {"function": "rule_state_001_dry_run_side_effect", "title": "预览或试跑动作修改了持久化状态"},
    "DELIVERY-001": {"function": "rule_delivery_001_send_chain", "title": "结果生成但发送链路失效"},
}


def rule_catalog() -> list[dict[str, str]]:
    """Return the rule catalog ordered by ID, for tools/list and --rules-list."""
    return [
        {"id": rule_id, "function": entry["function"], "title": entry["title"]}
        for rule_id, entry in sorted(RULE_CATALOG.items())
    ]


def explain_rule(rule_id: str) -> dict[str, str] | None:
    """Return catalog entry plus the rule docstring, or None if unknown."""
    key = rule_id.strip().upper()
    entry = RULE_CATALOG.get(key)
    if entry is None:
        return None
    func = globals().get(entry["function"])
    doc = (func.__doc__ if func is not None else "") or ""
    return {
        "id": key,
        "function": entry["function"],
        "title": entry["title"],
        "doc": doc.strip(),
    }


def run_all_rules(context: RuleContext, enabled: list[str] | None = None) -> list[Finding]:
    # ``enabled`` accepts rule IDs (CONFIG-001), function names
    # (RULE_CONFIG_001_...), or both. Normalising against RULE_CATALOG means
    # callers can use the IDs that actually appear on findings.
    if enabled:
        wanted = set()
        for item in enabled:
            key = item.strip().upper()
            wanted.add(key)
            if key in RULE_CATALOG:
                wanted.add(RULE_CATALOG[key]["function"].upper())
        enabled_set = wanted
    else:
        enabled_set = {rule.__name__.upper() for rule in ALL_RULES}
    findings: list[Finding] = []
    for rule in ALL_RULES:
        rule_id = rule.__name__.upper()
        if rule_id not in enabled_set:
            continue
        try:
            findings.extend(rule(context))
        except Exception as exc:  # pragma: no cover - defensive
            findings.append(finding(
                f"INTERNAL-{rule_id}",
                Severity.medium,
                0.30,
                0.50,
                f"规则 {rule_id} 执行失败",
                "internal",
                [Evidence(type=EvidenceType.runtime, fact=f"异常: {exc}")],
                "规则本身出错，需要人工排查，不应作为诊断结论。",
            ))
    return findings