"""Generate the 60 脱敏 fixture set for SilentFail Doctor.

Run with: python fixtures/_generate.py

Each fixture is written under fixtures/<category>/case-NNN-<tag>.<ext> and a
matching .expect.json records what the rule engine should produce. The
expectation file is the source of truth for the regression runner.

Fixtures are organised as bad/good PAIRS sharing a pair number, so that the
canonical examples referenced by the unit, golden and CLI tests keep stable
names:

    config-coupling        case-001-bad.json / case-001-good.json
    hardcoded-vocabulary   case-002-bad.json / case-002-good.json
    zero-output            case-003-bad.log  / case-003-good.log
    delivery-failure       case-005-bad.log  / case-005-good.log
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def write(category: str, name: str, body: str, expect: dict) -> None:
    directory = ROOT / category
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(body, encoding="utf-8")
    (directory / (name.rsplit(".", 1)[0] + ".expect.json")).write_text(
        json.dumps(expect, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def expect(findings: list[str], not_findings: list[str], severity: str | None = None, context: dict | None = None) -> dict:
    payload = {
        "must_find": findings,
        "must_not_find": not_findings,
        "severity": severity,
    }
    if context:
        payload["context"] = context
    return payload


def config_pair(index: int, queries: list[str], filters: list[str]) -> None:
    """One CONFIG-001 pair: bad = disjoint filters, good = overlapping filters."""
    bad = {
        "topics": [{
            "label": f"topic-{index}",
            "queries": queries,
            "must_all_groups": [[filters[0]], [filters[1]]],
        }]
    }
    good = {
        "topics": [{
            "label": f"topic-{index}",
            "queries": queries,
            "must_all_groups": [[queries[0].split()[0]], [queries[1]]],
        }]
    }
    write("config-coupling", f"case-{index:03d}-bad.json", json.dumps(bad, ensure_ascii=False, indent=2),
          expect(["CONFIG-001"], ["CONFIG-002", "RUNTIME-001", "DELIVERY-001"]))
    write("config-coupling", f"case-{index:03d}-good.json", json.dumps(good, ensure_ascii=False, indent=2),
          expect([], ["CONFIG-001", "CONFIG-002"]))


# ---------------------------------------------------------------------------
# CONFIG-001: query-filter disjoint (6 pairs = 12 cases + 4 edge cases)
# ---------------------------------------------------------------------------

CONFIG_001_PAIRS = [
    (["semiconductor export controls", "半导体出口管制"], ["fentanyl", "trump"]),
    (["supply chain disruption", "供应链中断"], ["logistics", "物流"]),
    (["open source model release", "开源模型发布"], ["kernel", "内核"]),
    (["hiring remote engineers", "远程招聘工程师"], ["career", "职位"]),
    (["weather forecast rain", "降雨天气预报"], ["sports", "运动"]),
    (["energy storage battery", "储能电池技术"], ["agriculture", "农业"]),
]

for index, (queries, filters) in enumerate(CONFIG_001_PAIRS, start=1):
    config_pair(index, queries, filters)

# Edge cases for CONFIG-001
write("config-coupling", "case-007-empty-queries.json", json.dumps({
    "topics": [{"label": "empty", "queries": [], "must_all_groups": [["a"]]}]
}, ensure_ascii=False, indent=2), expect([], ["CONFIG-001"]))
write("config-coupling", "case-008-single-query.json", json.dumps({
    "topics": [{"label": "single", "queries": ["only one term"], "must_all_groups": [["other"]]}]
}, ensure_ascii=False, indent=2), expect(["CONFIG-001"], ["CONFIG-002", "RUNTIME-001"]))
write("config-coupling", "case-009-no-filters.json", json.dumps({
    "topics": [{"label": "nofilter", "queries": ["alpha beta"]}]
}, ensure_ascii=False, indent=2), expect([], ["CONFIG-001"]))
write("config-coupling", "case-010-partial-overlap.json", json.dumps({
    "topics": [{
        "label": "partial",
        "queries": ["cloud computing platform", "云计算平台"],
        "must_all_groups": [["cloud", "云"], ["platform", "平台"]],
    }]
}, ensure_ascii=False, indent=2), expect([], ["CONFIG-001"]))


# ---------------------------------------------------------------------------
# CONFIG-002: hardcoded vocabulary drift (5 pairs = 10 cases + 2 edge cases)
# ---------------------------------------------------------------------------

VOCAB_PAIRS = [
    (["quantum computing error correction", "量子计算纠错"],
     ["error correction", "纠错"], ["photon source", "光子源"]),
    (["ev battery thermal management", "电动车电池热管理"],
     ["thermal management", "电池热管理"], ["cooling system", "冷却系统"]),
    (["semiconductor cad tool", "半导体 cad 工具"],
     ["cad tool", "半导体工具"], ["layout engine", "版图引擎"]),
    (["drone navigation system", "无人机导航系统"],
     ["navigation system", "无人机系统"], ["altitude hold", "高度保持"]),
    (["robotic arm control", "机械臂控制"],
     ["arm control", "机械臂控制"], ["gripper motor", "夹爪电机"]),
]

for index, (queries, current, stale) in enumerate(VOCAB_PAIRS, start=1):
    bad = {
        "topics": [{
            "label": f"vocab-{index}",
            "queries": queries,
            "must_all_groups": [[current[0]], [current[1]]],
            "extra_terms": {stale[0]: stale[0], stale[1]: stale[1]},
        }]
    }
    good = {
        "topics": [{
            "label": f"vocab-{index}",
            "queries": queries,
            "must_all_groups": [[current[0]], [current[1]]],
            "extra_terms": {current[0]: current[0], current[1]: current[1]},
        }]
    }
    write("hardcoded-vocabulary", f"case-{index:03d}-bad.json", json.dumps(bad, ensure_ascii=False, indent=2),
          expect(["CONFIG-002"], ["CONFIG-001", "RUNTIME-001"]))
    write("hardcoded-vocabulary", f"case-{index:03d}-good.json", json.dumps(good, ensure_ascii=False, indent=2),
          expect([], ["CONFIG-002"]))

# Edge cases
write("hardcoded-vocabulary", "case-006-no-baseline.json", json.dumps({
    "topics": [{"label": "none", "queries": ["alpha", "beta"]}]
}, ensure_ascii=False, indent=2), expect([], ["CONFIG-002"]))
write("hardcoded-vocabulary", "case-007-single-query.json", json.dumps({
    "topics": [{"label": "single", "queries": ["only one term"], "extra_terms": {"only": "only"}}]
}, ensure_ascii=False, indent=2), expect([], ["CONFIG-002"]))


# ---------------------------------------------------------------------------
# RUNTIME-001: zero output (5 pairs = 10 cases)
# ---------------------------------------------------------------------------

ZERO_PAIRS = [
    (["2026-12-23T08:00:01 [fetch] 抓到 64 条",
      "2026-12-23T08:00:02 [parse] 解析 64 条",
      "2026-12-23T08:00:03 [filter] 过滤后 0 条",
      "2026-12-23T08:00:04 [dedup] 去重后 0 条",
      "2026-12-23T08:00:05 [generate] 生成 0 条",
      "2026-12-23T08:00:06 [send] 发送 0 条"],
     ["2026-12-23T08:00:01 [fetch] 抓到 64 条",
      "2026-12-23T08:00:02 [parse] 解析 64 条",
      "2026-12-23T08:00:03 [filter] 过滤后 52 条",
      "2026-12-23T08:00:04 [dedup] 去重后 48 条",
      "2026-12-23T08:00:05 [generate] 生成 12 条",
      "2026-12-23T08:00:06 [send] 发送 12 条"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 120 条",
      "2026-12-23T08:00:02 [parse] 解析 120 条",
      "2026-12-23T08:00:03 [filter] 过滤后 0 条",
      "2026-12-23T08:00:04 [send] 发送 0 条"],
     ["2026-12-23T08:00:01 [fetch] 抓到 120 条",
      "2026-12-23T08:00:02 [parse] 解析 120 条",
      "2026-12-23T08:00:03 [filter] 过滤后 90 条",
      "2026-12-23T08:00:04 [send] 发送 90 条"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 40 条",
      "2026-12-23T08:00:02 [parse] 解析 40 条",
      "2026-12-23T08:00:03 [filter] 过滤后 0 条",
      "2026-12-23T08:00:04 [dedup] 去重后 0 条",
      "2026-12-23T08:00:05 [generate] 生成 0 条",
      "2026-12-23T08:00:06 [send] 发送 0 条"],
     ["2026-12-23T08:00:01 [fetch] 抓到 40 条",
      "2026-12-23T08:00:02 [parse] 解析 40 条",
      "2026-12-23T08:00:03 [filter] 过滤后 31 条",
      "2026-12-23T08:00:04 [dedup] 去重后 28 条",
      "2026-12-23T08:00:05 [generate] 生成 9 条",
      "2026-12-23T08:00:06 [send] 发送 9 条"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 7 条",
      "2026-12-23T08:00:02 [parse] 解析 7 条",
      "2026-12-23T08:00:03 [filter] 过滤后 0 条",
      "2026-12-23T08:00:04 [send] 发送 0 条"],
     ["2026-12-23T08:00:01 [fetch] 抓到 7 条",
      "2026-12-23T08:00:02 [parse] 解析 7 条",
      "2026-12-23T08:00:03 [filter] 过滤后 5 条",
      "2026-12-23T08:00:04 [send] 发送 5 条"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 90 条",
      "2026-12-23T08:00:02 [parse] 解析 90 条",
      "2026-12-23T08:00:03 [filter] 过滤后 0 条",
      "2026-12-23T08:00:04 [generate] 生成 0 条",
      "2026-12-23T08:00:05 [send] 发送 0 条"],
     ["2026-12-23T08:00:01 [fetch] 抓到 90 条",
      "2026-12-23T08:00:02 [parse] 解析 90 条",
      "2026-12-23T08:00:03 [filter] 过滤后 60 条",
      "2026-12-23T08:00:04 [generate] 生成 15 条",
      "2026-12-23T08:00:05 [send] 发送 15 条"]),
]

for index, (bad_lines, good_lines) in enumerate(ZERO_PAIRS, start=1):
    write("zero-output", f"case-{index:03d}-bad.log", "\n".join(bad_lines) + "\n",
          expect(["RUNTIME-001"], ["DELIVERY-001"]))
    write("zero-output", f"case-{index:03d}-good.log", "\n".join(good_lines) + "\n",
          expect([], ["RUNTIME-001", "DELIVERY-001"]))


# ---------------------------------------------------------------------------
# STATE-001: dry-run side effect (8 cases)
# ---------------------------------------------------------------------------

STATE_CASES = [
    ("cursor", True, "critical"),
    ("send-state", True, "critical"),
    ("dedup-store", True, "high"),
    ("memory-log", True, "high"),
    ("seen-records", True, "high"),
    ("plain-log", True, "low"),
    ("unchanged", False, None),
    ("empty-state", False, None),
]

for index, (suffix, should_fire, severity) in enumerate(STATE_CASES, start=1):
    before = "0" * 64
    after = "1" * 64 if should_fire else before
    body = json.dumps({"case": suffix}, ensure_ascii=False, indent=2)
    write("dry-run-side-effect", f"case-{index:03d}.json", body,
          expect(["STATE-001"] if should_fire else [], ["CONFIG-001"], severity, {
              "state_hash_before": before,
              "state_hash_after": after,
              "state_paths": [f"{suffix}.json"],
              "probe_command": "python main.py --dry-run",
          }))


# ---------------------------------------------------------------------------
# DELIVERY-001: send chain failure (5 pairs = 10 cases)
# ---------------------------------------------------------------------------

DELIVERY_PAIRS = [
    (["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 0 条",
      "2026-12-23T08:00:05 [send] webhook 返回 401"],
     ["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 8 条",
      "2026-12-23T08:00:05 [send] webhook 返回 200"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 0 条",
      "2026-12-23T08:00:05 [send] webhook 返回 500"],
     ["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 8 条",
      "2026-12-23T08:00:05 [send] webhook 返回 200"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 0 条",
      "2026-12-23T08:00:05 [send] error timeout"],
     ["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 8 条",
      "2026-12-23T08:00:05 [send] webhook 返回 200"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 0 条",
      "2026-12-23T08:00:05 [send] webhook 返回 403"],
     ["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 8 条",
      "2026-12-23T08:00:05 [send] webhook 返回 200"]),
    (["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 0 条",
      "2026-12-23T08:00:05 [send] webhook 返回 401"],
     ["2026-12-23T08:00:01 [fetch] 抓到 30 条",
      "2026-12-23T08:00:02 [parse] 解析 30 条",
      "2026-12-23T08:00:03 [filter] 过滤后 20 条",
      "2026-12-23T08:00:04 [generate] 生成 8 条",
      "2026-12-23T08:00:05 [send] 发送 8 条",
      "2026-12-23T08:00:05 [send] webhook 返回 200"]),
]

for index, (bad_lines, good_lines) in enumerate(DELIVERY_PAIRS, start=1):
    write("delivery-failure", f"case-{index:03d}-bad.log", "\n".join(bad_lines) + "\n",
          expect(["DELIVERY-001"], ["RUNTIME-001"]))
    write("delivery-failure", f"case-{index:03d}-good.log", "\n".join(good_lines) + "\n",
          expect([], ["RUNTIME-001", "DELIVERY-001"]))


# ---------------------------------------------------------------------------
# CONFIG-003: unreachable threshold (6 cases)
# ---------------------------------------------------------------------------

THRESHOLD_CASES = [
    ("impossible", {"min_score": 95}, [10, 12, 11, 9, 8, 10], True),
    ("barely-reachable", {"min_score": 12}, [10, 12, 11, 9, 8, 12], False),
    ("no-observations", {"min_score": 50}, [], False),
    ("few-observations", {"min_score": 50}, [10, 12], False),
    ("reachable", {"min_score": 5}, [10, 12, 11, 9, 8, 10], False),
    ("mixed", {"min_score": 11}, [10, 12, 11, 9, 8, 12, 10, 9, 11, 12, 10], False),
]

for index, (name, thresholds, observations, should_fire) in enumerate(THRESHOLD_CASES, start=1):
    body = json.dumps({"thresholds": thresholds}, ensure_ascii=False, indent=2)
    write("threshold", f"case-{index:03d}.json", body,
          expect(["CONFIG-003"] if should_fire else [], ["CONFIG-001"], "medium" if should_fire else None,
                 {"metric_observations": {"min_score": observations}}))


# ---------------------------------------------------------------------------
# CONFIG-004: silent config fallback (6 cases)
# ---------------------------------------------------------------------------

FALLBACK_CASES = [
    ("unused-key", {"min_severity": 2}, ["min_severity", "max_items"], True),
    ("typo-key", {"minimum_severity": 2}, ["minimum_severity", "min_severity"], True),
    ("nested-unused", {"digest": {"max_items": 10}}, ["digest.max_items", "limit"], True),
    ("all-used", {"min_severity": 2}, ["min_severity"], False),
    ("no-config", {}, ["min_severity"], False),
    ("empty-config", {"topic": "news"}, ["topic"], False),
]

for index, (name, data, read_keys, should_fire) in enumerate(FALLBACK_CASES, start=1):
    body = json.dumps(data, ensure_ascii=False, indent=2)
    write("config-fallback", f"case-{index:03d}.json", body,
          expect(["CONFIG-004"] if should_fire else [], ["CONFIG-001"], "medium" if should_fire else None,
                 {"read_keys": read_keys}))


print("fixtures generated")