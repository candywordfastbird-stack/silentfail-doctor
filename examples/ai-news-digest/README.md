# Real-world demo: AI news digest

This is a de-identified, offline reproduction of a common personal automation failure.

The job fetches AI news every morning, filters the articles, builds a digest, and sends it
to WeChat. It never crashes. Its log has a clean exit path. The user still receives nothing.

## Run the diagnosis

From the repository root:

```bash
silentfail-doctor doctor examples/ai-news-digest \
  --config examples/ai-news-digest/config.yaml \
  --logs examples/ai-news-digest/logs/run.log \
  --format terminal
```

Expected exit code: `2` because the diagnosis contains a high-severity finding.

The important part of the output looks like this:

```text
状态：silent-failure

[HIGH] CONFIG-001 查询词和过滤词没有有效交集
  位置：.../examples/ai-news-digest/config.yaml
  置信度：0.83
  证据：queries 3 条，命中过滤词 0 条
  证据：filters 2 条，命中查询词 0 条
  证据：查询词和过滤词没有有效交集
  影响：抓到的内容可能在过滤层被全部丢弃，表现为程序在跑但一条都不推。

[HIGH] RUNTIME-001 抓取有数据但最终零产出
  位置：未知
  置信度：0.81
  证据：总输入: 84
  证据：总输出: 0
  证据：首个零输出阶段: fetch
  证据：阶段 filter: 输入 0 输出 0 丢弃 42
  影响：上游有内容，但结果在某一层被全部丢弃，最终不会形成任何推送。
```

The exact duration and absolute path can vary by machine. The demo currently reports
`total input: 84` because both the fetch and parse stages report the 42 upstream items;
the filter stage is the decisive evidence with `drop: 42`. The diagnosis should identify
both the configuration cause and the runtime symptom.

## What actually went wrong

The feeds work. Parsing works. The failure is the configuration coupling:

- The query is about large language models, AI agents, and artificial intelligence.
- The filter requires the same article to contain both `fentanyl` and `trump`.
- No article can satisfy the intended AI-news topic and those unrelated required groups.
- Forty-two fetched articles are therefore dropped before digest generation.
- The sender reports zero items, so there is nothing to deliver.

This is why a process monitor alone misses the problem. The process is healthy from its own
point of view. SilentFail Doctor connects the configuration to the observed pipeline and turns
the absence of output into an evidence-backed finding.

## Try JSON or Markdown output

```bash
silentfail-doctor doctor examples/ai-news-digest \
  --config examples/ai-news-digest/config.yaml \
  --logs examples/ai-news-digest/logs/run.log \
  --format markdown \
  --output /tmp/ai-news-digest-report.md
```

The report includes the two findings, evidence, impact, and a remediation suggestion without
reading a network endpoint or modifying the demo files.
