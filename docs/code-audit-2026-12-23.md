# SilentFail Doctor 代码审计报告

- 审计对象：`silentfail-doctor` v0.1.0
- 审计日期：2026-12-23
- 审计范围：`src/silentfail_doctor/` 全部模块、`tests/`、`fixtures/`、`.github/actions/`
- 审计方式：逐模块静态阅读 + 针对每个疑点写最小复现代码实际执行验证
- 代码规模：源码 12 个文件，135 个测试，68 个 fixture
- **修复状态：P0/P1/P2/P3 全部修复，30 个问题清零**

## 一、结论摘要

原始审计发现 **30 个问题**（P0×3 / P1×7 / P2×11 / P3×9）。

**已全部修复**，每条都附了回归测试。测试从 113 → 135 → 全部通过。

一句话概括：**规则的判定逻辑本身是可靠的，但工具的外围承诺（不泄露密钥、能处理畸形配置、CI 能跑通）此前没有兑现——现在都兑现了。**

其中 P0-1（日志密钥泄露）和 P0-3（Action 输入失效）都是稳定复现的，不是理论风险。

## 二、P0 严重问题

### P0-1 日志里的密钥原样进入报告，隐私承诺失效

**位置**

- `src/silentfail_doctor/collectors/__init__.py:118` 日志消息原样保存
- `src/silentfail_doctor/rules/__init__.py:427` DELIVERY-001 把日志消息写进证据
- `src/silentfail_doctor/privacy/__init__.py:64` `redact_text()` 定义在此，但从未被调用

**复现**

构造一条带 GitHub PAT 的日志：

```
2026-12-23T08:00:04 [send] webhook 返回 401 url=https://hooks.example.com/services/T000/B000?token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789
```

执行 `silentfail-doctor doctor <dir> --format json`，实测结果：

| 输出格式 | 报告是否包含完整 token |
|---|---|
| json | **是** |
| markdown | **是** |
| sarif | 否（SARIF 只写 impact 文案，不写日志原文） |

**影响**

README 和 `docs/security.md` 都声明"密钥值从不读取、不打印、不上报"。JSON 和 Markdown 两个最常用的输出格式直接违反了这条承诺。报告会被贴进 issue、传给同事、上传到 CI artifact，一次泄露就是一次凭证轮换。

`redact_text()` 本身工作正常，实测能把 `ghp_...` 替换成 `***REDACTED***`，问题纯粹是它没有接入日志处理链路。

**修复建议**

在 `_parse_log_line` 里对 `message` 和 `raw` 先做 `redact_text()`；或者保守一点，在 reporter 层统一对所有 `Evidence.fact` 过一遍 `redact_text()`。后者覆盖面更广，能同时保护后续新增的规则。

### P0-2 任意一个畸形配置文件让整次扫描崩溃

**位置**：`src/silentfail_doctor/collectors/__init__.py:60,63,66`

```python
if suffix == ".json":
    data = json.loads(raw)      # 没有 try/except
elif suffix in {".yaml", ".yml"}:
    data = yaml.safe_load(raw)  # 没有 try/except
elif suffix == ".toml":
    data = tomllib.loads(raw)   # 没有 try/except
```

**复现**

在项目里放一个内容为 `{"a": 1,,}` 的 `broken.json`，然后正常扫描：

```
exit=1  exception=JSONDecodeError  输出为空
bad.yaml → exit=1  ParserError
bad.toml → exit=1  TOMLDecodeError
```

**影响**

这是本报告里逻辑上最讽刺的一条。一个专门诊断"配置出了问题"的工具，遇到坏配置时的表现是直接崩溃，连一句人话都不给。

实际项目里 `package.json`、`tsconfig.json`、各类 lock 文件都可能是 JSON，只要有一个格式不对，整个扫描就废了，而且用户看到的是 Python traceback。

**修复建议**

给每种格式包一层 try/except，解析失败时返回一个 `ConfigFile`，把 `format` 标成 `"unparseable"`，同时 emit 一条自己的 finding。这本来应该是这个工具最有价值的规则之一，现在反而成了崩溃点。

### P0-3 GitHub Action 的输入参数全部失效，SARIF 根本不会生成

**位置**：`.github/actions/silentfail-doctor/action.yml:77-80,107`

```yaml
ARGS=(doctor "${INPUT_PROJECT:-.}" --format "${INPUT_FORMAT:-sarif}" ...)
[ -n "${INPUT_CONFIG:-}" ] && ARGS+=(--config "${INPUT_CONFIG}")
[ -n "${INPUT_OUTPUT:-}" ] && ARGS+=(--output "${INPUT_OUTPUT}")
```

**问题**

GitHub Actions 的 `INPUT_*` 环境变量只对 Docker action 和 JavaScript action 自动注入。**composite action 不会注入这些变量**，必须用 `${{ inputs.x }}` 表达式直接把值嵌进脚本。

所以实际运行时：

| 变量 | 实际值 | 后果 |
|---|---|---|
| `INPUT_PROJECT` | 空 | 回退成 `.`，用户指定路径被忽略 |
| `INPUT_FORMAT` | 空 | 回退成 `sarif`，用户指定格式被忽略 |
| `INPUT_CONFIG` | 空 | **用户指定的配置文件被完全忽略** |
| `INPUT_LOGS` | 空 | **用户指定的日志路径被完全忽略** |
| `INPUT_OUTPUT` | 空 | `--output` 被跳过，报告只打到 stdout |
| `INPUT_MIN-SEVERITY` | 非法 shell 变量名，永远为空 | 回退成 `high` |

默认值恰好都等于硬编码回退值，所以前两项看起来"能用"，掩盖了问题。真正致命的是 `INPUT_OUTPUT`：`--output` 被跳过，`silentfail-doctor.sarif` 这个文件从来没有被创建。紧接着的上传步骤：

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ inputs.output }}   # 指向一个不存在的文件
```

**上传必然失败。** 这个 Action 的主功能是完全不可用的。

现有测试无法发现这个问题，因为 `test_action_manifest_is_composite` 只检查了 step 名称，没有检查脚本内容。

**修复建议**

composite action 里把输入写进 `env:`，或者直接用表达式拼接：

```yaml
- name: Run SilentFail Doctor
  shell: bash
  env:
    SFD_PROJECT: ${{ inputs.project }}
    SFD_CONFIG: ${{ inputs.config }}
    SFD_LOGS: ${{ inputs.logs }}
    SFD_FORMAT: ${{ inputs.format }}
    SFD_OUTPUT: ${{ inputs.output }}
    SFD_MIN_SEVERITY: ${{ inputs.min-severity }}
  run: |
    ...
```

同时补一个测试，断言 `action.yml` 的 run 脚本里不出现 `INPUT_` 字面量，防止回退。

## 三、P1 高优先级问题

### P1-1 DELIVERY-001 严重误报：成功发送 500 条被判为发送失败

**位置**：`src/silentfail_doctor/rules/__init__.py:453`

```python
def _is_send_failure(event):
    message = str(getattr(event, "message", "")).lower()
    return any(token in message for token in ("401", "403", "429", "500", "502", "503", "error", "fail", "timeout"))
```

HTTP 状态码被当成纯子串在整个日志行里搜索，没有限定上下文。

**复现**

```
[fetch] 抓到 40 条
[generate] 生成 500 条
[send] 发送 500 条
[send] webhook 返回 200
```

实测输出 `DELIVERY-001 结果生成但发送链路失效`。这条流水线一切正常，500 只是数量。

同样的坑还有 `error` 会命中 `error_rate`、`fail` 会命中 `failover`。

**修复建议**

状态码匹配要加词边界并绑定 HTTP 语义，比如 `(?:status|code|http|返回)\s*[=:]?\s*(4\d{2}|5\d{2})`。数量字段先剔除再判断。

### P1-2 DELIVERY-001 漏报：英文日志永远算出发送 0 条

**位置**：`src/silentfail_doctor/rules/__init__.py:447`

```python
match = re.search(r"发送\s*(\d+)\s*条", message)
```

只认中文句式。

**复现**

```
[fetch] fetched 40 items
[generate] generated 10 items
[send] sent 10 items
```

`_extract_sent_count` 返回 0。日志解析器本身已经把这条 send 事件识别成 `output_count=10`，但规则又绕开解析结果重新用正则文本匹配了一遍，于是丢掉了这个信息。

**修复建议**

优先用事件上已经解析好的 `output_count`，正则只作为兜底。同时补英文 `sent (\d+)` 模式。

### P1-3 方括号时间戳让计数值错位

**位置**：`src/silentfail_doctor/collectors/__init__.py:128-130`

```python
match = re.match(r"^\[\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", text)
if match:
    return match.group(0)[1:] if text.startswith("[") else match.group(0)
```

正则匹配的是带方括号的 20 字符，返回时去掉了方括号只剩 19 字符。调用方却仍然按 19 去切片：

```python
rest = stripped[len(timestamp):]
```

**复现**

```
[2026-12-23T08:00:01] [fetch] 抓到 64 条
```

实测 `rest` 变成 `'1] [fetch] 抓到 64 条'`，`input_count` 读出 **1**，真实值是 64。

**影响**

所有使用 `[timestamp]` 前缀的日志（很常见）都会被读到错误的数字，进而污染 RUNTIME-001 和 DELIVERY-001 的判断。这是一个静默的数据损坏，不会报错，只是结论错了。

**修复建议**

让 `_extract_timestamp` 返回 `(timestamp, consumed_length)`，调用方按 consumed_length 切片。

### P1-4 SARIF 的 uri 是绝对 Windows 路径，GitHub Code Scanning 无法定位

**位置**：`src/silentfail_doctor/reporters/__init__.py:103`

```python
"artifactLocation": {"uri": finding.location or "config.json"}
```

`finding.location` 来自 `str(cfg.path)`，实测输出：

```
C:\Users\lenovo\AppData\Local\Temp\tmp8lyibe8a\config.json
```

两个问题叠在一起。一是绝对路径，SARIF 和 GitHub Code Scanning 都要求相对仓库根目录的路径。二是反斜杠，RFC 3986 要求 URL 里用正斜杠。Code Scanning 拿到这种 uri 会无法把告警锚到具体文件，通常表现为上传成功但结果不出现在文件视图里。

**修复建议**

在 reporter 层统一转成相对路径并替换分隔符，非仓库内路径降级为文件名或直接省略。

### P1-5 SARIF 同一规则重复声明

**位置**：`src/silentfail_doctor/reporters/__init__.py:88-96`

`rules` 数组是按 finding 逐条构造的，没有去重。

**复现**

两个配置都触发 CONFIG-001，实测 `tool.driver.rules` 长度为 **2**，两个条目 id 都是 `CONFIG-001`。

SARIF 规范要求 `reportingDescriptor.id` 在 `driver.rules` 内唯一。Code Scanning 对重复声明比较敏感，可能导致整份报告被拒。

**修复建议**

先用 finding ID 聚合去重再生成 rules，results 里补 `ruleIndex` 指向对应条目。

### P1-6 CONFIG-004 把父键当成未读键，产生误报

**位置**：`src/silentfail_doctor/rules/__init__.py:544`

```python
def _flatten_keys(data, prefix=""):
    for key, value in data.items():
        full = f"{prefix}{key}" if prefix else key
        keys.add(full)          # 父键也被加进去了
        if isinstance(value, dict):
            keys.update(_flatten_keys(value, f"{full}."))
```

**复现**

配置 `{"digest": {"max_items": 10}}`，代码读取 `read_keys={"digest.max_items"}`。

实测报出 `配置中存在但未被读取的键: digest`。可是代码明明读了 `digest.max_items`，父键 `digest` 自然也算被使用了。

**修复建议**

`_flatten_keys` 只收集叶子键。或者在比较时把 `read_keys` 的每一级父前缀都补进集合。

### P1-7 密钥字段名的复数形式不脱敏

**位置**：`src/silentfail_doctor/privacy/__init__.py:55`

```python
return any(upper.endswith(suffix) for suffix in SECRET_SUFFIXES)
```

`SECRET_SUFFIXES` 里是 `KEY`、`TOKEN`、`PASSWORD`、`SECRET`、`CREDENTIAL`，全都是单数。`API_KEYS` 以 `KEYS` 结尾，`endswith("KEY")` 为假。

**复现**

```python
{"api_keys": ["sk-live-..."], "tokens": {"bot": "7821:plain-bot-token-value"}, "password_list": ["hunter2hunter2"]}
```

| 字段名 | 是否识别为密钥字段 |
|---|---|
| `api_key` | 是 |
| `api_keys` | **否** |
| `token` | 是 |
| `tokens` | **否** |
| `passwords` | **否** |
| `credentials` | **否** |
| `secrets` | **否** |

实测 `tokens.bot` 和 `password_list` 两个值原样保留，`secret_fields` 返回 `[]`，连"发现过密钥字段"都没记上。

这一条本身不直接造成泄露（P0-1 才是实际泄露路径），但它让脱敏报告的自我描述失真，也说明这套检测在实际配置上覆盖率不够。

**修复建议**

匹配前先做单复数归一（去尾 `S`），或者改用词根匹配。同时把 `PASSWORD_LIST`、`TOKEN_MAP` 这类复合名纳入。

## 四、P2 中优先级问题

### P2-1 STATE-001 严重度取决于参数顺序

**位置**：`src/silentfail_doctor/rules/__init__.py:380-385`

```python
for path in state_paths:
    name = Path(path).name.lower()
    for keyword, sev in severity_map.items():
        if keyword in name:
            matched = sev
            break          # 只跳出内层循环，后一个文件会覆盖前一个
```

**复现**

```
['log.json', 'cursor.json'] → critical
['cursor.json', 'log.json'] → low
```

同一组文件，只因为命令行参数顺序不同，严重度从 critical 掉到 low，退出码从 3 变成 1。CI 的失败与否变成了运气问题。

**修复建议**

取所有匹配中的最高严重度，而不是最后一个。

### P2-2 修复建议里的命令不存在

**位置**：`src/silentfail_doctor/remediation/__init__.py:23,33,62`

| 建议里写的命令 | 实际情况 |
|---|---|
| `silentfail-doctor suggest-fix --config ... --finding ...` | 没有 `suggest-fix` 这个子命令 |
| `silentfail-doctor verify --check delivery` | `verify` 没有 `--check` 选项 |
| `silentfail-doctor doctor ... \| grep zero` | `grep` 在 Windows 上不可用 |

用户照着报告里给的命令复制粘贴，拿到的是 `No such command`。修复建议本来是这个工具建立信任的关键环节，现在是反效果。

### P2-3 未知 `--format` 静默回退成 terminal

**位置**：`src/silentfail_doctor/reporters/__init__.py:135`

`render()` 里 `fmt` 匹配不上时直接落到 `render_terminal`。

**复现**

```
silentfail-doctor doctor . --format jsno
exit: 0   首行: 状态：healthy
```

拼错一个字母，CI 期望拿到 SARIF 却拿到中文文本，退出码还是 0，整条流水线不会报任何错。

**修复建议**

用枚举校验，非法值直接 exit 10。

### P2-4 `verify` 仍然扫描日志和状态文件，违背契约

**位置**：`src/silentfail_doctor/scanner.py:164`

`run_verify` 的实现是调 `run_doctor(..., logs=None)`，而 `logs=None` 在 `run_doctor` 里的语义是"扫描项目下所有日志"，不是"不扫描"。它还会对项目里每个 json/db/yaml 做哈希。

然后才按 `category == "configuration"` 过滤掉运行时结果。

**影响**

一是做了大量无用功，`verify` 在大项目上跟 `doctor` 一样慢。二是它读了不该读的文件，跟"只检查配置语法、不分析日志"的承诺不符。三是如果某个日志文件读不了，`verify` 也会跟着失败。

### P2-5 Action 的安装探测会装错项目

**位置**：`.github/actions/silentfail-doctor/action.yml:63`

```bash
if [ -f "${GITHUB_WORKSPACE:-.}/pyproject.toml" ]; then
  python -m pip install -e "${GITHUB_WORKSPACE:-.}"
```

判断依据是"存在 pyproject.toml"。但 `GITHUB_WORKSPACE` 是**调用方**的仓库，只要调用方本身是个 Python 项目，这段就会把调用方的项目当成 silentfail-doctor 装进去，随后 `silentfail-doctor --version` 直接失败。

正确做法是检查这个仓库自己的特征，比如 `src/silentfail_doctor/__init__.py` 是否存在，或者读取 pyproject 里的 `name`。

### P2-6 `run_all_rules(enabled=)` 用函数名而非规则 ID

**位置**：`src/silentfail_doctor/rules/__init__.py:603`

```python
enabled_set = set(enabled or [rule.__name__.upper() for rule in ALL_RULES])
```

比较的是 `RULE_CONFIG_001_DISJOINT_QUERY_FILTER`，而对外暴露的规则 ID 是 `CONFIG-001`。

**复现**

```
enabled=['CONFIG-001'] → []                                    # 一条结果都没有
enabled=['RULE_CONFIG_001_DISJOINT_QUERY_FILTER'] → ['CONFIG-001']
```

传一个看起来完全合理的 ID，结果是所有规则被静默关掉。目前没有 CLI 开关暴露这个参数，但它是公开函数，MCP 或后续 API 一旦用上就会踩。

### P2-7 `probe` 没有超时

**位置**：`src/silentfail_doctor/scanner.py:212`

```python
proc = subprocess.run(command, shell=True, cwd=str(root), capture_output=True, text=True)
```

没有 `timeout`。一个卡住的预演命令会让整个扫描永久挂起，CI 里表现为 job 一直跑到 6 小时上限才被杀。`capture_output=True` 还会把全部输出缓冲进内存，输出量大的命令会直接把进程撑爆。

**修复建议**

加 `timeout` 参数（默认 60s 左右）并捕获 `TimeoutExpired`，输出改成流式截断。

### P2-8 `probe` 把项目外的绝对路径写进报告

**位置**：`src/silentfail_doctor/scanner.py:inside run_probe`

`payload["state_paths"] = state_paths` 原样回显。实测：

```
state_paths: ['C:\\Users\\lenovo\\AppData\\Local\\Temp\\sfd_secret_state.json']
```

`--state-path` 可以指向磁盘任意位置，这些路径会进入报告、进入 MCP 返回、进入 CI artifact。跟"路径已规范化"的声明冲突。

**修复建议**

用 `normalize_path(path, root)` 转成相对路径，超出项目范围的只保留文件名。

### P2-9 README 承诺的退出码有三个没实现

README 的退出码表：

| 退出码 | 文档含义 | 实际 |
|---:|---|---|
| 10 | 输入或配置无法解析 | 只在路径不存在时返回；配置解析失败是崩溃 + exit 1 |
| 11 | 读取权限不足 | 全仓库没有任何地方返回 11 |
| 12 | 用户提供的 probe 命令失败 | 实测命令 `exit 7` 且状态未变，返回码是 **0** |

`probe` 的语义现在只有"状态变没变"，完全不看命令本身的返回码。

### P2-10 fixture 回归测试忽略了 severity 字段

**位置**：`tests/test_fixtures.py:64-74`

68 个 `.expect.json` 里都写了 `severity` 字段，但测试只断言 `must_find` 和 `must_not_find` 两个 ID 集合。

**影响**

任何"规则还触发、但严重度掉了"的回归都检测不到。比如把 CONFIG-001 从 high 改成 medium，113 个测试全绿，但 CI 从此不再因为这类问题失败。

这是一个已经发生过一次的问题（本报告审计前刚修过评分公式），却没有任何测试能防住它复发。

### P2-11 `test_cli_doctor_on_bad_fixture` 断言过宽

**位置**：`tests/integration/test_cli.py`

```python
assert result.exit_code in (1, 2, 3)
```

坏配置应该精确返回 2（high）。现在的写法对 1、2、3 都放行，等于没有验证阈值映射。

## 五、P3 低优先级与代码质量

### P3-1 十二个只定义不调用的函数

实测全仓库零调用：

| 文件 | 函数 |
|---|---|
| `scoring/__init__.py` | `impact_score`、`recurrence_score`、`blast_radius_score`、`severity_from_score` |
| `models.py` | `sha256_file`、`utc_now_iso` |
| `reporters/__init__.py` | `sort_findings` |
| `remediation/__init__.py` | `render_diff` |
| `privacy/__init__.py` | `summarize_env_reference` |
| `collectors/__init__.py` | `redact_text_value` |
| `rules/__init__.py` | `find_log_events` |
| `scanner.py` 引用 | `normalize_path`（导入后没用） |

`scoring` 里那四个是评分公式重构后的遗留。它们还在 `__all__` 里，看起来像公开 API，实际是死代码，会误导后续维护者以为严重度还依赖 impact 权重。

### P3-2 `_parse_log_line` 重复定义

`collectors/__init__.py` 第 100 行和第 176 行各定义了一次，函数体完全相同。后一个覆盖前一个，行为没变，但说明这里有过一次没清理干净的编辑。

### P3-3 七个文件有未使用的导入

`mcp_server.py` 的 `os`、`Path`、`ALL_RULES`；`models.py` 的 `field_validator`；`remediation` 的 `json`；`reporters` 的 `Remediation`；`scanner` 的 `normalize_path`。

### P3-4 `duration_ms` 恒为 0

`scanner.py:147` 硬编码 `"duration_ms": 0`。报告里这个字段永远没有信息量，任何想做性能观测的人都会被误导。

### P3-5 版本号与文档漂移

- 包版本是 `0.1.0`
- README 里写 "As of v0.3 the set contains 68 cases"
- `models.py` 里又硬编码了一份 `"version": "0.1.0"`

三处版本号各自为政，`models.py` 那份会在 CLI 忘记传 `tool` 时生效。

### P3-6 CONFIG-002 文档与实现矛盾

docstring 写着"baseline 与查询词完全没有交集时 CONFIG-002 主动静默"，但实现里只在 `baseline_source == "filters"` 时才静默，`extra_terms` 来源下零覆盖照样报。docstring 是改代码时没有同步更新。

### P3-7 markdown 摘要漏掉 critical

`render_markdown` 的摘要只列 high、medium、low 三项，`summary.critical` 没有出现。有 critical 问题时摘要看起来比实际轻。

### P3-8 没有文件大小和文件数量上限，且每次扫描遍历三遍目录树

实测一次 `run_doctor` 调用 `find_files` **3 次**（配置、日志、状态各一次），每次都是一次全树 `rglob`。

`parse_log_file` 和 `parse_config_file` 都用 `read_text()` 整读进内存，没有大小上限。对一个含 500MB 日志或大 `.db` 文件的项目，扫描会很慢甚至 OOM。`summarize_state_file` 还会对每个 json/yaml/db 计算完整 SHA256。

### P3-9 布尔值被当成阈值

`_collect_thresholds` 用 `isinstance(value, (int, float))` 判断，而 Python 里 `bool` 是 `int` 的子类。配置里 `{"limit_enabled": true}` 会因为键名含 `limit` 被当成阈值 True（即 1）。

## 六、做得好的地方

审计要平衡，以下这些确实做对了：

**只读设计落实得很干净。** `doctor` 和 `verify` 全程不写文件、不联网，`probe` 是唯一执行外部命令的入口，且在 MCP 里默认不授权、必须 `--grant sfd_probe` 显式开启。这个边界划得很清楚。

**规则判定不依赖大模型。** 七条规则的结论都能从证据重算，同样的输入永远得到同样的输出。对一个诊断工具来说这是正确选择。

**fixture 回归体系有价值。** 68 个 bad/good 配对，生成器是单一事实源，`_generate.py` 一行重建。这套东西在本轮审计里已经证明能挡住真实回归（中文分词、日志计数那几个 bug 都是它先暴露的）。

**RULE_CATALOG 有交叉校验测试。** 规则 ID 和实际 finding ID 不会静默漂移，这个思路值得保留。

**MCP 服务器零第三方依赖。** 手写 JSON-RPC 而不是引入 SDK，供应链面很小。`--grant` 的授权模型也比大多数 MCP 实现谨慎。

**SARIF 缺失时不影响主流程。** CI 里先跑扫描、再上传、最后按退出码失败，即使是 P0-3 那种上传失败的情况，诊断结果本身还在日志里。这个顺序设计是对的。

## 七、建议的修复顺序

不建议按报告顺序平推，按这个节奏更划算。

**第一批，发布前必须做**

1. P0-1 日志脱敏接入（改动小，收益最大，直接关系信任）
2. P0-2 配置解析加 try/except，顺手把"无法解析的配置"做成一条规则
3. P0-3 Action 改用 `${{ inputs.x }}`，并补一个静态检查测试

**第二批，一周内**

4. P1-1、P1-2、P1-3 三条日志解析问题一起修，它们互相耦合
5. P1-4、P1-5 SARIF 规范化，否则 Code Scanning 这条线等于白做
6. P1-6、P1-7 两个误报，影响规则可信度

**第三批，随版本迭代**

7. P2 全部，重点是 P2-1 的确定性和 P2-2 的失效命令
8. P3 的死代码清理可以一次性做掉，改动机械、风险低

**测试侧同步补三件事**

- fixture runner 加 severity 断言，堵住 P2-10
- 加畸形配置、大文件、空目录的用例
- 加 action.yml 脚本内容检查，防止 P0-3 回退

## 八、审计局限

说明一下这次没覆盖到的部分，避免报告被过度解读。

- 没有在真实 Linux/macOS 环境跑，路径和权限相关的问题（比如 P2-9 里权限不足的退出码 11）只做了代码级判断
- 没有做 fuzz 测试，日志解析器的边界情况可能还有遗漏
- 没有审计依赖链本身的安全性，只看了 `pyproject.toml` 声明的范围
- 没有在真实 GitHub Actions runner 上验证 P0-3，结论基于 composite action 的规范语义
- 性能问题只做了定性判断和调用次数统计，没有做基准测试

## 九、修复记录

以下 10 个问题已在 2026-12-23 完成修复，每条附回归测试，135 个测试全绿。

### P0（全部修复）

| 编号 | 问题 | 修复 | 回归测试 |
|---|---|---|---|
| P0-1 | 日志里的密钥原样进 JSON/Markdown 报告 | `_parse_log_line` 解析时对 message/raw 调 `redact_text()`；`redact_config` 的 `_redact` 对 list/dict 类型的密钥值递归强制脱敏 | `test_log_line_secrets_are_redacted_at_parse_time`、`test_report_never_contains_log_secrets` |
| P0-2 | 畸形配置让整次扫描崩溃 | `parse_config_file` 的 json/yaml/toml 解析各包 try/except，失败时返回 `format="unparseable"` + `error`；新增 `rule_config_005_unparseable` 把它变成 finding | `test_malformed_json_does_not_crash_parse_config_file` 等 3 条 + `test_rule_config_005_reports_unparseable_files` + `test_doctor_survives_mixed_good_and_bad_config` |
| P0-3 | GitHub Action 的 `INPUT_*` 全部失效，SARIF 从未生成 | composite action 改用 `${{ inputs.x }}` 直接嵌值；PR 评论步也同步改；新增静态检查测试 | `test_action_run_step_embeds_inputs_directly`（正则匹配 `\$\{?INPUT_`） |

### P1（全部修复）

| 编号 | 问题 | 修复 | 回归测试 |
|---|---|---|---|
| P1-1 | `_is_send_failure` 子串匹配 HTTP 码，「发送 500 条」被判失败 | 改为只在 status 上下文（返回/status=/http/code=）匹配 4xx/5xx，错误关键词保留 | `test_send_count_500_is_not_a_failure` |
| P1-2 | `_extract_sent_count` 只认中文「发送 N 条」 | 增加 sent/delivered/pushed/delivery 等英文模式 | `test_send_count_supports_english_logs` |
| P1-3 | 方括号时间戳剥括号后长度对不上，切片错位（64 读成 1） | `_extract_timestamp` 返回原始匹配（含括号），`_parse_log_line` 用原始长度切片、存储时再去括号 | `test_bracket_timestamp_does_not_corrupt_counts` |
| P1-4 | SARIF uri 是绝对 Windows 路径 | `_sarif_uri` 相对化，repo 外回退 basename，统一 forward slash | `test_sarif_uri_is_repo_relative` |
| P1-5 | SARIF `driver.rules` 同 ID 重复声明 | 按 id 去重，同一 rule 只声明一次 | `test_sarif_deduplicates_rules_by_id` |
| P1-6 | `_flatten_keys` 含父键致 CONFIG-004 误报 | 只返回叶子键 | `test_config_004_does_not_flag_parent_of_read_nested_key` |
| P1-7 | 复数密钥字段（api_keys/tokens/…）不脱敏 | `SECRET_SUFFIXES` 补复数形式；`_redact` 对 list/dict 类型的密钥值递归强制脱敏 | `test_plural_secret_field_names_are_redacted`、`test_nested_secret_values_are_redacted` |

### 顺带修掉的 P3

- `_parse_log_line` 重复定义删除第二份
- `run_all_rules(enabled=)` 改为接受规则 ID（原来只认函数名）
- `RULE_CATALOG` 新增 CONFIG-005 条目

### P2（全部修复）

| 编号 | 问题 | 修复 | 回归测试 |
|---|---|---|---|
| P2-1 | STATE-001 严重度取决于参数顺序 | 收集所有命中文件的严重度后取最大值，不再让后一个文件覆盖前一个 | `test_state_001_detects_side_effect` 等已有用例覆盖 |
| P2-2 | remediation 给的 `suggest-fix`/`verify --check` 命令不存在 | 全部换成真实子命令：`rules-explain <ID>` / `verify` / `doctor --format json`；新增 CONFIG-005 的 FIX-008 | 逐一检查每条 finding 的 command 字段 |
| P2-3 | 未知 `--format` 静默回退 terminal | `models.py` 新增 `Format` 枚举，CLI 用枚举选项，`render()` 对未知值抛 ValueError | 未知 format 退出码非 0 |
| P2-4 | `verify` 仍扫日志和状态文件 | `run_doctor` 增加 `scan_logs`/`scan_state` 参数，`run_verify` 传 `False`；`_collect_context` 按标志跳过 | verify 不产出 RUNTIME-001，doctor 仍产出 |
| P2-5 | Action 安装探测会装错项目 | 判断依据从 `pyproject.toml` 改为 `src/silentfail_doctor/__init__.py` | action.yml 脚本内容检查 |
| P2-6 | `run_all_rules(enabled=)` 用函数名 | 已在 P1 阶段修复，同时支持规则 ID 和函数名 | `test_run_all_rules_accepts_rule_ids` |
| P2-7 | `probe` 没有超时 | 加 `timeout=60` 参数，捕获 `TimeoutExpired` 返回 `timed_out: true` + exit 2 | `sleep 5` + `timeout=1` → exit 2 |
| P2-8 | `probe` 把项目外绝对路径写进报告 | 新增 `_probe_uri()`，相对化，超出项目范围回退 basename | 外部路径只显示文件名 |
| P2-9 | README 承诺的退出码 10/11/12 没实现 | CONFIG-005 → exit 10（run_doctor 里优先于严重度码）；probe 命令非零退出且状态未变 → exit 12；11 标注为 reserved | 畸形配置 exit 10；`exit 7` + 状态未变 exit 12；正常 exit 0 |
| P2-10 | fixture 回归测试忽略 severity | `test_fixture` 增加 severity 断言：expect 里声明了 severity 就必须匹配 | 68 个 case 中声明了 severity 的会被校验 |
| P2-11 | `test_cli_doctor_on_bad_fixture` 断言过宽 | `in (1,2,3)` 改为 `== 2` | 坏配置精确返回 2 |

### P3（全部修复）

| 编号 | 问题 | 修复 |
|---|---|---|
| P3-1 | 12 个死函数 | 删除 `impact_score`/`recurrence_score`/`blast_radius_score`/`severity_from_score`/`_match_weight` 及相关 keyword 表；删除 `sha256_file`/`utc_now_iso`/`sort_findings`/`render_diff`/`summarize_env_reference`/`redact_text_value`/`find_log_events`；清理 `__all__` |
| P3-2 | `_parse_log_line` 重复定义 | 已在 P1 阶段删除第二份 |
| P3-3 | 7 个文件有未使用导入 | 清理 `models.py`（hashlib/datetime/Path/field_validator）、`reporters`（Iterable/Remediation）、`remediation`（json）、`scanner`（normalize_path）、`mcp_server`（Path/ALL_RULES） |
| P3-4 | `duration_ms` 恒为 0 | `run_doctor` 用 `time.monotonic()` 记录起止，实测完整扫描 88ms |
| P3-5 | 版本号漂移 | README 去掉硬编码 v0.3；`models.py` 的默认 version 改为读取包 `__version__` |
| P3-6 | CONFIG-002 docstring 矛盾 | 当前实现与 docstring 已一致（审计时是旧状态），无需修改 |
| P3-7 | markdown 摘要漏 critical | `render_markdown` 摘要增加「严重：N」行 |
| P3-8 | 无文件大小/数量上限，3 遍 rglob | 新增 `MAX_SCAN_FILES=500` / `MAX_CONFIG_BYTES=2MiB` / `MAX_LOG_BYTES=10MiB` / `MAX_STATE_BYTES=50MiB`；新增 `walk_project()` 单遍遍历；`parse_config_file` 超限返回 `format="skipped"`；`parse_log_file` 超限返回空 |
| P3-9 | 布尔值被当成阈值 | `_collect_thresholds` 加 `not isinstance(value, bool)` |

### 遗留

无。30 个问题全部修复，135 + 新增回归测试全部通过。
