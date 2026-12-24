# GitHub Action

SilentFail Doctor ships a reusable composite Action that runs the scanner in
CI and uploads the result to GitHub Code Scanning.

## Files

| 文件 | 作用 |
|---|---|
| `.github/actions/silentfail-doctor/action.yml` | 可复用 Action 定义 |
| `.github/workflows/silentfail-doctor.yml` | 本仓库自带的示例工作流 |
| `src/silentfail_doctor/integrations/` | PR 评论摘要等纯函数，Action 与单元测试共用 |

## 在工作流中使用

```yaml
name: SilentFail Doctor

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  doctor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: ./.github/actions/silentfail-doctor
        with:
          project: .
          format: sarif
          min-severity: high
          upload-sarif: true
          comment-pr: true
```

`comment-pr: true` 需要 `pull-requests: write` 权限；只上传 SARIF 的话只需
`security-events: write`。

## 输入

| 输入 | 默认 | 说明 |
|---|---|---|
| `project` | `.` | 扫描的项目根目录 |
| `config` | 空 | 指定单个配置文件；为空则扫描全部支持的配置文件 |
| `logs` | 空 | 指定日志目录或文件；为空则扫描项目下的日志 |
| `format` | `sarif` | `terminal` / `json` / `markdown` / `sarif` |
| `output` | `silentfail-doctor.sarif` | 报告输出路径 |
| `min-severity` | `high` | 达到此级别的 finding 会导致 Action 失败 |
| `upload-sarif` | `true` | 是否上传到 GitHub Code Scanning |
| `comment-pr` | `false` | 是否在 PR 下评论摘要 |

## 工作原理

1. Setup Python 3.11。
2. 安装本包：有本地 `pyproject.toml` 时 `pip install -e .`，否则从 PyPI 安装。
3. 运行 `silentfail-doctor doctor`，把退出码写入 `outputs.exit-code`。
   这一步**故意不 let 失败中断流程**，否则 SARIF 上传步骤不会执行。
4. 上传 SARIF 到 Code Scanning（分类名 `silentfail-doctor`）。
5. 最后一步：若退出码非零，则以相同退出码失败，让工作流红掉。

这样即使发现故障，报告也已经上传，开发者可以在 Code Scanning
或 PR 评论里看到完整上下文。

## 本地测试

Action 本身依赖 GitHub Actions 运行时，但它的关键逻辑是纯函数，
在 `tests/action/test_action.py` 里可直接测：

```bash
python -m pytest tests/action/test_action.py -q
```

覆盖：

- `action.yml` 是合法的 composite action，含全部预期输入；
- CLI 的 `--format sarif --output` 产出的文件可被 Code Scanning 消费
  （`version: 2.1.0`、有 `runs[0].tool.driver`、每条 result 都有
  `locations[].physicalLocation.artifactLocation.uri`）；
- `--min-severity high` 下 medium 级别的 finding 不会导致失败；
- `comment_markdown()` 能从 SARIF 渲染出可读的 PR 评论。

## 语义化退出码

| 退出码 | 含义 |
|---:|---|
| 0 | 无达到阈值的 finding |
| 1 | 有 medium / low 级 finding |
| 2 | 有 high 级 finding（静默故障） |
| 3 | 有 critical 级 finding |