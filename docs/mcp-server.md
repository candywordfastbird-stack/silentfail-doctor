# MCP Server

SilentFail Doctor ships a Model Context Protocol server so that AI agents can
ask "why is my automation not producing output?" without leaving their
workflow. The server is implemented with the Python standard library only —
no third-party MCP SDK — matching the project's zero-dependency stance.

## 运行

```bash
# 安装本包后即可用
silentfail-doctor-mcp --mcp

# 或直接以模块运行
python -m silentfail_doctor.mcp_server --mcp
```

The server speaks JSON-RPC 2.0 over newline-delimited stdio, the same protocol
used by the existing WeChat ClawBot push bridge.

## 暴露的工具

| 工具 | 作用 | 是否执行命令 |
|---|---|---|
| `sfd_doctor` | 扫描项目并诊断静默故障，支持 terminal/json/markdown/sarif 四种报告 | 否 |
| `sfd_verify` | 只做配置层面的静态检查（不分析日志、不执行命令） | 否 |
| `sfd_rules_list` | 列出所有内置诊断规则（按 finding ID 暴露，如 `CONFIG-001`） | 否 |
| `sfd_rules_explain` | 解释某条规则的用途与命中建议 | 否 |
| `sfd_probe` | 运行用户提供的预演命令并比对状态文件哈希 | **是** |

`sfd_probe` 是唯一会执行外部命令的工具。它**默认不被授权**：MCP 客户端必须在配置中显式授予（`--grant sfd_probe`），否则调用会返回授权错误。这样其他只读工具可以自由调用，而执行型能力始终受控。

## 输入参数

### `sfd_doctor`

| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `project` | string | `.` | 项目根目录 |
| `config` | string | — | 指定单个配置文件；为空则扫描全部 |
| `logs` | string | — | 日志目录或文件；为空则扫描项目下的日志 |
| `format` | enum | `json` | `terminal` / `json` / `markdown` / `sarif` |
| `min_severity` | enum | `high` | 达到此级别会让 `exit_code` 非零 |

返回值是报告的 JSON，其中附带 `exit_code`，方便 Agent 据此判断是否需要提醒用户。

### `sfd_verify`

只返回 `category == "configuration"` 的 finding，适合在改配置后做一次快速静态检查。

### `sfd_rules_list` / `sfd_rules_explain`

返回 `RULE_CATALOG`，ID 与 finding 上的 ID 完全一致（`CONFIG-001`、`RUNTIME-001`、
`STATE-001` 等），而不是内部函数名。这样 Agent 在收到一条 finding 后，可以用
同一个 ID 去问"这条规则是什么意思"。

### `sfd_probe`

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `project` | string | 否 | 项目根目录 |
| `command` | string | 是 | 预演命令，例如 `python main.py --dry-run` |
| `state_paths` | string[] | 是 | 需要比对哈希的状态文件，至少一个 |

返回 `command`、`return_code`、`changed`（哪些文件被改）、`safe` 布尔量。

## 授权模型

```text
READ_ONLY_TOOLS  = {sfd_doctor, sfd_verify, sfd_rules_list, sfd_rules_explain}
EXECUTING_TOOLS  = {sfd_probe}
```

只读工具始终可用。执行型工具不在默认授权集合内，必须通过 `--grant sfd_probe`
显式开启。这是为了防止 Agent 在无人确认的情况下执行用户机器上的任意命令。

## 本地配置

本机 `~/.workbuddy/mcp.json` 已注册 `silentfail-doctor` 条目（自托管 stdio）。
首次使用需在 WorkBuddy 连接器管理中点一次 **Trust**。

## 测试

```bash
python -m pytest tests/mcp/test_mcp_server.py -q
```

测试以子进程驱动真实的 stdio JSON-RPC，覆盖：

- `initialize` 握手与 `serverInfo`
- `tools/list` 返回全部五个工具及默认值
- `sfd_doctor` 在坏配置上返回 `exit_code=2` 与 `CONFIG-001`
- `sfd_doctor` 在好配置上返回 `exit_code=0` 且 findings 为空
- `sfd_rules_list` 返回的 ID 与 finding ID 一致
- `sfd_probe` 未获授权时被拒绝
- `sfd_probe` 获授权后正常执行并返回 `safe` 状态

## 与 CLI 的关系

MCP Server 与 CLI 共享 `silentfail_doctor.scanner` 中的
`run_doctor` / `run_verify` / `run_probe` 三个纯函数，因此行为完全一致，
测试 fixture 也是同一套。