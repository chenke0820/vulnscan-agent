# vulnscan-agent

面向 AI 编码智能体（pi / Claude 等）的 **Web 漏洞扫描能力包**：一套零第三方依赖的扫描核心，同时提供 **MCP 工具** 与 **图形化 Web 控制台**。

> 仅用于**获得授权的**安全测试与教学靶场。所有探测均为只读请求，不包含写操作、脱库或提权逻辑。

## 功能特性

- **四条只读探测链路**
  - `scan_web`：状态码、标题、服务/框架指纹、缺失的安全响应头、Cookie 属性、常见敏感路径（`.git`、`.env`、`phpinfo` 等）
  - `http_probe`：单 URL 基线（状态码、标题、长度、全部响应头）
  - `test_sqli`：报错型（扣除页面原有错误特征）+ 3 轮布尔型长度对照
  - `test_xss`：反射型载荷回显检测，按 HTML 上下文分级
- **误报控制（v1.1.0 增强）**
  - 敏感路径：随机不存在路径建立独立软 404 基线 + 动态噪声剥离后的结构相似度比较；识别重定向与登录跳转，不再把跳到 `/login` 的 `/admin/` 判为直接暴露；统计只计入真实高危暴露
  - SQL 注入：扣除 baseline 既有报错特征；布尔判定要求 3 轮稳定且页面长度自身不漂移
  - XSS：`textarea` / `title` / `script` 字符串 / 注释等非可执行上下文回显降级为 `info` 并提示人工复核
  - 条件性安全头：HSTS 与 Cookie `Secure` 仅在 HTTPS 目标下检查，避免纯 HTTP 靶场误报
- **自动修复建议**：按问题类型内置整改建议，报告中直接可读
- **报告生成**：Markdown / 纯文本 / HTML 三种格式，按严重性排序，所有动态字段统一 HTML 转义
- **图形化控制台**：暗色安全控制台，一键扫描、**全部探测合并报告**、严重性分布、证据展开、原始 JSON、报告历史与预览/下载
- **零第三方依赖**：只用 Node.js 内置模块（`node:http`、`fetch`、`readline`、`node:test`），无需 `npm install`
- **双入口一致**：MCP 服务与 Web 后端共用同一套扫描核心，行为完全一致
- **项目级智能体编排**：内置 `.pi/mcp.json`、`.mcp.json`（Claude）与 `.pi/skills/vuln-workflow/SKILL.md`

## 架构

```
                    ┌────────────────────────────┐
                    │  pi / Claude (MCP 客户端)   │
                    └─────────────┬──────────────┘
                          stdio JSON-RPC 2.0（串行队列）
                    ┌─────────────┴──────────────┐
                    │  mcp/vulnscan.mjs          │
                    │  mcp/report.mjs            │
                    └─────────────┬──────────────┘
                                  │
  浏览器 ── HTTP ──► web/server.mjs ──► src/scanner.mjs ──► 目标站点（只读）
                    │                └► src/reporter.mjs ──► reports/*
                    └── 静态页面 web/public/*
```

## 目录结构

```
vulnscan-agent/
├─ src/
│  ├─ scanner.mjs      # 扫描核心：安全头、敏感路径、SQLi、XSS、预算与响应上限
│  ├─ reporter.mjs     # 报告渲染与落盘：md / txt / html
│  └─ mcp.mjs          # 极简 MCP stdio 传输层（工具调用串行队列）
├─ mcp/
│  ├─ vulnscan.mjs     # 漏洞扫描 MCP 服务（4 个工具）
│  └─ report.mjs       # 报告生成 MCP 服务（4 个工具）
├─ web/
│  ├─ server.mjs       # 零依赖 HTTP 服务：API + 静态托管
│  └─ public/          # 图形化控制台
│     ├─ index.html
│     ├─ app.js
│     └─ styles.css
├─ demo/
│  └─ vulnerable-target.mjs  # 本地故意脆弱靶场
├─ docs/
│  ├─ sample-report.md       # 合并报告示例
│  └─ screenshot.png         # 控制台截图（沿用原仓库文件）
├─ tests/
│  └─ regression.test.mjs    # 自动化回归测试（T1–T14 + MCP）
├─ .pi/
│  ├─ mcp.json               # pi 项目级 MCP 配置
│  └─ skills/vuln-workflow/SKILL.md
├─ .mcp.json          # Claude Code 项目级 MCP 配置
├─ .gitignore
├─ LICENSE
├─ package.json
└─ README.md
```

## 快速开始

要求：**Node.js >= 20**（使用内置 `fetch`、`AbortSignal.timeout` 与 `node:test`）。

```
git clone https://github.com/chenke0820/vulnscan-agent.git
cd vulnscan-agent
# 零第三方依赖，不需要 npm install
```

### 1. 启动本地演示靶场（可选，用于体验）

```
npm run demo
# 演示靶场: http://127.0.0.1:8099
# XSS 入口: http://127.0.0.1:8099/login?name=guest
# SQLi 入口: http://127.0.0.1:8099/item?id=1
```

> 该靶场是**故意脆弱**的本地服务，请勿部署到公网。

### 2. 启动图形化控制台

```
npm run web
# 打开 http://127.0.0.1:7788
```

在输入框中填入目标（例如 `http://127.0.0.1:8099/login?name=guest`），选择「综合扫描 / SQL 注入 / 反射型 XSS / HTTP 基线 / 全部探测」，右侧可直接生成并下载报告。「全部探测」会依次执行四路探测并合并 findings，与示例报告一致。扫描失败时不会把新目标与旧结果拼合进报告。

环境变量：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | 监听地址；仅本机访问更安全 |
| `PORT` | `7788` | 监听端口 |
| `REPORTS_DIR` | `<repo>/reports` | 报告输出目录 |

### 3. 作为 MCP 工具接入 pi / Claude

```
npm run mcp:vulnscan   # stdio MCP：scan_web / http_probe / test_sqli / test_xss
npm run mcp:report     # stdio MCP：create_report / append_section / list_reports / read_report
```

仓库已内置项目级配置：`.pi/mcp.json`（pi）与 `.mcp.json`（Claude Code），将仓库根目录作为项目打开即可自动发现。若使用全局客户端配置，把下面内容写入 `~/.pi/agent/mcp.json` 或 Claude 的 MCP 配置文件（路径按实际克隆位置修改）：

```
{
  "mcpServers": {
    "vulnscan": {
      "command": "node",
      "args": ["<绝对路径>/vulnscan-agent/mcp/vulnscan.mjs"],
      "exposure": "direct",
      "description": "Web 漏洞扫描：安全响应头、敏感路径、SQL 注入、反射型 XSS",
      "timeout": 120
    },
    "report": {
      "command": "node",
      "args": ["<绝对路径>/vulnscan-agent/mcp/report.mjs"],
      "exposure": "direct",
      "description": "报告编写：生成 Markdown / 纯文本 / HTML 报告",
      "env": { "PI_REPORT_DIR": "<绝对路径>/vulnscan-agent/reports" },
      "timeout": 120
    }
  }
}
```

项目级技能 `.pi/skills/vuln-workflow/SKILL.md` 定义了推荐工作流：
`scan_web` → `test_sqli` / `test_xss` → `create_report`（必要时 `append_section` 补充复现步骤）。

接入后可直接对智能体说：

```
调用 mcp 扫描 http://127.0.0.1:8099/login?name=guest，
分析哪些是真漏洞、哪些是误报，说明严重程度与危害，
最后调用 create_report 生成 Markdown 报告。
```

## MCP 工具

| 工具 | 参数 | 说明 |
| --- | --- | --- |
| `scan_web` | `url`、`paths?`、`budgetMs?` | 基础安全检查：状态、指纹、安全头、Cookie、敏感路径；自定义路径最多 12 条 |
| `http_probe` | `url` | 单 URL 基线与完整响应头 |
| `test_sqli` | `url`、`param?` | 报错型（基线扣除）+ 3 轮布尔型对照，`param` 默认取 URL 最后一个参数 |
| `test_xss` | `url`、`param?`、`payload?` | 反射型 XSS 上下文分级，默认载荷 `<img src=x onerror=alert(1)>` |
| `create_report` | `title`、`target`、`summary`、`findings`、`format?`、`sections?`、`filename?` | 生成报告，支持 `md` / `txt` / `html` |
| `append_section` | `file`、`heading`、`body` | 向**已存在**的 Markdown 报告追加章节（文件不存在时报错） |
| `list_reports` | — | 按修改时间倒序列出报告，最多 20 个 |
| `read_report` | `file` | 读取报告内容（最多 20000 字符） |

MCP 传输层对工具调用做串行队列化，流水线发送 `create_report` → `append_section` → `read_report` 时不会出现响应与文件操作交错；日志统一写 stderr，stdout 只有 JSON-RPC 消息。

## HTTP API

成功返回 `{ "ok": true, "data": ... }`，失败返回 `{ "ok": false, "error": "..." }`。

| 方法 | 路径 | 请求体 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/health` | — | 服务状态、工具列表、报告数量 |
| POST | `/api/scan` | `{ url, paths?, budgetMs? }` | 综合扫描 |
| POST | `/api/probe` | `{ url }` | HTTP 基线探测 |
| POST | `/api/sqli` | `{ url, param? }` | SQL 注入检测 |
| POST | `/api/xss` | `{ url, param?, payload? }` | 反射型 XSS 检测 |
| POST | `/api/report` | `{ title, target, summary, findings, format }` | 生成报告 |
| GET | `/api/reports` | — | 报告列表 |
| GET | `/api/reports/<name>` | — | 读取报告内容 |
| GET | `/api/reports/<name>?download=1` | — | 下载报告 |

**错误状态码语义**：`400` 参数错误 / 非法 JSON / 非法报告名；`413` 请求体超过 1 MB；`404` 接口或报告不存在；`405` 不支持的方法；`502` 目标不可达；仅内部异常返回 `500`。异常报告名（如 `/api/reports/..%2F..%2Fpackage.json`）会被捕获并返回 4xx，Web 进程保持存活。

示例：

```
curl -X POST http://127.0.0.1:7788/api/sqli \
  -H "Content-Type: application/json" \
  -d '{"url":"http://127.0.0.1:8099/item?id=1"}'
```

## 报告

`reports/` 下生成 Markdown / 纯文本 / HTML 报告，结构为「概述 → 漏洞清单（按严重性排序）→ 结论 → 附加章节」，包含证据与修复建议；所有动态字段统一 HTML 转义。合并四路探测的完整示例见 [docs/sample-report.md](docs/sample-report.md)。

## 检测能力、置信边界与预算

- **SQL 注入**：基于报错特征与 `and 1=1 / and 1=2` 的 3 轮响应长度对照，适合 GET 参数；报错型会扣除页面原有报错，布尔型要求页面自身长度稳定。不覆盖时间盲注、POST 注入、二次注入。
- **XSS**：仅覆盖反射型，按回显点 HTML 上下文分级；textarea/title/脚本字符串/注释等非可执行回显降为 `info`。不覆盖存储型与 DOM 型。
- **敏感路径**：独立随机 404 基线 + 动态噪声剥离后的结构相似度判定，并检查重定向与登录跳转；仍可能受高度定制的错误页影响，建议人工复核。
- **安全头**：HSTS 与 Cookie `Secure` 仅在 HTTPS 目标下检查，纯 HTTP 目标不报这两项条件性问题。
- **扫描预算**：单请求超时 10 s；全局预算默认 45 s（可由 `budgetMs` 调整，上限 90 s）；响应体上限 3 MB 并截断标记；敏感路径最多 12 条、并发 3；MCP 客户端 `timeout` 建议 ≥ 120 s，足以覆盖最长预算。

自动化扫描无法替代人工测试，报告结论应结合业务上下文复核。

## 开发与验证

```
# 语法检查
node --check src/scanner.mjs
node --check web/server.mjs
node --check web/public/app.js

# 自动化回归测试（T1–T14 + MCP 快速回归，覆盖阳性、干净基线、软 404、
# 动态 nonce SPA、登录跳转、textarea、SQLi 误报、异常路径与非法输入）
npm test

# 手工验证 MCP（stdio，一行一条 JSON-RPC）
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | node mcp/vulnscan.mjs
```

## v1.1.0 修复记录（依据测试报告）

| 编号 | 问题 | 修复 |
| --- | --- | --- |
| P1-1 | 异常报告名导致 Web 服务进程退出 | `await` 全部异步处理、`resolveReportPath` 纳入 try/catch、错误映射 4xx，并添加 unhandledRejection / uncaughtException 兜底 |
| P1-2 | 动态 nonce SPA 与登录跳转误报敏感路径；软 404 统计口径错误 | 独立随机 404 基线 + 结构相似度 + 重定向识别；summary 与前端仅统计真实高危暴露 |
| P1-3 | `textarea` 内回显被判高危 XSS | 增加 HTML 上下文分级，非可执行上下文降为 `info` |
| P2-1 | 页面原有报错与动态长度导致 SQLi 误报 | 报错基线扣除 + 3 轮布尔对照与稳定性校验 |
| P2-2 | 纯 HTTP 目标报 HSTS / Secure 缺失 | 按 `finalUrl` 协议区分，仅 HTTPS 检查 |
| P2-3 | 失败扫描后旧结果与新目标混进报告 | 只在成功后一次性更新状态，失败清空结果并禁用报告按钮 |
| P2-4 | 前端无法生成四路合并报告 | 新增「全部探测」动作，合并四路 findings 后统一生成报告 |
| P2-5 | 缺少 skill / 项目级 MCP 配置 / Claude 示例 | 新增 `.pi/skills/vuln-workflow/SKILL.md`、`.pi/mcp.json`、`.mcp.json` 与 README 配置示例 |
| P2-6 | 无全局扫描预算、响应体无上限 | 45 s 全局预算、3 MB 响应体上限、敏感路径并发 3 |
| P2-7 | 非法协议与非法 JSON 返回 500 | 显式错误类型映射 400 / 413 / 502 / 500 |
| 低优先级 | 目录树漏列、Markdown 未完整转义、`append_section` 自动新建、MCP 并发交错、无自动化测试 | 目录树对齐；全格式统一 HTML 转义；`append_section` 校验存在性；MCP 串行队列；新增 `npm test` 回归套件 |

## 安全声明

- 仅对**你拥有或已获得书面授权**的目标进行扫描。
- 默认只监听 `127.0.0.1`，请勿将本服务直接暴露到公网；若改为 `0.0.0.0`，需自行配套访问控制与内网地址限制。
- 报告目录之外的路径读写会被拒绝（路径穿越防护）。
- `demo/vulnerable-target.mjs` 包含故意漏洞，仅限本地教学使用。

## License

[MIT](LICENSE)
