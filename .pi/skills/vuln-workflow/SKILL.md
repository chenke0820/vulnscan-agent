---
name: vuln-workflow
description: 使用 vulnscan-agent 的 MCP 工具对授权目标执行只读 Web 漏洞扫描，并按严重性生成报告。
---

# VulnScan 工作流（项目级技能）

仅对**你拥有或已获得书面授权**的目标使用。所有探测均为只读请求。

## 推荐工具链

1. `scan_web` → 建立基线：状态码、安全响应头、Cookie 属性、指纹、敏感路径（已内置软 404 与重定向抑制）。
2. 若目标 URL 带 GET 参数，调用 `test_sqli` 与 `test_xss`：
   - `test_sqli`：报错型已扣除页面原有报错特征；布尔型做 3 轮对照与稳定性校验，避免动态页面误报。
   - `test_xss`：按 HTML 上下文分级，textarea / 注释 / 属性等非可执行回显降为 `info`，需人工复核。
3. 需要单 URL 响应头全貌时调用 `http_probe`。
4. 汇总四路 `findings`，调用 `create_report` 生成 Markdown / 纯文本 / HTML 报告；可用 `append_section` 追加「复现步骤」「影响范围」，`list_reports` / `read_report` 查看已有报告。

## 判定原则

- 自动化结果只是线索：`critical` / `high` 需人工确认业务上下文后再下结论。
- `scan_web` 的 `exposedPaths` 中 `soft404: true` 或带 `finalUrl`（重定向）的条目**不应计入暴露**。
- HTTP 目标不检查 HSTS 与 Cookie Secure；只有 HTTPS 目标才报告这两项。
- 单请求超时 10 s，全局扫描预算默认 45 s，响应体上限 3 MB，自定义路径最多 12 条；预算耗尽会返回结构化错误。

## 输出要求

报告必须包含：目标、扫描时间、按严重性排序的问题清单（含证据与修复建议）、结论与人工复核建议。
