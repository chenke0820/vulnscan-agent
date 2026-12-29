#!/usr/bin/env node
/** report MCP 服务（stdio）：create_report / append_section / list_reports / read_report */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startMcpServer } from "../src/mcp.mjs";
import { createReport, appendSection, listReports, readReport, SEVERITY_COLOR } from "../src/reporter.mjs";

const DEFAULT_DIR = fileURLToPath(new URL("../reports", import.meta.url));
const REPORT_DIR = path.resolve(process.env.PI_REPORT_DIR ?? DEFAULT_DIR);

const TOOLS = [
  {
    name: "create_report",
    description: "将漏洞扫描结果生成报告文件：默认 Markdown (.md)，可选纯文本 (.txt) 或 HTML (.html)，按严重性排序并自动补修复建议。",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string", description: "报告标题，例如 sql-lab 靶场漏洞扫描报告" },
        target: { type: "string", description: "扫描目标地址" },
        summary: { type: "string", description: "概述，说明扫描范围与结论" },
        findings: {
          type: "array", description: "漏洞列表，直接使用 vulnscan 的 findings",
          items: {
            type: "object",
            properties: {
              severity: { type: "string", description: "critical/high/medium/low/info，也接受 严重/高危/中危/低危/提示" },
              name: { type: "string" }, title: { type: "string" },
              detail: { type: "string" }, evidence: { type: "string" }, suggestion: { type: "string" },
            },
          },
        },
        sections: {
          type: "array", description: "附加章节，例如复现步骤、影响范围",
          items: {
            type: "object",
            properties: { heading: { type: "string" }, body: { type: "string" } },
            required: ["heading"],
          },
        },
        format: { type: "string", description: "输出格式：md（默认）/ txt / html" },
        filename: { type: "string", description: "自定义文件名，默认由标题和时间戳生成" },
      },
      required: ["title"],
    },
  },
  {
    name: "append_section",
    description: "向已存在的 Markdown 报告追加章节；目标文件不存在时返回错误，不会新建文件。",
    inputSchema: {
      type: "object",
      properties: {
        file: { type: "string", description: "报告目录内的文件名" },
        heading: { type: "string", description: "章节标题" },
        body: { type: "string", description: "章节正文" },
      },
      required: ["file", "heading", "body"],
    },
  },
  {
    name: "list_reports",
    description: "列出报告目录中的文件，按修改时间倒序，最多返回 20 个。",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "read_report",
    description: "读取报告内容（最多 20000 字符），仅允许访问报告目录内的文件。",
    inputSchema: {
      type: "object",
      properties: { file: { type: "string", description: "报告目录内的文件名" } },
      required: ["file"],
    },
  },
];

startMcpServer({
  serverInfo: { name: "report", version: "1.1.0" },
  tools: TOOLS,
  handlers: {
    create_report: (args) => createReport(args, REPORT_DIR),
    append_section: (args) => appendSection(args, REPORT_DIR),
    list_reports: () => listReports(REPORT_DIR, 20),
    read_report: (args) => readReport(args.file, REPORT_DIR),
  },
});

console.error(`[report] 报告目录: ${REPORT_DIR}（严重性配色 ${Object.keys(SEVERITY_COLOR).length} 档）`);
