#!/usr/bin/env node
/** vulnscan MCP 服务（stdio）：scan_web / http_probe / test_sqli / test_xss */
import { startMcpServer } from "../src/mcp.mjs";
import { scanWeb, httpProbe, testSqli, testXss, DEFAULT_PATHS, MAX_PATHS, DEFAULT_SCAN_BUDGET_MS } from "../src/scanner.mjs";

const TOOLS = [
  {
    name: "scan_web",
    description: "对一个 Web 站点执行综合只读扫描：响应指纹、安全响应头、Cookie 属性、常见敏感路径（.git、.env、phpinfo 等），内置软 404 与重定向抑制。",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "目标地址，例如 http://localhost/sqli-labs/" },
        paths: {
          type: "array", items: { type: "string" },
          description: `自定义探测路径列表，默认：${DEFAULT_PATHS.join(", ")}，最多 ${MAX_PATHS} 条`,
        },
        budgetMs: { type: "number", description: `全局扫描预算毫秒数，默认 ${DEFAULT_SCAN_BUDGET_MS}` },
      },
      required: ["url"],
    },
  },
  {
    name: "http_probe",
    description: "探测单个 URL，返回状态码、标题、长度与完整响应头，适合作为人工分析基线。",
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "目标地址" } },
      required: ["url"],
    },
  },
  {
    name: "test_sqli",
    description: "检测 GET 参数 SQL 注入：报错特征（扣除页面原有报错）+ 3 轮布尔长度对照，避免动态页面误报。",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "带参数的完整 URL，例如 http://localhost/sqli-labs/Less-1/?id=1" },
        param: { type: "string", description: "要测试的参数名，默认取 URL 最后一个参数" },
      },
      required: ["url"],
    },
  },
  {
    name: "test_xss",
    description: "检测 GET 参数反射型 XSS：按 HTML 上下文分级，textarea/注释等非可执行回显降为提示。",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "带参数的完整 URL" },
        param: { type: "string", description: "要测试的参数名，默认取 URL 最后一个参数" },
        payload: { type: "string", description: '自定义 XSS 载荷，默认 <img src=x onerror=alert(1)>' },
      },
      required: ["url"],
    },
  },
];

startMcpServer({
  serverInfo: { name: "vulnscan", version: "1.1.0" },
  tools: TOOLS,
  handlers: { scan_web: scanWeb, http_probe: httpProbe, test_sqli: testSqli, test_xss: testXss },
});
