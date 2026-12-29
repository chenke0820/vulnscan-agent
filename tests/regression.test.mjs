#!/usr/bin/env node
/**
 * 自动化回归测试（node:test，零第三方依赖）
 * 覆盖孙浩然测试报告 T1–T14 与 MCP 快速回归。
 * 运行：npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanWeb, testSqli, testXss, httpProbe } from "../src/scanner.mjs";
import { createReport, appendSection } from "../src/reporter.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
let DEMO_PORT = 0;
let DEMO = "";

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const port = s.address().port;
      s.close(() => resolve(port));
    });
  });
}

let demoTmp;
let demoProc;

async function waitFor(url, retries = 60) {
  for (let i = 0; i < retries; i++) {
    try { const r = await fetch(url); if (r.ok || r.status > 0) return; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`等待服务超时: ${url}`);
}

function startServer(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, "127.0.0.1", () => resolve({ server: s, url: `http://127.0.0.1:${s.address().port}` }));
  });
}

test.before(async () => {
  demoTmp = await mkdtemp(path.join(os.tmpdir(), "vulnscan-test-"));
  DEMO_PORT = await freePort();
  DEMO = `http://127.0.0.1:${DEMO_PORT}`;
  demoProc = spawn(process.execPath, [path.join(ROOT, "demo/vulnerable-target.mjs")], {
    env: { ...process.env, DEMO_PORT: String(DEMO_PORT), DEMO_HOST: "127.0.0.1" },
    stdio: "ignore",
  });
  await waitFor(`${DEMO}/`);
});

test.after(async () => {
  if (demoProc) demoProc.kill();
  if (demoTmp) await rm(demoTmp, { recursive: true, force: true });
});

function hasFinding(result, title, severity) {
  return result.findings.some((f) => f.title.includes(title) && (!severity || f.severity === severity));
}

// T1：demo 首页综合扫描
test("T1 demo 首页综合扫描", async () => {
  const r = await scanWeb({ url: `${DEMO}/` });
  assert.equal(r.status, 200);
  assert.equal(r.exposedCount, 3, "/.env、/phpinfo.php、/admin/ 三个真实暴露路径");
  assert.ok(hasFinding(r, "敏感路径可直接访问", "high"));
  assert.ok(hasFinding(r, "缺少 4 个安全响应头", "medium"), "HTTP 下不报 HSTS 缺失");
  assert.ok(hasFinding(r, "Cookie 安全属性不完整", "medium"), "HTTP 下仅报 HttpOnly 与 SameSite");
  assert.ok(hasFinding(r, "服务指纹暴露", "low"));
  assert.ok(hasFinding(r, "框架指纹暴露", "low"));
  assert.ok(hasFinding(r, "公开信息文件", "info"));
  assert.equal(r.findings.length, 6);
});

// T2：demo SQL 注入（报错型 + 布尔型）
test("T2 demo SQL 注入接口", async () => {
  const r = await testSqli({ url: `${DEMO}/item?id=1` });
  assert.equal(r.vulnerable, true);
  assert.ok(hasFinding(r, "SQL 注入（报错型）", "critical"));
  assert.ok(hasFinding(r, "SQL 注入（布尔型）", "critical"));
  assert.equal(r.booleanProbe.stable, true);
});

// T3：demo 反射型 XSS
test("T3 demo 反射型 XSS 接口", async () => {
  const r = await testXss({ url: `${DEMO}/login?name=guest` });
  assert.equal(r.reflected, true);
  assert.equal(r.executable, true);
  assert.ok(hasFinding(r, "反射型 XSS", "high"));
});

// T4：安全配置良好基线
test("T4 安全配置良好基线 0 条问题", async () => {
  const { server, url } = await startServer((req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Strict-Transport-Security": "max-age=31536000",
      "Content-Security-Policy": "default-src 'self'",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    });
    res.end("<html><head><title>Clean</title></head><body>OK</body></html>");
  });
  try {
    const r = await scanWeb({ url });
    assert.equal(r.findings.length, 0);
    assert.equal(r.exposedCount, 0);
  } finally { server.close(); }
});

// T7：静态 SPA 兜底（所有路径返回同一 200 HTML）
test("T7 静态 SPA 软 404 抑制与统计正确", async () => {
  const body = "<html><head><title>SPA</title></head><body><div id='root'></div></body></html>";
  const { server, url } = await startServer((req, res) => { res.writeHead(200, { "Content-Type": "text/html" }); res.end(body); });
  try {
    const r = await scanWeb({ url });
    assert.equal(r.exposedCount, 0);
    assert.ok(r.soft404Count >= 5);
    assert.match(r.summary, /命中 0 个敏感路径/);
    assert.doesNotMatch(r.summary, /命中 6 个敏感路径/);
    assert.ok(r.exposedPaths.filter((p) => p.status === 200).every((p) => p.soft404 === true));
  } finally { server.close(); }
});

// T8：动态 nonce SPA 兜底
test("T8 动态 nonce SPA 不误报敏感路径", async () => {
  const { server, url } = await startServer((req, res) => {
    const nonce = Math.random().toString(36).slice(2) + Date.now();
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<html><head><title>SPA</title><meta name="nonce" content="${nonce}"></head><body><div id="root">app-${nonce}</div></body></html>`);
  });
  try {
    const r = await scanWeb({ url });
    assert.equal(r.exposedCount, 0, "动态 nonce 不应触发高危误报");
    assert.ok(!hasFinding(r, "敏感路径可直接访问"));
  } finally { server.close(); }
});

// T9：/admin/ 302 跳转到 /login
test("T9 受保护后台重定向不计暴露", async () => {
  const { server, url } = await startServer((req, res) => {
    if (req.url === "/admin/") { res.writeHead(302, { Location: "/login" }); res.end(); return; }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><head><title>Login</title></head><body><form><input type='password'></form></body></html>");
  });
  try {
    const r = await scanWeb({ url });
    assert.equal(r.exposedCount, 0);
    assert.ok(r.redirectCount >= 1);
    assert.ok(r.exposedPaths.find((p) => p.path === "/admin/").note.includes("登录页"));
  } finally { server.close(); }
});

// T10：XSS 反射在 textarea 内
test("T10 textarea 回显降级为提示", async () => {
  const { server, url } = await startServer((req, res) => {
    const name = new URL(req.url, "http://x").searchParams.get("name") ?? "";
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<html><body><textarea name="bio">${name}</textarea></body></html>`);
  });
  try {
    const r = await testXss({ url: `${url}/?name=guest` });
    assert.equal(r.reflected, true);
    assert.equal(r.executable, false);
    assert.equal(r.context, "textarea-literal");
    assert.ok(!hasFinding(r, "反射型 XSS", "high"));
    assert.ok(hasFinding(r, "疑似反射（非可执行上下文）", "info"));
  } finally { server.close(); }
});

// T11：普通页面正文含 MySQL 报错文本
test("T11 页面原有报错文本不误报 SQL 注入", async () => {
  const { server, url } = await startServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><body><p>文档示例：You have an error in your SQL syntax; 这是历史说明文字。</p></body></html>");
  });
  try {
    const r = await testSqli({ url: `${url}/item?id=1` });
    assert.ok(!hasFinding(r, "SQL 注入（报错型）"));
  } finally { server.close(); }
});

// T12：普通页面响应长度每次变化
test("T12 动态长度页面不误报布尔型 SQL 注入", async () => {
  const { server, url } = await startServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<html><body><p>${"x".repeat(Math.floor(Math.random() * 400))}</p></body></html>`);
  });
  try {
    const r = await testSqli({ url: `${url}/item?id=1` });
    assert.ok(!hasFinding(r, "SQL 注入（布尔型）"));
  } finally { server.close(); }
});

// T14 + P1-1：Web API 错误语义与异常报告名不崩服务
test("T13/T14 Web API 异常路径、非法输入与服务存活", async () => {
  const port = await freePort();
  const reportsDir = path.join(demoTmp, "reports");
  const proc = spawn(process.execPath, [path.join(ROOT, "web/server.mjs")], {
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", REPORTS_DIR: reportsDir },
    stdio: "ignore",
  });
  const base = `http://127.0.0.1:${port}`;
  try {
    await waitFor(`${base}/api/health`);
    const health = await fetch(`${base}/api/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.version, "1.1.0");

    // T13：畸形报告名应 4xx，且进程存活
    const bad = await fetch(`${base}/api/reports/..%2F..%2Fpackage.json`);
    assert.ok(bad.status >= 400 && bad.status < 500, `期望 4xx，实际 ${bad.status}`);
    assert.equal((await fetch(`${base}/api/health`)).status, 200, "Web 进程必须存活");

    // T14：非法协议与非法 JSON 均 400
    const badProto = await fetch(`${base}/api/scan`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "ftp://127.0.0.1/a" }),
    });
    assert.equal(badProto.status, 400);
    const badJson = await fetch(`${base}/api/scan`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{not-json",
    });
    assert.equal(badJson.status, 400);

    // T5：报告生成、列表、读取、下载链路
    const scan = await scanWeb({ url: `${DEMO}/` });
    const created = await fetch(`${base}/api/report`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: "回归测试报告", target: DEMO, summary: scan.summary, findings: scan.findings, format: "md" }),
    }).then((r) => r.json());
    assert.equal(created.ok, true);
    const name = created.data.name;
    assert.equal((await fetch(`${base}/api/reports`)).status, 200);
    const read = await fetch(`${base}/api/reports/${encodeURIComponent(name)}`).then((r) => r.json());
    assert.equal(read.ok, true);
    assert.ok(read.content.includes("回归测试报告"));
    const dl = await fetch(`${base}/api/reports/${encodeURIComponent(name)}?download=1`);
    assert.equal(dl.status, 200);
    assert.match(dl.headers.get("content-disposition") || "", /attachment/);

    // 低优先级：append_section 不自动新建不存在的文件；HTML 报告转义
    await assert.rejects(() => appendSection({ file: "missing.md", heading: "h", body: "b" }, reportsDir), /不存在/);
    const htmlReport = await createReport({
      title: "<img src=x onerror=alert(1)>", target: DEMO, summary: "test",
      findings: [{ severity: "high", title: "<script>alert(1)</script>" }], format: "html",
    }, reportsDir);
    const htmlContent = await fetch(`${base}/api/reports/${encodeURIComponent(htmlReport.name)}`).then((r) => r.json());
    assert.doesNotMatch(htmlContent.content, /<script>alert\(1\)<\/script>/);
    assert.match(htmlContent.content, /&lt;script&gt;/);
  } finally {
    proc.kill();
  }
});

// T6：MCP 快速回归
test("T6 MCP stdio 初始化、工具列表与调用", async () => {
  async function mcpRoundTrip(script, messages, extraEnv = {}) {
    const proc = spawn(process.execPath, [path.join(ROOT, script)], {
      stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, ...extraEnv },
    });
    const lines = [];
    let buffer = "";
    proc.stdout.on("data", (chunk) => {
      buffer += chunk.toString();
      let idx;
      while ((idx = buffer.indexOf("\n")) >= 0) { lines.push(buffer.slice(0, idx)); buffer = buffer.slice(idx + 1); }
    });
    for (const msg of messages) proc.stdin.write(JSON.stringify(msg) + "\n");
    proc.stdin.end();
    await new Promise((resolve) => proc.on("close", resolve));
    return lines.map((l) => JSON.parse(l));
  }
  const scanRes = await mcpRoundTrip("mcp/vulnscan.mjs", [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "scan_web", arguments: { url: `${DEMO}/` } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "test_xss", arguments: { url: `${DEMO}/login?name=guest` } } },
  ]);
  assert.equal(scanRes.length, 4);
  assert.equal(scanRes[0].result.protocolVersion, "2025-03-26");
  assert.deepEqual(scanRes[1].result.tools.map((t) => t.name), ["scan_web", "http_probe", "test_sqli", "test_xss"]);
  assert.equal(scanRes[2].result.structuredContent.exposedCount, 3);
  assert.equal(scanRes[3].result.structuredContent.executable, true);

  const reportRes = await mcpRoundTrip("mcp/report.mjs", [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "create_report", arguments: { title: "MCP 报告", target: DEMO, findings: [] } } },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "append_section", arguments: { file: "nope.md", heading: "x", body: "y" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "read_report", arguments: { file: "../../package.json" } } },
  ], { PI_REPORT_DIR: path.join(demoTmp, "mcp-reports") });
  assert.deepEqual(reportRes[0].result.tools.map((t) => t.name), ["create_report", "append_section", "list_reports", "read_report"]);
  assert.equal(reportRes[1].result.structuredContent.ok, true);
  assert.ok(reportRes[2].error, "append_section 不存在文件应报错");
  assert.ok(reportRes[3].error, "路径越界应返回 JSON-RPC error");
});

test("httpProbe 返回完整响应头", async () => {
  const r = await httpProbe({ url: `${DEMO}/` });
  assert.equal(r.status, 200);
  assert.equal(r.headers["x-powered-by"], "PHP/5.4");
});
