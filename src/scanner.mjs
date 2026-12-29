#!/usr/bin/env node
/**
 * 扫描核心：只做只读的主动探测。
 * - 安全响应头 / 服务指纹 / 敏感路径（软 404 + 重定向感知）
 * - SQL 注入（基线扣除 + 多轮布尔对照）
 * - 反射型 XSS（HTML 上下文分级）
 *
 * 该模块被 MCP 服务与 Web 后端共用，保证两个入口行为一致。
 * v1.1.0：依据孙浩然测试报告修复 P1-2 / P1-3 / P2-1 / P2-2 / P2-6。
 */
const USER_AGENT = "vulnscan-agent/1.1";
const DEFAULT_TIMEOUT_MS = 10000;
export const DEFAULT_SCAN_BUDGET_MS = 45000;
export const MAX_RESPONSE_BYTES = 3 * 1024 * 1024;
export const MAX_PATHS = 12;
const PATH_CONCURRENCY = 3;

export class ValidationError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = "ValidationError";
    this.status = status;
  }
}
export class UpstreamError extends Error {
  constructor(message, status = 502) {
    super(message);
    this.name = "UpstreamError";
    this.status = status;
  }
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_LABEL = {
  critical: "严重", high: "高危", medium: "中危", low: "低危", info: "提示",
};

/** 为常见问题补充修复建议，报告与前端都会用到。 */
const SUGGESTIONS = {
  服务指纹暴露: "在反向代理或应用配置中移除或改写 Server 响应头，避免暴露中间件与版本号。",
  框架指纹暴露: "关闭 X-Powered-By（如 PHP 的 expose_php=Off），减少攻击面信息。",
  缺少安全响应头: "在网关或应用入口统一补充 HSTS、CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy。",
  "Cookie 安全属性不完整": "为 Cookie 增加 HttpOnly、Secure、SameSite 属性，降低脚本窃取与跨站携带风险。",
  敏感路径可直接访问: "将备份、配置、调试文件移出 Web 根目录，或在服务器层直接返回 403/404。",
  "SQL 注入（报错型）": "使用参数化查询/预编译语句，关闭数据库错误回显，并为数据库账号降权。",
  "SQL 注入（布尔型）": "使用参数化查询/预编译语句，对输入做类型校验，统一错误页面避免布尔差异。",
  "反射型 XSS": "对输出做上下文相关的编码，开启 CSP，优先使用模板引擎的自动转义。",
  "疑似反射（非可执行上下文）": "载荷在 textarea、title、注释或属性等非可执行上下文中回显，请人工复核编码是否正确，并避免后续被拼接进可执行上下文。",
};

function suggestionFor(title) {
  if (SUGGESTIONS[title]) return SUGGESTIONS[title];
  if (title.includes("安全响应头")) return SUGGESTIONS["缺少安全响应头"];
  for (const [key, value] of Object.entries(SUGGESTIONS)) {
    if (title.includes(key) || key.includes(title)) return value;
  }
  return "结合业务场景修复，并在修复后重新扫描验证。";
}

export function enrichFindings(findings = []) {
  return findings.map((item, index) => ({
    index: index + 1,
    severity: SEVERITY_ORDER.includes(item.severity) ? item.severity : "info",
    title: String(item.title ?? item.name ?? "未命名问题"),
    detail: String(item.detail ?? ""),
    evidence: String(item.evidence ?? ""),
    suggestion: String(item.suggestion ?? suggestionFor(String(item.title ?? item.name ?? ""))),
  }));
}

/** 校验并规范化目标地址，只允许 http/https；非法输入映射 400。 */
export function targetUrl(input) {
  if (typeof input !== "string" || !input.trim()) {
    throw new ValidationError("缺少参数 url");
  }
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new ValidationError(`无法解析目标地址: ${input}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ValidationError(`只支持 http/https，收到 ${url.protocol}`);
  }
  return url;
}

/**
 * 发起一次请求：单请求超时与全局扫描预算取最小值；响应体上限 3 MB，超限截断。
 */
async function request(url, init = {}, timeoutMs = DEFAULT_TIMEOUT_MS, deadline = Infinity) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) {
    return { ok: false, status: 0, headers: new Headers(), body: "", finalUrl: url, length: 0, error: "全局扫描预算已耗尽" };
  }
  const budgetMs = Math.max(1, Math.min(timeoutMs, remaining));
  try {
    const response = await fetch(url, {
      ...init,
      redirect: "follow",
      signal: AbortSignal.timeout(budgetMs),
      headers: { "User-Agent": USER_AGENT, ...(init.headers ?? {}) },
    });
    let body = "";
    let truncated = false;
    if (response.body) {
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let bytes = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > MAX_RESPONSE_BYTES) {
          truncated = true;
          await reader.cancel().catch(() => {});
          break;
        }
        body += decoder.decode(value, { stream: true });
      }
      body += decoder.decode();
    } else {
      body = await response.text().catch(() => "");
    }
    return {
      ok: true, status: response.status, headers: response.headers, body,
      finalUrl: response.url, length: body.length, truncated,
    };
  } catch (error) {
    return {
      ok: false, status: 0, headers: new Headers(), body: "", finalUrl: url, length: 0,
      error: String(error),
    };
  }
}

function titleOf(body) {
  const match = /<title[^>]*>([^<]*)<\/title>/i.exec(body);
  return match ? match[1].trim().slice(0, 120) : null;
}

/** 安全响应头与 Cookie 属性检查；HTTP 场景跳过 HSTS 与 Secure（P2-2）。 */
function inspectHeaders(headers, findings, isHttps) {
  const missing = [];
  const required = [
    ["strict-transport-security", "缺少 HSTS，HTTP 明文可被降级", !isHttps],
    ["content-security-policy", "缺少 CSP，XSS 缺少第二道防线", false],
    ["x-frame-options", "缺少 X-Frame-Options，存在点击劫持风险", false],
    ["x-content-type-options", "缺少 X-Content-Type-Options，存在 MIME 嗅探风险", false],
    ["referrer-policy", "缺少 Referrer-Policy，可能泄露来源地址", false],
  ];
  for (const [name, detail, httpOnly] of required) {
    if (httpOnly) continue;
    if (!headers.get(name)) missing.push({ header: name, detail });
  }
  const cookieIssues = [];
  const cookies = headers.getSetCookie?.() ?? [];
  for (const cookie of cookies) {
    const name = cookie.split("=")[0].trim();
    const issues = [];
    if (!/;\s*HttpOnly/i.test(cookie)) issues.push("缺少 HttpOnly");
    if (isHttps && !/;\s*Secure/i.test(cookie)) issues.push("缺少 Secure");
    if (!/;\s*SameSite/i.test(cookie)) issues.push("缺少 SameSite");
    if (issues.length > 0) cookieIssues.push({ cookie: name, issues });
  }
  const banner = headers.get("server");
  const poweredBy = headers.get("x-powered-by");
  if (banner) findings.push({ severity: "low", title: "服务指纹暴露", detail: `Server: ${banner}` });
  if (poweredBy) findings.push({ severity: "low", title: "框架指纹暴露", detail: `X-Powered-By: ${poweredBy}` });
  if (missing.length > 0) {
    findings.push({
      severity: "medium",
      title: `缺少 ${missing.length} 个安全响应头`,
      detail: missing.map((item) => item.header).join(", "),
    });
  }
  for (const item of cookieIssues) {
    findings.push({
      severity: "medium",
      title: "Cookie 安全属性不完整",
      detail: `${item.cookie}: ${item.issues.join("、")}`,
    });
  }
  return { missing, cookieIssues, banner, poweredBy, isHttps };
}

/** 去掉动态噪声（nonce/token/长随机串/时间戳）后用于结构比对。 */
function stripDynamic(text) {
  return String(text ?? "")
    .replace(/\b(nonce|csrf[-_]?token|token|timestamp|_ts|requestid|request[-_]?id)\b\s*[:=]\s*["']?[A-Za-z0-9_\-.%+/=]+/gi, "$1=<dyn>")
    .replace(/(content|value|data-[a-z-]+)\s*=\s*["'][A-Za-z0-9_\-]{8,}["']/gi, '$1="<dyn>"')
    .replace(/[0-9a-f]{12,}/gi, "<hex>")
    .replace(/\b[A-Za-z0-9_-]{10,}\b/g, "<rand>")
    .replace(/\b1\d{9,12}\b/g, "<ts>")
    .replace(/\s+/g, " ")
    .trim();
}

function shingles(text, step = 2) {
  const clean = stripDynamic(text).toLowerCase();
  const set = new Set();
  for (let i = 0; i + 3 <= clean.length; i += step) set.add(clean.slice(i, i + 3));
  return set;
}

function jaccard(a, b) {
  if (a.size === 0 || b.size === 0) return a.size === b.size ? 1 : 0;
  let inter = 0;
  for (const item of a) if (b.has(item)) inter++;
  return inter / (a.size + b.size - inter);
}

/** 软 404 判定：与首页或随机不存在路径基线做全等/结构相似度比较。 */
function isSoftNotFound(body, baselineBodies) {
  if (body.trim() === "") return true;
  if (/^\s*(\d{3}\s+)?(404\s+Not\s+Found|Not\s+Found|页面不存在|页面未找到)/i.test(body) && body.length < 5000) return true;
  const norm = stripDynamic(body);
  const sh = shingles(body);
  for (const baseline of baselineBodies) {
    if (norm === stripDynamic(baseline)) return true;
    if (jaccard(sh, shingles(baseline)) >= 0.82) return true;
  }
  return /站点创建成功|404 Not Found|页面不存在|页面未找到/.test(body.slice(0, 3000)) && body.length < 5000;
}

/** 敏感路径的默认风险等级：robots.txt 通常是公开的，只作为信息提示。 */
const PATH_SEVERITY = {
  "/robots.txt": "info",
  "/.git/HEAD": "high",
  "/.env": "high",
  "/phpinfo.php": "high",
  "/admin/": "high",
  "/server-status": "high",
};

function isLoginRedirect(finalUrl, body) {
  return /login|signin|sign-?in|auth|passport|session/i.test(finalUrl) || /type=["']?password/i.test(body);
}

/** 敏感路径探测：随机基线 + 重定向感知 + 并发限流（P1-2 / P2-6）。 */
async function probePaths(base, pathList, baselineBodies, deadline) {
  const results = [];
  const queue = [...pathList];
  async function worker() {
    while (queue.length > 0) {
      const path = queue.shift();
      const url = new URL(path, base).href;
      const result = await request(url, {}, DEFAULT_TIMEOUT_MS, deadline);
      if (!result.ok) {
        results.push({ path, status: 0, severity: null, soft404: false, note: `请求失败: ${result.error}` });
        continue;
      }
      const reqPath = new URL(url).pathname;
      let finalPath = reqPath;
      try { finalPath = new URL(result.finalUrl).pathname; } catch {}
      if (finalPath !== reqPath) {
        results.push({
          path, status: result.status, finalUrl: result.finalUrl, severity: null, soft404: false,
          note: isLoginRedirect(result.finalUrl, result.body) ? "重定向至登录页，未直接暴露" : "发生重定向，未直接暴露",
        });
      } else if (result.status === 200 && isSoftNotFound(result.body, baselineBodies)) {
        results.push({ path, status: 200, severity: null, soft404: true, note: "软 404，不计入风险" });
      } else if (result.status === 200) {
        results.push({ path, status: 200, severity: PATH_SEVERITY[path] ?? "high", soft404: false });
      } else if (result.status === 403) {
        results.push({ path, status: 403, severity: null, soft404: false, note: "存在但受保护 (403)" });
      } else {
        results.push({ path, status: result.status, severity: null, soft404: false, note: `HTTP ${result.status}` });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(PATH_CONCURRENCY, pathList.length) }, worker));
  return pathList.map((path) => results.find((item) => item.path === path)).filter(Boolean);
}

export const DEFAULT_PATHS = [
  "/robots.txt", "/.git/HEAD", "/.env", "/phpinfo.php", "/admin/", "/server-status",
];

export async function scanWeb(args = {}) {
  if (!args.url) throw new ValidationError("缺少参数 url");
  const base = targetUrl(args.url).href;
  const budgetMs = Math.min(Math.max(Number(args.budgetMs) || DEFAULT_SCAN_BUDGET_MS, 2000), 90000);
  const deadline = Date.now() + budgetMs;
  const findings = [];
  const main = await request(base, {}, DEFAULT_TIMEOUT_MS, deadline);
  if (!main.ok) throw new UpstreamError(`目标不可达: ${main.error}`);
  const isHttps = new URL(main.finalUrl).protocol === "https:";
  const headerInfo = inspectHeaders(main.headers, findings, isHttps);

  // 用随机不存在路径建立独立软 404 基线，抵御动态 nonce SPA 误报
  const randomPath = `/.vulnscan-404-${Math.random().toString(36).slice(2, 10)}`;
  const baselineProbe = await request(new URL(randomPath, base).href, {}, DEFAULT_TIMEOUT_MS, deadline);
  const baselineBodies = [main.body];
  if (baselineProbe.ok && baselineProbe.status === 200) baselineBodies.push(baselineProbe.body);

  const paths = (Array.isArray(args.paths) && args.paths.length > 0 ? args.paths : DEFAULT_PATHS)
    .slice(0, MAX_PATHS)
    .map(String);
  const exposed = await probePaths(base, paths, baselineBodies, deadline);
  const highPaths = exposed.filter((p) => p.status === 200 && p.severity === "high").map((p) => p.path);
  const infoPaths = exposed.filter((p) => p.status === 200 && p.severity === "info").map((p) => p.path);
  const soft404Count = exposed.filter((p) => p.soft404).length;
  const redirectCount = exposed.filter((p) => p.finalUrl).length;

  if (highPaths.length > 0) {
    findings.push({ severity: "high", title: "敏感路径可直接访问", detail: highPaths.join("、") });
  }
  if (infoPaths.length > 0) {
    findings.push({
      severity: "info", title: "公开信息文件", detail: infoPaths.join("、"),
      suggestion: "确认 robots.txt 等公开文件未泄露后台或备份目录；隐藏敏感路径不应只依赖 robots.txt。",
    });
  }
  const title = titleOf(main.body);
  return {
    target: base, finalUrl: main.finalUrl, status: main.status, title,
    server: headerInfo.banner, poweredBy: headerInfo.poweredBy, length: main.length,
    truncated: Boolean(main.truncated), isHttps,
    missingSecurityHeaders: headerInfo.missing,
    cookieIssues: headerInfo.cookieIssues,
    exposedPaths: exposed,
    exposedCount: highPaths.length,
    soft404Count,
    redirectCount,
    findings: enrichFindings(findings),
    summary: `HTTP ${main.status}，缺失 ${headerInfo.missing.length} 个安全头，命中 ${highPaths.length} 个敏感路径`
      + (soft404Count ? `（抑制 ${soft404Count} 个软 404）` : "")
      + (redirectCount ? `（${redirectCount} 个路径重定向未计暴露）` : ""),
  };
}

const SQL_ERROR_SIGNATURES = [
  { pattern: /You have an error in your SQL syntax/i, db: "MySQL" },
  { pattern: /supplied argument is not a valid MySQL/i, db: "MySQL" },
  { pattern: /Warning:\s*mysql_/i, db: "MySQL" },
  { pattern: /XPATH syntax error/i, db: "MySQL (extractvalue)" },
  { pattern: /Duplicate entry .* for key .*group_key/i, db: "MySQL (floor/rand)" },
  { pattern: /SQLSTATE\[/i, db: "PDO" },
  { pattern: /Unclosed quotation mark after the character string/i, db: "MSSQL" },
  { pattern: /ORA-\d{5}/i, db: "Oracle" },
  { pattern: /PostgreSQL.*ERROR/i, db: "PostgreSQL" },
  { pattern: /SQLiteException/i, db: "SQLite" },
];

function cleanEvidence(text) {
  return String(text ?? "")
    .replace(/<[^>]*>/g, " ")
    .replace(/\u00a0/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 220);
}

function errorEvidence(body, pattern) {
  const index = body.search(pattern);
  if (index < 0) return null;
  return cleanEvidence(body.slice(index, index + 200));
}

function setParam(url, param, value) {
  const target = new URL(url.href);
  target.searchParams.set(param, value);
  return target;
}

/** 取 URL 中的最后一个参数作为默认注入点。 */
export function defaultParam(url) {
  const keys = [...url.searchParams.keys()];
  return keys.at(-1) ?? null;
}

/**
 * SQL 注入检测（P2-1）：
 * 1. 报错型：扣除 baseline 已存在的错误特征后，只有新增报错才算命中；
 * 2. 布尔型：3 轮同参数对照 + 页面自身稳定性校验，避免动态长度页面误报 critical。
 */
export async function testSqli(args = {}) {
  if (!args.url) throw new ValidationError("缺少参数 url");
  const url = targetUrl(args.url);
  const param = args.param || defaultParam(url);
  if (!param) throw new ValidationError("URL 中没有可注入的参数，请显式传入 param");
  const originalValue = url.searchParams.get(param) ?? "1";
  const deadline = Date.now() + Math.min(Math.max(Number(args.budgetMs) || DEFAULT_SCAN_BUDGET_MS, 2000), 90000);
  const baseline = await request(url.href, {}, DEFAULT_TIMEOUT_MS, deadline);
  if (!baseline.ok) throw new UpstreamError(`目标不可达: ${baseline.error}`);

  const baselineErrorKeys = new Set(
    SQL_ERROR_SIGNATURES.filter((sig) => sig.pattern.test(baseline.body)).map((sig) => `${sig.db}:${sig.pattern.source}`)
  );
  const newErrorHit = (body) => SQL_ERROR_SIGNATURES.find(
    (sig) => sig.pattern.test(body) && !baselineErrorKeys.has(`${sig.db}:${sig.pattern.source}`)
  );

  const payloads = ["'", "\"", "')", "') -- ", "' and 1=1 -- ", "' and 1=2 -- "];
  const results = [];
  const findings = [];
  const errorHits = [];
  for (const payload of payloads) {
    const target = setParam(url, param, `${originalValue}${payload}`);
    const result = await request(target.href, {}, DEFAULT_TIMEOUT_MS, deadline);
    const hit = result.ok ? newErrorHit(result.body) : null;
    results.push({
      payload, url: target.href, status: result.status, length: result.length,
      errorSignature: hit ? hit.db : null,
    });
    if (hit) errorHits.push({ payload, db: hit.db, evidence: errorEvidence(result.body, hit.pattern) });
  }
  if (errorHits.length > 0) {
    const first = errorHits[0];
    findings.push({
      severity: "critical", title: "SQL 注入（报错型）",
      detail: `参数 ${param}，载荷 ${errorHits.map((item) => JSON.stringify(item.payload)).join("、")} 触发 ${first.db} 报错`,
      evidence: first.evidence,
    });
  }

  // 先检查页面自身长度是否稳定，避免动态页面产生伪布尔差异
  const repeat = await request(url.href, {}, DEFAULT_TIMEOUT_MS, deadline);
  const baselineDrift = Math.abs((repeat.ok ? repeat.length : baseline.length) - baseline.length);
  const baselineLength = Math.max(baseline.length, repeat.ok ? repeat.length : 0);
  const threshold = Math.max(20, Math.round(Math.max(baselineLength, 1) * 0.03));
  const rounds = [];
  for (let i = 0; i < 3; i++) {
    const t = await request(setParam(url, param, `${originalValue}' and 1=1 -- `).href, {}, DEFAULT_TIMEOUT_MS, deadline);
    const f = await request(setParam(url, param, `${originalValue}' and 1=2 -- `).href, {}, DEFAULT_TIMEOUT_MS, deadline);
    if (!t.ok || !f.ok) continue;
    rounds.push({ trueLength: t.length, falseLength: f.length, difference: t.length - f.length, sameStatus: t.status === f.status });
  }
  const diffs = rounds.map((r) => r.difference);
  const trueLengths = rounds.map((r) => r.trueLength);
  const falseLengths = rounds.map((r) => r.falseLength);
  const stable = rounds.length === 3
    && baselineDrift < threshold
    && rounds.every((r) => r.sameStatus && r.difference >= threshold)
    && Math.max(...trueLengths) - Math.min(...trueLengths) < threshold
    && Math.max(...falseLengths) - Math.min(...falseLengths) < threshold;
  const avgDifference = diffs.length ? Math.round(diffs.reduce((a, b) => a + b, 0) / diffs.length) : 0;
  if (stable) {
    findings.push({
      severity: "critical", title: "SQL 注入（布尔型）",
      detail: `参数 ${param}: 3 轮 and 1=1 / and 1=2 平均长度差 ${avgDifference}（阈值 ${threshold}），响应稳定`,
    });
  }
  return {
    target: baseline.finalUrl, param, baselineLength, baselineDrift,
    booleanProbe: {
      rounds, trueLength: trueLengths[0] ?? 0, falseLength: falseLengths[0] ?? 0,
      difference: avgDifference, threshold, stable,
    },
    results, findings: enrichFindings(findings), vulnerable: findings.length > 0,
    summary: findings.length > 0 ? `在参数 ${param} 上确认 SQL 注入` : `参数 ${param} 未发现 SQL 注入`,
  };
}

/** 证据中保留载荷原文，但转义尖括号，避免在 Markdown/HTML 中被当成标签。 */
function escapeEvidence(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

/** 判断回显点所处的 HTML 上下文（P1-3）。 */
function xssContext(body, payload) {
  const idx = body.indexOf(payload);
  if (idx < 0) return "none";
  const before = body.slice(Math.max(0, idx - 500), idx);
  const openTags = [...before.matchAll(/<([a-z][a-z0-9-]*)\b([^>]*)>/gi)];
  if (openTags.length > 0) {
    const last = openTags.at(-1);
    const name = last[1].toLowerCase();
    const afterTag = before.slice(last.index + last[0].length);
    const closed = new RegExp(`</${name}\\s*>`, "i").test(afterTag);
    if (!closed) {
      if (["textarea", "title", "style", "xmp", "plaintext", "noscript", "script"].includes(name)) {
        return `${name}-literal`;
      }
      if (/=\s*["']?[^"'>]*$/.test(last[2]) || /\b(?:value|href|src|alt|title|placeholder|class|id|name)\s*=\s*["']?[^"'>]*$/i.test(last[2])) {
        return "attribute";
      }
    }
  }
  const commentOpen = before.lastIndexOf("<!--");
  const commentClose = before.lastIndexOf("-->");
  if (commentOpen > commentClose) return "comment";
  if (/<[a-z][^>]*>/i.test(payload) && !/&lt;/.test(body.slice(idx, idx + payload.length))) return "html";
  return "text";
}

const NON_EXECUTABLE_CONTEXTS = new Set([
  "textarea-literal", "title-literal", "style-literal", "xmp-literal",
  "plaintext-literal", "noscript-literal", "script-literal", "comment", "text",
]);

/** 反射型 XSS：注入唯一标记，检查原样回显并按 HTML 上下文分级。 */
export async function testXss(args = {}) {
  if (!args.url) throw new ValidationError("缺少参数 url");
  const url = targetUrl(args.url);
  const param = args.param || defaultParam(url);
  if (!param) throw new ValidationError("URL 中没有可注入的参数，请显式传入 param");
  const payload = args.payload || '<img src=x onerror=alert(1)>';
  const marker = payload.includes("vulnscan") ? "vulnscan" : "onerror=alert(1)";
  const target = setParam(url, param, payload);
  const result = await request(target.href, {}, DEFAULT_TIMEOUT_MS);
  if (!result.ok) throw new UpstreamError(`目标不可达: ${result.error}`);
  const reflected = result.body.includes(payload);
  const context = reflected ? xssContext(result.body, payload) : "none";
  const executable = reflected && !NON_EXECUTABLE_CONTEXTS.has(context);
  let findings = [];
  if (executable) {
    findings = [{
      severity: "high", title: "反射型 XSS",
      detail: `参数 ${param} 在 ${context} 上下文原样回显载荷 ${payload}`,
      evidence: `响应中检测到可执行上下文回显：${escapeEvidence(payload)}`,
    }];
  } else if (reflected) {
    findings = [{
      severity: "info", title: "疑似反射（非可执行上下文）",
      detail: `参数 ${param} 在 ${context} 上下文回显载荷，标签不会被解析执行`,
      evidence: `上下文：${context}；回显：${escapeEvidence(payload)}`,
    }];
  }
  return {
    target: result.finalUrl, param, payload, status: result.status,
    reflected, context, executable, markerPresent: result.body.includes(marker),
    findings: enrichFindings(findings),
    summary: executable ? `参数 ${param} 存在反射型 XSS`
      : reflected ? `参数 ${param} 存在非可执行上下文回显（${context}），建议人工复核`
      : `参数 ${param} 未发现反射型 XSS`,
  };
}

/** 单 URL 探测：建立基线，返回状态、标题、长度与全部响应头。 */
export async function httpProbe(args = {}) {
  if (!args.url) throw new ValidationError("缺少参数 url");
  const result = await request(targetUrl(args.url).href, {}, DEFAULT_TIMEOUT_MS);
  if (!result.ok) throw new UpstreamError(`目标不可达: ${result.error}`);
  return {
    url: result.finalUrl, status: result.status, title: titleOf(result.body),
    length: result.length, truncated: Boolean(result.truncated),
    headers: Object.fromEntries(result.headers.entries()),
  };
}
