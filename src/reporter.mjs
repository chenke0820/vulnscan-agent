#!/usr/bin/env node
/**
 * 报告渲染与落盘：Markdown / 纯文本 / HTML 三种格式。
 * v1.1.0：统一对目标可控字段做 HTML 转义；appendSection 不再自动新建文件。
 */
import { mkdir, readFile, readdir, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { enrichFindings, SEVERITY_ORDER, SEVERITY_LABEL, ValidationError } from "./scanner.mjs";

export const SEVERITY_COLOR = {
  critical: "#f43f5e", high: "#fb923c", medium: "#facc15", low: "#38bdf8", info: "#94a3b8",
};

/** 统一 HTML 转义，防止报告在阅读器中被注入标签。 */
export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function cell(value) {
  return escapeHtml(String(value ?? "")).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/** 解析报告名并限制在报告目录内；非法路径抛出 ValidationError（400）。 */
export function resolveReportPath(reportDir, name) {
  if (typeof name !== "string" || !name.trim()) throw new ValidationError("报告名为空");
  let decoded = name;
  try { decoded = decodeURIComponent(name); } catch { throw new ValidationError("报告名编码非法"); }
  if (decoded.includes("/") || decoded.includes("\\") || decoded.includes("\0") || decoded === "." || decoded === "..") {
    throw new ValidationError("非法报告名");
  }
  const root = path.resolve(reportDir);
  const target = path.resolve(root, decoded);
  if (target !== root && !target.startsWith(root + path.sep)) throw new ValidationError("禁止访问目录外路径");
  return target;
}

function safeFilename(title, format) {
  const stem = String(title || "vulnscan-report")
    .replace(/[\\/:*?"<>|\s]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60) || "vulnscan-report";
  const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  return `${stem}-${ts}.${format}`;
}

function renderMarkdown(title, target, summary, findings, sections) {
  const lines = [
    `# ${escapeHtml(title)}`, "",
    `- 扫描目标：${escapeHtml(target)}`,
    `- 生成时间：${new Date().toISOString()}`,
    `- 概述：${escapeHtml(summary)}`,
    `- 问题总数：${findings.length}`, "",
    "## 漏洞清单（按严重性排序）", "",
    "| 序号 | 严重性 | 漏洞名称 | 证据 | 修复建议 |",
    "| --- | --- | --- | --- | --- |",
  ];
  if (findings.length === 0) {
    lines.push("| — | — | 未发现问题 | — | — |");
  } else {
    for (const f of findings) {
      lines.push(`| ${f.index} | ${cell(SEVERITY_LABEL[f.severity] || f.severity)} | ${cell(f.title)} | ${cell(f.evidence || f.detail)} | ${cell(f.suggestion)} |`);
    }
  }
  lines.push("", "## 结论", "");
  lines.push(findings.length === 0
    ? "本次自动化探测未发现明显问题；建议结合业务上下文进行人工复核。"
    : `共检出 ${findings.length} 项问题，请按严重性从高到低修复后重新扫描验证。`);
  for (const s of sections ?? []) {
    lines.push("", `## ${escapeHtml(s.heading ?? "附加章节")}`, "", escapeHtml(s.body ?? ""));
  }
  return lines.join("\n") + "\n";
}

function renderText(title, target, summary, findings, sections) {
  const lines = [
    title, "=".repeat(Math.max(10, title.length)),
    `扫描目标: ${target}`,
    `生成时间: ${new Date().toISOString()}`,
    `概述: ${summary}`,
    `问题总数: ${findings.length}`, "",
    "漏洞清单:", "",
  ];
  for (const f of findings) {
    lines.push(`[${SEVERITY_LABEL[f.severity] || f.severity}] ${f.title}`);
    if (f.detail) lines.push(`  详情: ${f.detail}`);
    if (f.evidence) lines.push(`  证据: ${f.evidence}`);
    lines.push(`  建议: ${f.suggestion}`);
  }
  if (findings.length === 0) lines.push("未发现问题");
  for (const s of sections ?? []) {
    lines.push("", `## ${s.heading ?? "附加章节"}`, String(s.body ?? ""));
  }
  return lines.join("\n") + "\n";
}

function renderHtml(title, target, summary, findings, sections) {
  const rows = findings.length === 0
    ? `<tr><td colspan="5">未发现问题</td></tr>`
    : findings.map((f) => `<tr>
      <td>${f.index}</td>
      <td style="color:${SEVERITY_COLOR[f.severity] || SEVERITY_COLOR.info};font-weight:600">${escapeHtml(SEVERITY_LABEL[f.severity] || f.severity)}</td>
      <td>${escapeHtml(f.title)}<div class="detail">${escapeHtml(f.detail)}</div></td>
      <td><code>${escapeHtml(f.evidence || "—")}</code></td>
      <td>${escapeHtml(f.suggestion)}</td>
    </tr>`).join("\n");
  const extra = (sections ?? []).map((s) =>
    `<h2>${escapeHtml(s.heading ?? "附加章节")}</h2><pre>${escapeHtml(s.body ?? "")}</pre>`).join("\n");
  return `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<style>
body{background:#060a13;color:#e6edf7;font-family:system-ui,sans-serif;margin:0;padding:32px}
main{max-width:1100px;margin:auto}h1{color:#22d3ee}h2{color:#93a3b8;border-bottom:1px solid #263041;padding-bottom:6px}
table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #263041;padding:10px;vertical-align:top;text-align:left}
th{background:#0d1628}code{color:#a3e635;word-break:break-all}.detail{color:#93a3b8;font-size:12px;margin-top:4px}
</style></head><body><main>
<h1>${escapeHtml(title)}</h1>
<p>扫描目标：<code>${escapeHtml(target)}</code> · 生成时间：${escapeHtml(new Date().toISOString())}</p>
<p>概述：${escapeHtml(summary)} · 问题总数：${findings.length}</p>
<h2>漏洞清单</h2><table><thead><tr><th>序号</th><th>严重性</th><th>漏洞名称</th><th>证据</th><th>修复建议</th></tr></thead>
<tbody>${rows}</tbody></table>
<h2>结论</h2><p>${findings.length === 0 ? "本次自动化探测未发现明显问题；建议结合业务上下文进行人工复核。" : `共检出 ${findings.length} 项问题，请按严重性从高到低修复后重新扫描验证。`}</p>
${extra}</main></body></html>\n`;
}

export async function createReport(args = {}, reportDir) {
  const title = String(args.title ?? "").trim();
  if (!title) throw new ValidationError("缺少报告标题");
  const format = ["md", "txt", "html"].includes(args.format) ? args.format : "md";
  const target = String(args.target ?? "");
  const summary = String(args.summary ?? "由 vulnscan-agent 自动生成");
  const findings = enrichFindings(Array.isArray(args.findings) ? args.findings : [])
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
    .map((f, i) => ({ ...f, index: i + 1 }));
  const content = format === "html" ? renderHtml(title, target, summary, findings, args.sections)
    : format === "txt" ? renderText(title, target, summary, findings, args.sections)
    : renderMarkdown(title, target, summary, findings, args.sections);
  const root = path.resolve(reportDir);
  await mkdir(root, { recursive: true });
  const name = args.filename ? path.basename(String(args.filename)) : safeFilename(title, format);
  const filePath = resolveReportPath(root, name);
  await writeFile(filePath, content, "utf8");
  return { ok: true, name, file: name, format, size: Buffer.byteLength(content), path: filePath, summary };
}

export async function appendSection(args = {}, reportDir) {
  const file = args.file;
  if (!file) throw new ValidationError("缺少参数 file");
  if (!args.heading) throw new ValidationError("缺少参数 heading");
  const filePath = resolveReportPath(reportDir, file);
  let content;
  try {
    content = await readFile(filePath, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") throw new ValidationError("目标报告不存在，append_section 不会自动新建文件");
    throw error;
  }
  const addition = `\n## ${escapeHtml(String(args.heading))}\n\n${escapeHtml(String(args.body ?? ""))}\n`;
  const updated = content.trimEnd() + "\n" + addition;
  await writeFile(filePath, updated, "utf8");
  return { ok: true, name: path.basename(filePath), size: Buffer.byteLength(updated) };
}

export async function listReports(reportDir, limit = 50) {
  const root = path.resolve(reportDir);
  await mkdir(root, { recursive: true });
  const entries = await readdir(root, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const info = await stat(path.join(root, entry.name));
    files.push({ name: entry.name, size: info.size, mtime: info.mtime.toISOString() });
  }
  files.sort((a, b) => b.mtime.localeCompare(a.mtime));
  return { reports: files.slice(0, limit), count: files.length, reportDir: root };
}

export async function readReport(name, reportDir) {
  const filePath = resolveReportPath(reportDir, name);
  return readFile(filePath, "utf8");
}
