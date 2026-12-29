#!/usr/bin/env node
/* VulnScan Console 前端逻辑
 * v1.1.0：修复 P1-2 统计口径、P2-3 失败结果污染、P2-4 四路合并报告。
 * 所有扫描结果使用 textContent 渲染，不拼接 innerHTML。
 */
(() => {
  const $ = (id) => document.getElementById(id);
  const SEVERITY = ["critical", "high", "medium", "low", "info"];
  const LABEL = { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "提示" };
  const COLOR = { critical: "#f43f5e", high: "#fb923c", medium: "#facc15", low: "#38bdf8", info: "#94a3b8" };
  const ACTION_PATH = { scan: "/api/scan", sqli: "/api/sqli", xss: "/api/xss", probe: "/api/probe" };
  const ACTION_NAME = { scan: "综合扫描", sqli: "SQL 注入", xss: "反射型 XSS", probe: "HTTP 基线", all: "全部探测" };

  // 只在请求成功后一次性更新 target / data / findings / raw，失败时清空（P2-3）
  const state = { target: "", action: "", data: null, findings: [], raw: null, busy: false };
  let toastTimer = null;

  function toast(message, isError = false) {
    const el = $("toast");
    el.textContent = message;
    el.classList.toggle("error", isError);
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
  }

  function setBusy(busy, label = "处理中") {
    state.busy = busy;
    $("scanBtn").classList.toggle("loading", busy);
    $("reportBtn").classList.toggle("loading", busy);
    $("scanBtn").querySelector(".btn-label").textContent = busy ? label : "开始扫描";
    $("scanBtn").disabled = busy;
    $("reportBtn").disabled = busy || !state.findings.length;
    document.querySelectorAll(".action").forEach((btn) => { btn.disabled = busy; });
  }

  function clearResult() {
    state.target = "";
    state.action = "";
    state.data = null;
    state.findings = [];
    state.raw = null;
    $("reportBtn").disabled = true;
    $("resultView").hidden = true;
    $("loadingState").hidden = true;
    $("emptyState").hidden = false;
    $("rawJson").hidden = true;
    $("rawToggle").setAttribute("aria-expanded", "false");
    $("reportResult").hidden = true;
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: { "Content-Type": "application/json", ...(options.headers ?? {}) },
    });
    let payload;
    try { payload = await res.json(); } catch { throw new Error(`服务返回非 JSON（HTTP ${res.status}）`); }
    if (!res.ok || payload.ok === false) throw new Error(payload.error || `请求失败（HTTP ${res.status}）`);
    return payload.data ?? payload;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function renderStats(data, action) {
    const row = $("statsRow");
    row.replaceChildren();
    const scan = data.mode === "all" ? data.scan : action === "scan" ? data : null;
    const pairs = [
      ["扫描目标", state.target, "cyan", true],
      ["探测模式", data.mode === "all" ? "四路合并" : ACTION_NAME[action], "cyan", false],
      ["HTTP 状态", scan ? `HTTP ${scan.status}` : (data.status ? `HTTP ${data.status}` : "—"), "", false],
      ["问题总数", state.findings.length, state.findings.some((f) => f.severity === "critical") ? "critical" : "high", false],
    ];
    if (scan) {
      const highPaths = (scan.exposedPaths || []).filter((p) => p.status === 200 && p.severity === "high").length;
      pairs.push(["暴露敏感路径", highPaths, highPaths > 0 ? "high" : "", false]);
      pairs.push(["抑制软 404", scan.soft404Count ?? 0, "info", false]);
      pairs.push(["缺失安全头", (scan.missingSecurityHeaders || []).length, "medium", false]);
      pairs.push(["重定向未计暴露", scan.redirectCount ?? 0, "info", false]);
    } else if (data.booleanProbe) {
      pairs.push(["布尔长度差", `${data.booleanProbe.difference} / 阈值 ${data.booleanProbe.threshold}`, data.booleanProbe.stable ? "critical" : "", false]);
    } else if (data.context) {
      pairs.push(["回显上下文", data.context, data.executable ? "high" : "info", false]);
    }
    for (const [k, v, cls, small] of pairs) {
      const box = el("div", "stat");
      box.append(el("span", "k", k));
      box.append(el("span", `v ${cls}${small ? " small" : ""}`, v));
      row.append(box);
    }
  }

  function renderSeverity() {
    const counts = Object.fromEntries(SEVERITY.map((s) => [s, 0]));
    for (const f of state.findings) counts[SEVERITY.includes(f.severity) ? f.severity : "info"]++;
    $("severityTotal").textContent = `共 ${state.findings.length} 项`;
    const bar = $("severityBar");
    const legend = $("severityLegend");
    bar.replaceChildren(); legend.replaceChildren();
    for (const s of SEVERITY) {
      if (counts[s] > 0) {
        const seg = el("span");
        seg.style.width = `${(counts[s] / state.findings.length) * 100}%`;
        seg.style.background = COLOR[s];
        bar.append(seg);
      }
      const item = el("span");
      const dot = el("i"); dot.style.background = COLOR[s];
      item.append(dot, document.createTextNode(`${LABEL[s]} ${counts[s]}`));
      legend.append(item);
    }
  }

  function renderFindings() {
    const list = $("findingsList");
    list.replaceChildren();
    $("findingCount").textContent = `${state.findings.length} 项`;
    if (state.findings.length === 0) {
      list.append(el("p", "muted", "未检出问题。自动化探测无法替代人工复核，请结合业务场景确认。"));
      return;
    }
    for (const f of state.findings) {
      const sev = SEVERITY.includes(f.severity) ? f.severity : "info";
      const details = el("details", "finding");
      const summary = el("summary");
      summary.append(
        el("span", `badge ${sev}`, LABEL[sev]),
        el("span", "finding-title", f.title),
        el("span", "finding-idx", `#${f.index}`)
      );
      const body = el("div", "finding-body");
      if (f.detail) {
        const r = el("div", "row");
        r.append(el("span", "label", "详情"), el("div", "", f.detail));
        body.append(r);
      }
      if (f.evidence) {
        const r = el("div", "row");
        r.append(el("span", "label", "证据"), el("code", "evidence", f.evidence));
        body.append(r);
      }
      if (f.suggestion) {
        const r = el("div", "row");
        r.append(el("span", "label", "修复建议"), el("div", "suggestion", f.suggestion));
        body.append(r);
      }
      details.append(summary, body);
      list.append(details);
    }
  }

  function renderExtra(data, action) {
    const panel = $("extraPanel");
    const body = $("extraBody");
    body.replaceChildren();
    const rows = [];
    if (data.mode === "all") {
      rows.push(["综合摘要", data.scan?.summary ?? "—"]);
      rows.push(["SQLi 摘要", data.sqli?.summary ?? "（URL 无参数，已跳过）"]);
      rows.push(["XSS 摘要", data.xss?.summary ?? "（URL 无参数，已跳过）"]);
      rows.push(["基线字节数", data.probe?.length ?? "—"]);
    } else if (action === "scan") {
      rows.push(["最终地址", data.finalUrl]);
      rows.push(["页面标题", data.title ?? "—"]);
      rows.push(["缺失安全头", (data.missingSecurityHeaders || []).map((x) => x.header).join(", ") || "无"]);
      rows.push(["敏感路径明细", (data.exposedPaths || []).map((p) =>
        `${p.path} [${p.status}${p.soft404 ? " 软404" : ""}${p.note ? " " + p.note : ""}]`).join(" · ") || "无"]);
    } else if (action === "probe") {
      rows.push(["响应头", Object.entries(data.headers || {}).map(([k, v]) => `${k}: ${v}`).join("\n")]);
    } else if (action === "sqli") {
      rows.push(["参数", data.param]);
      rows.push(["基线漂移", `${data.baselineDrift ?? 0}（阈值 ${data.booleanProbe?.threshold ?? 0}）`]);
      rows.push(["载荷响应", (data.results || []).map((r) => `${r.payload} → ${r.status} / ${r.length}`).join("\n")]);
    } else if (action === "xss") {
      rows.push(["参数", data.param]);
      rows.push(["上下文", `${data.context}（${data.executable ? "可执行" : "非可执行"}）`]);
      rows.push(["载荷", data.payload]);
    }
    if (rows.length === 0) { panel.hidden = true; return; }
    $("extraTitle").textContent = action === "all" ? "四路探测摘要" : "补充信息";
    const table = el("table", "extra-table");
    for (const [k, v] of rows) {
      const tr = document.createElement("tr");
      tr.append(el("th", "", k));
      const td = el("td");
      if (String(v).includes("\n")) td.append(el("code", "", v));
      else td.textContent = String(v);
      tr.append(td);
      table.append(tr);
    }
    body.append(table);
    panel.hidden = false;
  }

  function renderResult() {
    $("emptyState").hidden = true;
    $("loadingState").hidden = true;
    $("resultView").hidden = false;
    renderStats(state.data, state.action);
    renderSeverity();
    renderFindings();
    renderExtra(state.data, state.action);
    $("rawJson").textContent = JSON.stringify(state.raw, null, 2);
    $("reportBtn").disabled = state.findings.length === 0;
    if (!$("reportTitle").value.trim()) $("reportTitle").value = `${state.target} 漏洞扫描报告`;
    if (!$("reportSummary").value.trim()) $("reportSummary").value = state.data.mode === "all"
      ? state.data.scan?.summary || "综合扫描、SQL 注入、反射型 XSS 与 HTTP 基线四路探测合并结果。"
      : state.data.summary || "由 VulnScan Console 自动探测生成。";
  }

  const needsParam = (url) => { try { return [...new URL(url).searchParams.keys()].length > 0; } catch { return false; } };

  async function runAction(action) {
    if (state.busy) return;
    const target = $("targetInput").value.trim();
    if (!target) { toast("请先输入扫描目标地址", true); $("targetInput").focus(); return; }
    document.querySelectorAll(".action").forEach((b) => b.classList.toggle("active", b.dataset.action === action));
    clearResult();
    $("emptyState").hidden = true;
    $("loadingState").hidden = true;
    $("resultView").hidden = true;
    setBusy(true, "正在扫描");

    try {
      if (action === "all") {
        $("loadingState").hidden = false;
        const hasParam = needsParam(target);
        const scan = await api(ACTION_PATH.scan, { method: "POST", body: JSON.stringify({ url: target }) });
        const sqli = hasParam ? await api(ACTION_PATH.sqli, { method: "POST", body: JSON.stringify({ url: target }) }) : null;
        const xss = hasParam ? await api(ACTION_PATH.xss, { method: "POST", body: JSON.stringify({ url: target }) }) : null;
        const probe = await api(ACTION_PATH.probe, { method: "POST", body: JSON.stringify({ url: target }) });
        const allFindings = [scan, sqli, xss].filter(Boolean).flatMap((r) => r.findings || []);
        allFindings.sort((a, b) => SEVERITY.indexOf(a.severity) - SEVERITY.indexOf(b.severity));
        state.target = target;
        state.action = "all";
        state.data = {
          mode: "all", target, scan, sqli, xss, probe,
          findings: allFindings.map((f, i) => ({ ...f, index: i + 1 })),
          summary: scan.summary,
        };
        state.findings = state.data.findings;
        state.raw = { scan, sqli, xss, probe };
      } else {
        const data = await api(ACTION_PATH[action], { method: "POST", body: JSON.stringify({ url: target }) });
        state.target = target;
        state.action = action;
        state.data = data;
        state.findings = Array.isArray(data.findings) ? data.findings : [];
        state.raw = data;
      }
      renderResult();
      toast(`${ACTION_NAME[action]}完成，检出 ${state.findings.length} 项`);
    } catch (error) {
      // 失败时彻底清空结果，避免把新 target 与旧 findings 拼进报告
      clearResult();
      toast(`${ACTION_NAME[action]}失败：${error.message}`, true);
    } finally {
      setBusy(false);
    }
  }

  async function generateReport() {
    if (!state.findings.length || state.busy) { toast("请先完成一次成功扫描", true); return; }
    setBusy(true, "生成中");
    try {
      const data = await api("/api/report", {
        method: "POST",
        body: JSON.stringify({
          title: $("reportTitle").value.trim() || "VulnScan 漏洞扫描报告",
          target: state.target,
          summary: $("reportSummary").value.trim() || state.data.summary || "",
          findings: state.findings,
          format: $("reportFormat").value,
        }),
      });
      const result = $("reportResult");
      result.hidden = false;
      result.replaceChildren();
      result.append(document.createTextNode("已生成："));
      const link = el("a", "", data.name);
      link.href = `/api/reports/${encodeURIComponent(data.name)}?download=1`;
      result.append(link, document.createTextNode(`（${data.size} 字节）`));
      toast("报告已生成并写入报告目录");
      await refreshReports();
    } catch (error) {
      toast(`生成报告失败：${error.message}`, true);
    } finally {
      setBusy(false);
    }
  }

  async function refreshReports() {
    try {
      const list = await api("/api/reports");
      const ul = $("reportList");
      ul.replaceChildren();
      const reports = list.reports || [];
      if (reports.length === 0) {
        ul.append(el("li", "empty-history", "暂无报告"));
        return;
      }
      for (const item of reports) {
        const li = document.createElement("li");
        const name = el("span", "fname", item.name);
        name.addEventListener("click", () => previewReport(item.name));
        const dl = el("a", "dl", "下载");
        dl.href = `/api/reports/${encodeURIComponent(item.name)}?download=1`;
        li.append(name, el("span", "meta", `${(item.size / 1024).toFixed(1)} KB`), dl);
        ul.append(li);
      }
    } catch (error) {
      toast(`读取报告列表失败：${error.message}`, true);
    }
  }

  async function previewReport(name) {
    try {
      const data = await api(`/api/reports/${encodeURIComponent(name)}`);
      $("reportPreview").hidden = false;
      $("previewName").textContent = data.name;
      $("previewBody").textContent = data.content + (data.truncated ? "\n…（内容已截断）" : "");
    } catch (error) {
      toast(`读取报告失败：${error.message}`, true);
    }
  }

  async function checkHealth() {
    try {
      const info = await api("/api/health");
      $("healthPill").classList.add("ok");
      $("healthPill").classList.remove("bad");
      $("healthText").textContent = `在线 · ${info.reportCount} 份报告`;
    } catch {
      $("healthPill").classList.add("bad");
      $("healthText").textContent = "服务离线";
    }
  }

  // 事件绑定
  $("scanForm").addEventListener("submit", (e) => { e.preventDefault(); runAction("scan"); });
  document.querySelectorAll(".action").forEach((btn) => btn.addEventListener("click", () => runAction(btn.dataset.action)));
  $("reportBtn").addEventListener("click", generateReport);
  $("refreshReports").addEventListener("click", refreshReports);
  $("closePreview").addEventListener("click", () => { $("reportPreview").hidden = true; });
  $("clearSessionBtn").addEventListener("click", () => { clearResult(); toast("已清空会话结果"); });
  $("copyBtn").addEventListener("click", async () => {
    if (!state.raw) return;
    try { await navigator.clipboard.writeText(JSON.stringify(state.raw, null, 2)); toast("已复制原始 JSON"); }
    catch { toast("浏览器未授权剪贴板，请直接展开原始 JSON 复制", true); }
  });
  $("rawToggle").addEventListener("click", () => {
    const pre = $("rawJson");
    const expanded = $("rawToggle").getAttribute("aria-expanded") === "true";
    pre.hidden = expanded;
    $("rawToggle").setAttribute("aria-expanded", String(!expanded));
  });

  checkHealth();
  refreshReports();
})();
