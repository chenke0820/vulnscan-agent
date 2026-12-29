#!/usr/bin/env node
/** 本地故意脆弱靶场，用于验证检测能力。请勿部署到公网。 */
import http from "node:http";

const PORT = Number(process.env.DEMO_PORT ?? 8099);
const HOST = process.env.DEMO_HOST ?? "127.0.0.1";

function html(title, body) {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>${title}</title></head><body>${body}</body></html>`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
  const path = url.pathname;
  // 故意缺失安全响应头，并暴露指纹与不安全的 Cookie
  const headers = {
    "Content-Type": "text/html; charset=utf-8",
    "Server": "DemoServer/1.0",
    "X-Powered-By": "PHP/5.4",
    "Set-Cookie": "session=demo-session-token; Path=/",
  };
  const send = (status, body) => { res.writeHead(status, headers); res.end(body); };

  if (path === "/") {
    return send(200, html("VulnScan Demo", "<h1>VulnScan Demo Target</h1><p>故意脆弱的本地教学靶场。</p><a href='/login?name=guest'>XSS 入口</a> · <a href='/item?id=1'>SQLi 入口</a>"));
  }
  if (path === "/robots.txt") {
    return send(200, "User-agent: *\nDisallow: /admin/\n");
  }
  if (path === "/.env") {
    return send(200, "DB_HOST=127.0.0.1\nDB_USER=root\nDB_PASS=demo_password_123\n");
  }
  if (path === "/phpinfo.php") {
    return send(200, html("phpinfo", "<h1>phpinfo()</h1><p>PHP Version 5.4.45 · allow_url_include=On</p>"));
  }
  if (path === "/admin/") {
    return send(200, html("Admin Panel", "<h1>后台管理</h1><form><input type='password' name='pwd'></form>"));
  }
  if (path === "/login") {
    const name = url.searchParams.get("name") ?? "guest";
    // 故意未转义，模拟反射型 XSS（可执行 HTML 上下文）
    return send(200, html("Login", `<h1>登录页</h1><p>欢迎，${name}</p><form><input type="password" name="pwd"></form>`));
  }
  if (path === "/item") {
    const id = url.searchParams.get("id") ?? "1";
    if (/and\s+1=1/i.test(id) && /['"\\]/.test(id)) {
      return send(200, html("Item", "<h1>商品详情</h1><p>ID: 1</p><p>名称：示例商品 A</p><p>库存：100</p><p>描述：这是一条用于演示正常响应的商品记录，长度明显大于假条件响应。</p>"));
    }
    if (/and\s+1=2/i.test(id) && /['"\\]/.test(id)) {
      return send(200, html("Item", "<h1>商品详情</h1><p>无匹配记录</p>"));
    }
    if (/['"\\]/.test(id)) {
      return send(200, html("SQL Error", "<h1>数据库错误</h1><p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1''' at line 1</p>"));
    }
    return send(200, html("Item", "<h1>商品详情</h1><p>ID: 1</p><p>名称：示例商品 A</p>"));
  }
  return send(404, html("404 Not Found", "<h1>404 Not Found</h1>"));
});

server.listen(PORT, HOST, () => {
  console.log(`vulnscan-agent 演示靶场已启动: http://${HOST}:${PORT}`);
  console.log("XSS 入口: http://127.0.0.1:8099/login?name=guest");
  console.log("SQLi 入口: http://127.0.0.1:8099/item?id=1");
});
