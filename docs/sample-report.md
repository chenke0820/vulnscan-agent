# 示例报告：目标 Web 漏洞扫描报告（四路合并）

- 扫描目标：`http://127.0.0.1:8099/login?name=guest`
- 生成时间：`2026-12-29T08:00:00.000Z`
- 概述：HTTP 200，缺失 4 个安全头，命中 3 个敏感路径（抑制 0 个软 404）；综合扫描 + SQL 注入 + 反射型 XSS + HTTP 基线四路合并结果。
- 问题总数：9

## 漏洞清单（按严重性排序）

| 序号 | 严重性 | 漏洞名称 | 证据 | 修复建议 |
| --- | --- | --- | --- | --- |
| 1 | 严重 | SQL 注入（报错型） | `You have an error in your SQL syntax...` | 使用参数化查询/预编译语句，关闭数据库错误回显，并为数据库账号降权。 |
| 2 | 严重 | SQL 注入（布尔型） | 3 轮 and 1=1 / and 1=2 平均长度差 69（阈值 20），响应稳定 | 使用参数化查询/预编译语句，对输入做类型校验，统一错误页面避免布尔差异。 |
| 3 | 高危 | 反射型 XSS | 参数 name 在 html 上下文原样回显 `<img src=x onerror=alert(1)>` | 对输出做上下文相关的编码，开启 CSP，优先使用模板引擎的自动转义。 |
| 4 | 高危 | 敏感路径可直接访问 | `/.env`、`/phpinfo.php`、`/admin/` | 将备份、配置、调试文件移出 Web 根目录，或在服务器层直接返回 403/404。 |
| 5 | 中危 | 缺少 4 个安全响应头 | content-security-policy, x-frame-options, x-content-type-options, referrer-policy | 在网关或应用入口统一补充安全响应头；HTTPS 场景还应配置 HSTS。 |
| 6 | 中危 | Cookie 安全属性不完整 | session: 缺少 HttpOnly、缺少 SameSite | 为 Cookie 增加 HttpOnly、Secure、SameSite 属性，降低脚本窃取与跨站携带风险。 |
| 7 | 低危 | 服务指纹暴露 | `Server: DemoServer/1.0` | 在反向代理或应用配置中移除或改写 Server 响应头。 |
| 8 | 低危 | 框架指纹暴露 | `X-Powered-By: PHP/5.4` | 关闭 X-Powered-By，减少攻击面信息。 |
| 9 | 提示 | 公开信息文件 | `/robots.txt` | 确认公开文件未泄露后台或备份目录。 |

## 结论

共检出 9 项问题，请按严重性从高到低修复后重新扫描验证。自动化探测无法替代人工测试，报告结论应结合业务上下文复核。
