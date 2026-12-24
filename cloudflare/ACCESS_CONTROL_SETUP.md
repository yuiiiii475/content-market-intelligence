# 访问权限系统（开发分支）

本分支先搭建服务端权限基础，不修改线上 main，也不把未经保护的静态页面宣称为已安全。

## 权限模型
- A -> domestic（国内榜单）
- B -> novels（小说库）
- C -> overseas（海外剧本库）
- 多个口令组合 -> 权限并集
- 用户填写姓名/编号；该字段是自我申报标识，不是实名验证。
- 管理员使用独立 ADMIN_SECRET，不通过 A/B/C 取得管理权限。

## 已加入
- `cloudflare/worker.js`：登录、会话、权限校验、页面访问日志、失败登录日志、管理员统计/日志/口令管理 API。
- `cloudflare/schema.sql`：D1 数据表结构。
- `cloudflare/wrangler.toml.example`：部署配置样例。

## 重要安全边界
当前 GitHub Pages 仍然是公开静态托管。仅增加 Worker API 不会自动保护 GitHub Pages 上的 HTML、JSON 或其他静态文件。正式启用权限前，必须把站点迁移到 Cloudflare Pages/Workers 受控入口，停止公开 GitHub Pages 入口，并把国内榜单 JSON、小说文件、海外剧本文件移出公开仓库或改为服务端授权读取。否则访问者可以绕过登录直接下载文件。

## 部署前待办
1. 在 Cloudflare 创建 D1 数据库，执行 `schema.sql`。
2. 将 wrangler 样例中的 database_id 替换为真实 ID。
3. 设置 Worker secrets：`CODE_PEPPER`、`LOG_SALT`、`ADMIN_SECRET`。
4. 设置 `ALLOWED_ORIGIN` 为最终 Cloudflare Pages 域名。
5. 通过管理员 API 创建/更新 A、B、C 的实际长口令（至少12位），并分别映射到 domestic / novels / overseas。数据库只保存带 pepper 的 SHA-256 摘要。
6. 将页面登录界面接入 /api/login、页面守卫接入 /api/me；各页面切换时调用 /api/track。
7. 将数据请求改为授权 API，验证无权限时服务端返回 403。
8. 完成穿透测试后，才关闭旧 GitHub Pages 发布入口。

## 监控字段
记录用户填写的姓名/编号、访问时间、板块/页面、停留时长、登录成功/失败。IP 不存原文，只保存带盐摘要用于失败尝试限流；User-Agent 截断保存。请在登录页告知访问者该监控用途。
