# 临时邮箱（Cloudflare Worker）

一个只收不发的临时邮箱：随机或自定义地址收验证码，邮件只存 1 小时。
带接码链接（`/code?address=` 返回最新验证码纯文本）和本地 2FA 动态码工具。
iOS 风格页面，小屏幕优先。

## 部署

需要：Cloudflare 账号 + 一个已接入 Cloudflare 的域名。

1. 把 `worker.js` 顶部的 `DOMAINS` 改成你自己的域名（可以一个或多个），
   例如 `const DOMAINS = ["example.com"];`
2. 在 Cloudflare 创建 Worker，把 `worker.js` 全部粘贴进去部署
   （或用 Wrangler：`wrangler deploy`，见 `wrangler.toml`）。
3. 创建 D1 数据库 `temp-mail-db`，在 Worker 设置里绑定，绑定名必须是 `DB`，并执行建表 SQL：
   `CREATE TABLE IF NOT EXISTS mails (id TEXT PRIMARY KEY, address TEXT NOT NULL, sender TEXT, subject TEXT, text TEXT, code TEXT, attachments TEXT, ts INTEGER NOT NULL, expires_at INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS idx_mails_addr_ts ON mails(address, ts DESC);`
4. 给域名启用 Email Routing（邮件 → Email Routing），
   把 Catch-all 地址的动作设为「发送到 Worker」，选这个 Worker。
5. 给 Worker 绑定自定义域名（或用 workers.dev 地址）打开页面即可。

## 规则

- 随机账号 3–6 位：3–5 位全字母，6 位全字母或最后两位数字。
- 自定义账号 1–32 位，只限字母和数字。
- 邮件保留 1 小时，每地址最多 30 封，只收不发，附件只显示名字。
- 接口：`/api/mails?address=` 查邮件；`/code?address=` 最新验证码；
  `/api/code?address=&format=json`；`/api/domains`。

## 注意

页面没有口令：知道完整地址的人就能看该地址的邮件。部署后请勿公开分享地址，
重要账号不要用临时邮箱。想加口令请自行在 Worker 前加 Cloudflare Access 等保护。
