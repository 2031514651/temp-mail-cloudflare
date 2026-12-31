// 临时邮箱 —— Cloudflare Worker 单文件版
// 收信：Email Routing catch-all -> 本 Worker email() -> KV（保留 1 小时）
// 页面：mail.example.com 等；地址：任意前缀@example.com / @example.com / @example.com
// 只收不发。知道完整地址才能查该地址的邮件，页面地址请勿外传。

const DOMAINS = ["example.com", "example.net", "example.org"];
const TTL = 3600; // 1 小时

const SEC_HEADERS = {
  "cache-control": "no-store, no-cache, must-revalidate",
  "pragma": "no-cache",
  "expires": "0",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "cross-origin-resource-policy": "same-origin",
  "content-security-policy": "default-src 'none'; sandbox",
};
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...SEC_HEADERS },
  });
}
// 自定义账号：1-32 位字母和数字；随机生成 3-6 位（3-5 位全字母，6 位全字母或末尾两位数字）
function validPrefix(p) { return /^[a-z0-9]{1,32}$/.test(p); }
function validAddress(addr) {
  if (typeof addr !== "string" || addr.length > 64) return "";
  const a = addr.toLowerCase().trim();
  const i = a.lastIndexOf("@");
  if (i < 0) return "";
  const prefix = a.slice(0, i), domain = a.slice(i + 1);
  return validPrefix(prefix) && DOMAINS.includes(domain) ? a : "";
}

// ---------- 验证码提取 ----------
export function extractCode(subject, text) {
  const hay = ((subject || "") + "\n" + (text || "")).slice(0, 20000);
  // 1) 关键词附近的码（最可靠）
  const near = /(?:验证码|校验码|动态码|确认码|安全码|verification code|security code|one[- ]?time (?:code|password)|otp|passcode|code|pin)[^A-Za-z0-9]{0,24}([A-Za-z0-9]{4,8})\b/gi;
  let m;
  while ((m = near.exec(hay))) {
    if (/\d/.test(m[1]) && !/^(19|20)\d{2}$/.test(m[1])) return m[1];
  }
  // 2) 独立数字串：排除年份、金额、订单号、日期、电话片段
  const badCtx = /(?:¥|￥|\$|金额|订单|order|total|合计|支付|价格|price|日期|date|电话|手机|tel|phone)[^\d]{0,12}$/i;
  const numRe = /(?<![\d.,/-])(\d{4,8})(?![\d.,/-])/g;
  const cands = [];
  while ((m = numRe.exec(hay))) {
    const v = m[1];
    if (/^(19|20)\d{2}$/.test(v)) continue;               // 年份
    if (badCtx.test(hay.slice(Math.max(0, m.index - 24), m.index))) continue;
    cands.push(v);
  }
  const six = cands.find((v) => v.length === 6);
  if (six) return six;
  if (cands.length) return cands[0];
  // 3) 字母+数字混合码
  m = hay.match(/\b(?=[A-Za-z0-9]{6,8}\b)(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{6,8}\b/);
  return m ? m[0] : "";
}

// ---------- MIME 解析（够用版） ----------
function decodeBytes(bytes, charset) {
  try { return new TextDecoder(charset || "utf-8").decode(bytes); }
  catch { return new TextDecoder("utf-8").decode(bytes); }
}
function b64ToBytes(s) {
  const bin = atob(s.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function qpToBytes(s) {
  const clean = s.replace(/=\r?\n/g, "");
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(clean.substr(i + 1, 2))) {
      out.push(parseInt(clean.substr(i + 1, 2), 16)); i += 2;
    } else out.push(clean.charCodeAt(i) & 0xff);
  }
  return new Uint8Array(out);
}
function decodeEncodedWords(s) {
  return (s || "").replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, cs, enc, data) => {
    try {
      const bytes = enc.toUpperCase() === "B" ? b64ToBytes(data) : qpToBytes(data.replace(/_/g, " "));
      return decodeBytes(bytes, cs);
    } catch { return data; }
  });
}
function parseHeaders(raw) {
  const head = raw.split(/\r?\n\r?\n/)[0] || "";
  const headers = {};
  let last = null;
  for (const line of head.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && last) headers[last] += " " + line.trim();
    else {
      const i = line.indexOf(":");
      if (i > 0) { last = line.slice(0, i).toLowerCase(); headers[last] = line.slice(i + 1).trim(); }
    }
  }
  return headers;
}
function htmlToText(html) {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ").replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n").replace(/<\/(p|div|tr|li|h[1-6])>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;/g, "'")
    .replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n\n").trim();
}
function decodePart(body, headers) {
  const enc = (headers["content-transfer-encoding"] || "").toLowerCase();
  const ct = headers["content-type"] || "";
  const cs = (ct.match(/charset="?([^";]+)"?/i) || [])[1] || "utf-8";
  try {
    if (enc === "base64") return decodeBytes(b64ToBytes(body), cs);
    if (enc === "quoted-printable") return decodeBytes(qpToBytes(body), cs);
  } catch {}
  return body;
}
export function parseEmail(raw) {
  const headers = parseHeaders(raw);
  const subject = decodeEncodedWords(headers.subject || "(无主题)").slice(0, 300);
  const from = decodeEncodedWords(headers.from || "").slice(0, 300);
  const bodyStart = raw.search(/\r?\n\r?\n/);
  const body = bodyStart >= 0 ? raw.slice(bodyStart).replace(/^\r?\n\r?\n/, "") : "";
  const out = { plain: "", html: "", attachments: [] };
  (function walk(partBody, partHeaders, depth) {
    if (depth > 4) return;
    const ct = partHeaders["content-type"] || "text/plain";
    const disp = partHeaders["content-disposition"] || "";
    const boundary = (ct.match(/boundary="?([^";]+)"?/i) || [])[1];
    if (boundary && /multipart\//i.test(ct)) {
      for (const part of partBody.split("--" + boundary).slice(0, 50)) {
        const clean = part.replace(/^\r?\n/, "");
        const ps = clean.search(/\r?\n\r?\n/);
        if (ps < 0) continue;
        walk(clean.slice(ps).replace(/^\r?\n\r?\n/, ""), parseHeaders(clean), depth + 1);
      }
      return;
    }
    const fname = (disp.match(/filename\*?="?([^";]+)"?/i) || ct.match(/name="?([^";]+)"?/i) || [])[1];
    if (/attachment/i.test(disp) || (fname && !/text\/(plain|html)/i.test(ct))) {
      if (out.attachments.length < 10) out.attachments.push(decodeEncodedWords(fname || "附件").slice(0, 120));
      return;
    }
    if (/text\/html/i.test(ct)) { if (!out.html) out.html = decodePart(partBody, partHeaders); }
    else if (/text\/plain/i.test(ct) || !partHeaders["content-type"]) {
      if (!out.plain) out.plain = decodePart(partBody, partHeaders);
    } else if (fname && out.attachments.length < 10) out.attachments.push(decodeEncodedWords(fname).slice(0, 120));
  })(body, headers, 0);
  const text = (out.plain.trim() || htmlToText(out.html)).slice(0, 12000);
  return { subject, from, text, attachments: out.attachments.slice(0, 10) };
}

// ---------- 收信 ----------
const MAX_PER_ADDR = 30;
async function handleEmail(message, env) {
  const to = validAddress(message.to || "");
  if (!to) { try { message.setReject("unknown address"); } catch {} return; }
  let raw = "";
  try { // 只读前 512KB，超大邮件不整封载入内存
    const reader = message.raw.getReader();
    const chunks = []; let total = 0;
    while (total < 524288) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value); total += value.length;
    }
    try { await reader.cancel(); } catch {}
    const buf = new Uint8Array(Math.min(total, 524288));
    let off = 0;
    for (const c of chunks) { const take = Math.min(c.length, buf.length - off); buf.set(c.subarray(0, take), off); off += take; if (off >= buf.length) break; }
    raw = new TextDecoder("utf-8", { fatal: false }).decode(buf);
  } catch {}
  const parsed = parseEmail(raw);
  const subject = parsed.subject || "(无主题)";
  const from = (parsed.from || message.from || "").slice(0, 300);
  const code = extractCode(subject, parsed.text);
  const ts = Date.now();
  const id = "n:" + to + ":" + String(9999999999999 - ts).padStart(13, "0") + "-" + Math.random().toString(36).slice(2, 8);
  // 存 D1（免费额度大、读写及时）；顺手清过期、每地址最多留 30 封
  await env.DB.batch([
    env.DB.prepare("INSERT INTO mails (id,address,sender,subject,text,code,attachments,ts,expires_at) VALUES (?,?,?,?,?,?,?,?,?)")
      .bind(id, to, from, subject, parsed.text, code || "", JSON.stringify(parsed.attachments || []), ts, ts + TTL * 1000),
    env.DB.prepare("DELETE FROM mails WHERE expires_at <= ?").bind(ts),
    env.DB.prepare("DELETE FROM mails WHERE address = ? AND id NOT IN (SELECT id FROM mails WHERE address = ? ORDER BY ts DESC LIMIT ?)").bind(to, to, MAX_PER_ADDR),
  ]);
}

async function listMails(env, address) {
  const addr = validAddress(address);
  if (!addr) return [];
  const now = Date.now();
  const { results } = await env.DB.prepare(
    "SELECT id,address,sender,subject,text,code,attachments,ts FROM mails WHERE address = ? AND expires_at > ? ORDER BY ts DESC LIMIT ?"
  ).bind(addr, now, MAX_PER_ADDR).all();
  return (results || []).map((r) => ({
    id: r.id, to: r.address, from: r.sender || "", subject: r.subject || "",
    text: r.text || "", code: r.code || "", ts: r.ts,
    attachments: (() => { try { return JSON.parse(r.attachments || "[]"); } catch { return []; } })(),
  }));
}

// ---------- 页面 ----------
const PAGE = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>临时邮箱</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect width='100' height='100' rx='22' fill='%23007aff'/%3E%3Crect x='16' y='28' width='68' height='44' rx='8' fill='none' stroke='white' stroke-width='6'/%3E%3Cpath d='M18 34l32 22 32-22' fill='none' stroke='white' stroke-width='6'/%3E%3C/svg%3E">
<meta name="theme-color" content="#007aff">
<style>
:root{--bg:#f2f2f7;--card:#fff;--text:#1c1c1e;--muted:#8e8e93;--blue:#007aff;--line:#e5e5ea;--green:#34c759;--fill:#e9e9ee;--bar:rgba(249,249,249,.82)}
@media(prefers-color-scheme:dark){:root{--bg:#000;--card:#1c1c1e;--text:#fff;--muted:#98989f;--line:#38383a;--fill:#2c2c2e;--bar:rgba(28,28,30,.82)}}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;background:var(--bg);color:var(--text);
font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Helvetica Neue",sans-serif;
padding:calc(14px + env(safe-area-inset-top)) 16px calc(28px + env(safe-area-inset-bottom))}
.wrap{max-width:560px;margin:0 auto}
.head{display:flex;align-items:center;gap:14px;margin:8px 0 4px}
.appicon{width:58px;height:58px;border-radius:14px;flex:none;display:flex;align-items:center;justify-content:center;
background:#007aff;}
h1{font-size:34px;margin:0;letter-spacing:-.5px;line-height:1.1}
.sub{color:var(--muted);font-size:14px;line-height:1.45;margin:3px 0 18px 72px}
.card{background:var(--card);border-radius:20px;padding:18px;margin-bottom:16px}
.card h2{font-size:17px;margin:0 0 12px;display:flex;align-items:center;gap:8px}
.card h2 svg{color:var(--blue);flex:none}
.card h3{font-size:15px;margin:16px 0 6px}.card h3:first-of-type{margin-top:2px}
.card p{font-size:15px;line-height:1.6;margin:6px 0}
.hint{color:var(--muted);font-size:13px;line-height:1.55;text-wrap:balance}
.nb{white-space:nowrap}
#codestate .src{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
.foot a{white-space:nowrap}
.currow{display:flex;align-items:center;gap:10px;flex-wrap:nowrap;margin-bottom:4px}.currow h2{margin:0;white-space:nowrap;flex:none}.currow .addr{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:2px 0}
.addr{font-size:20px;font-weight:600;word-break:break-all;cursor:pointer;color:var(--blue);padding:6px 0}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;align-items:center}
button{background:var(--blue);color:#fff;border:0;border-radius:12px;padding:12px 18px;font-size:16px;
font-weight:600;cursor:pointer;min-height:48px;font-family:inherit;text-align:center;display:inline-flex;align-items:center;justify-content:center;line-height:1.2}
button.ghost{background:var(--fill);color:var(--blue)}
button{transition:transform .08s ease,background .15s ease,color .15s ease,opacity .15s ease}
button:active{transform:scale(.96);filter:brightness(.92)}
button.ghost:active{background:#dcdce3}
@media(prefers-color-scheme:dark){button.ghost:active{background:#3a3a3c}}
#use.active{background:#e3f7e8;color:#1d7a37;box-shadow:inset 0 0 0 1.5px #34c759}
#use.active:active{filter:brightness(.97)}
@media(prefers-color-scheme:dark){#use.active{background:#12351d;color:#5ee07f}}
button.copied{background:#e3f7e8!important;color:#1d7a37!important}
@media(prefers-color-scheme:dark){button.copied{background:#12351d!important;color:#5ee07f!important}}
.hist span:active{transform:scale(.96);filter:brightness(.94)}
.hist span{transition:transform .08s ease}
.switch:active i{filter:brightness(.94)}
#refreshNow{padding:8px 12px;min-height:38px;font-size:14px}
#refreshNow.spinning svg{animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.switch input:focus-visible+i{outline:2px solid var(--blue);outline-offset:2px}
#autoState{font-size:13px;font-weight:600;color:var(--green)}
#autoState.off{color:var(--muted)}
button{gap:6px}button svg{flex:none}
.delbtn svg{width:14px;height:14px}
input,select{background:var(--fill);color:var(--text);border:0;border-radius:12px;
padding:12px 14px;font-size:16px;min-height:48px;font-family:inherit;outline:none}
#totpIn{flex:1 1 auto;width:100%;min-width:0}
.userow{flex-wrap:nowrap;justify-content:flex-start}
.actrow button{flex:1 1 0;min-width:0;white-space:nowrap;padding-left:6px;padding-right:6px;font-size:15px}
.totprow button{flex:1 1 0;min-width:0;white-space:nowrap;padding-left:6px;padding-right:6px;font-size:15px}
#prefix{flex:1 1 120px;min-width:0;font-weight:600;padding-left:14px;padding-right:10px}
#domain{flex:0 0 118px;width:118px;min-width:0;padding-left:12px;padding-right:4px}
#use{flex:0 0 auto;white-space:nowrap}
.delbtn{background:none;color:#ff3b30;font-size:13px;padding:6px 8px;min-height:36px;font-weight:400}
.morebtn{background:none;color:var(--blue);font-size:14px;padding:6px 0;min-height:36px;font-weight:400}
.att{color:var(--muted);font-size:13px;margin-top:6px}
.bigcode.empty{font-size:20px;color:var(--muted);letter-spacing:2px;font-weight:500;padding:18px 0}
.bigcode{font-size:46px;font-weight:700;letter-spacing:5px;text-align:center;color:var(--green);
cursor:pointer;padding:10px 0;word-break:break-all;font-variant-numeric:tabular-nums;line-height:1.2}
.mail{border-top:.5px solid var(--line);padding:13px 0}.mail:first-of-type{border-top:0}
.mail .s{font-weight:600;font-size:16px;word-break:break-word}.mail .f{color:var(--muted);font-size:13px;margin:3px 0;display:flex;gap:10px;align-items:baseline}.mail .from{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.mail .mtime{flex:none;white-space:nowrap}
.mail .t{font-size:15px;line-height:1.55;white-space:pre-wrap;word-break:break-word;max-height:200px;overflow:auto}
.hist{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:8px}
.hist span{display:inline-flex;align-items:center;background:var(--fill);border-radius:999px;
padding:9px 14px;font-size:14px;cursor:pointer;white-space:nowrap;min-height:38px;line-height:1.2;max-width:100%;overflow:hidden;text-overflow:ellipsis}
.dom{display:flex;justify-content:space-between;align-items:center;padding:12px 0;border-top:.5px solid var(--line);font-size:16px}
.dom:first-of-type{border-top:0}.ok{color:var(--green);font-size:13px}
ol{margin:0;padding-left:20px;line-height:1.6;font-size:15px}ol li{margin:4px 0;text-wrap:balance}
.switchrow{display:flex;justify-content:space-between;align-items:center;padding:4px 0;font-size:16px}
.switch{position:relative;width:51px;height:31px;flex:none;cursor:pointer}
.switch input{opacity:0;width:0;height:0;position:absolute}
.switch i{position:absolute;inset:0;background:#e9e9ea;border-radius:999px;transition:.25s}
.switch i:before{content:"";position:absolute;width:27px;height:27px;left:2px;top:2px;background:#fff;
border-radius:50%;box-shadow:0 2px 6px rgba(0,0,0,.25);transition:.25s}
.switch input:checked+i{background:var(--green)}
.switch input:checked+i:before{transform:translateX(20px)}
@media(prefers-color-scheme:dark){.switch i{background:#39393d}}
.toast{position:fixed;left:50%;bottom:calc(24px + env(safe-area-inset-bottom));transform:translateX(-50%);background:rgba(0,0,0,.82);
color:#fff;padding:10px 20px;border-radius:999px;font-size:15px;display:none;z-index:9;max-width:92vw;text-align:center;line-height:1.4}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
/* 小屏优先（320-390px） */
html,body{overflow-x:hidden;max-width:100%}
.addr{font-size:clamp(14px,4.6vw,20px)}
.bigcode{font-size:clamp(34px,12vw,46px)}
@media(max-width:430px){
 body{padding-left:12px;padding-right:12px}
 .appicon{width:48px;height:48px;border-radius:12px}
 .appicon svg{width:26px;height:26px}
 h1{font-size:28px}
 .sub{margin:2px 0 14px 62px;font-size:13px}
 .card{padding:14px;border-radius:18px;margin-bottom:12px}
 .card h2{font-size:16px;margin-bottom:9px}
 .row{gap:7px;margin-top:9px}
 button{padding:11px 12px;font-size:15px;min-height:46px}
 input,select{font-size:16px;padding:11px 12px;min-height:46px;min-width:0}
 #prefix{padding-left:12px;padding-right:8px} #domain{flex-basis:110px;width:110px;padding-left:10px;padding-right:2px;font-size:15px} #use{padding:11px 10px;font-size:14px}
 .actrow button{font-size:13px;gap:5px}.actrow button svg{width:15px;height:15px}#use svg{width:16px;height:16px}
 .hist span{font-size:13px;padding:8px 11px}
 ol{font-size:14px;padding-left:18px}
}
@media(max-width:340px){
 h1{font-size:25px}.appicon{width:42px;height:42px}
 button{font-size:14px;padding:10px 8px}
 .card{padding:12px} #use{font-size:13px;padding:10px 6px} #prefix{padding-left:10px;padding-right:6px} #domain{flex-basis:100px;width:100px;font-size:14px;padding-left:8px;padding-right:0} .actrow button{font-size:12px;gap:4px}.actrow button svg{width:14px;height:14px}#use svg{display:none}
 .dom{font-size:15px}
 .userow{flex-wrap:wrap} #prefix{flex:1 1 52%} #domain{flex:1 1 40%;width:auto} #use{flex:1 1 100%}
}

</style></head><body><div class="wrap">
<div class="head"><div class="appicon"><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M3 7l9 6 9-6"/></svg></div><h1>临时邮箱</h1></div>
<div class="sub">只收信，存一小时。地址别往外发。</div>

<div class="card"><div class="currow"><h2><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 5-5.5 8-5.5s6.5 1.5 8 5.5"/></svg>当前邮箱</h2><div class="addr" id="addr" title="点地址复制">生成中…</div></div>
<div class="row userow">
<input id="prefix" placeholder="账号" maxlength="32" autocapitalize="none" autocomplete="off">
<select id="domain"></select>
<button id="use"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12.5l5 5L20 6.5"/></svg><span id="useLabel">使用此地址</span></button>
</div>
<div class="row actrow">
<button class="ghost" id="copy"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2.5"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><span id="copyLabel">复制地址</span></button>
<button class="ghost" id="rand"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 3h5v5M4 20L21 3M21 16v5h-5M15 15l6 6M4 4l5 5"/></svg>随机换一个</button>
<button class="ghost" id="codeLink"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 14a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 10a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/></svg><span id="codeLinkLabel">复制接码链接</span></button>
</div>
</div>

<div class="card" id="codeCard" style="display:none"><h2><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>验证码</h2>
<div class="bigcode empty" id="bigcode">还没收到</div>
<div class="hint" style="text-align:center" id="codestate">还没收到，页面自己会刷</div>
</div>

<div class="card"><h2><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M3 13h5l2 3h4l2-3h5"/><path d="M5 5h14l2 8v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5z"/></svg>收到的邮件</h2><div class="switchrow"><span style="display:flex;align-items:center;gap:7px"><span style="color:var(--blue);display:flex"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6"/></svg></span>自动刷新 <span id="autoState">开</span></span><span style="display:flex;align-items:center;gap:10px"><button class="ghost" id="refreshNow"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6"/></svg>刷新收信</button><button class="delbtn" id="clearMails"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></svg>清空邮件</button><label class="switch"><input type="checkbox" id="autoRefresh" checked><i></i></label></span></div>
<div id="mails"><div class="hint">还没有信。把上面的地址填到注册的地方，信会到这里。</div></div></div>

<div class="card" id="histCard" style="display:none"><h2><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/><path d="M12 7v5l3 2"/></svg>使用记录</h2>
<div class="hist" id="hist"></div>
<div class="hint">记在这台设备上，点一下切回去。</div>
<div class="row" style="justify-content:flex-end;margin-top:2px"><button class="delbtn" id="clearHist"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></svg>清空记录</button></div>
</div>

<div class="card"><h2><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/></svg>2FA 验证码</h2>
<div class="row" style="margin-top:0"><input id="totpIn" placeholder="粘贴 2FA 密钥或 otpauth:// 链接" autocapitalize="none" autocomplete="off"></div>
<div class="bigcode empty" id="totpCode" style="display:none">未填写</div>
<div class="hint" style="text-align:center" id="totpState">只在这台设备上算，不往外发</div>
<div class="row totprow"><button class="ghost" id="totpSave"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 3h12v18l-6-4-6 4z"/></svg>保存到这个浏览器</button>
<button class="ghost" id="totpClear" style="color:#ff3b30"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></svg>删除已保存</button></div>
</div>

<div class="card"><h2><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg>能收信的域名</h2><div id="doms"></div>
<div class="hint" style="margin-top:8px">这三个域名都能收。</div></div>

<div class="card"><h2><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/></svg>使用说明</h2>
<h3>这是干什么的</h3>
<p>一个临时的收信邮箱。注册网站、试用服务、领优惠时不想用自己的常用邮箱，就用这里的地址收验证码和确认邮件。只能收信，不能发信。</p>
<h3>怎么用</h3>
<ol>
<li>打开页面就有一个现成地址，在「当前邮箱」那一排，点地址就能复制。</li>
<li>把地址贴到要注册的地方，等对方发邮件。</li>
<li>邮件到了，「验证码」卡片会出现并大字显示验证码，点一下就复制；原文在「收到的邮件」里。没收到验证码时这张卡不显示。</li>
<li>用完了点「随机换一个」换新地址，旧地址记在「使用记录」里，点一下能切回去看。</li>
</ol>
<h3>每个按钮是干什么的</h3>
<ol>
<li><b>账号框 + 域名 + 使用此地址</b>：自己定地址。账号只能用字母和数字，最长 32 位；域名从三个里选。填好点「使用此地址」，按钮变绿显示「正在使用」就是切过去了。账号留空点它，会随机给一个。</li>
<li><b>复制地址</b>：复制当前完整邮箱地址。</li>
<li><b>随机换一个</b>：换个新地址。随机账号是 3–6 位：3–5 位全是字母，6 位时全是字母或最后两位是数字；域名也随机。</li>
<li><b>复制接码链接</b>：给脚本用的链接，打开就是这个地址最新一封的验证码，没收到时是空白。脚本轮询时建议每次在链接后加 &amp;t= 加当前时间戳（如 &amp;t=1735689600000），防止中间缓存拿到旧结果。</li>
<li><b>自动刷新 / 刷新收信</b>：自动刷新开着时页面每几秒自己查新邮件，切到后台会暂停，回来继续；等不及就点「刷新收信」马上查一次。</li>
<li><b>删除这封 / 清空邮件</b>：删当前地址的单封或全部邮件，删了找不回来。</li>
<li><b>使用记录 / 清空记录</b>：用过的地址记在这台设备的浏览器里，点一下切回去；清空只是删记录，不删邮件。</li>
</ol>
<h3>2FA 验证码</h3>
<p>把 2FA 密钥或 otpauth:// 链接粘进去，这里会算出 6 位动态码，30 秒换一次，点一下复制。计算只在这台设备上进行，不往外发。点「保存到这个浏览器」会把密钥存在这个浏览器里（明文），下次打开自动填；共用电脑别保存，用完点「删除已保存」。</p>
<h3>注意事项</h3>
<ol>
<li>邮件只存一小时，到点自动删，找不回来。重要邮件、要长期用的账号别用这里。</li>
<li>每个地址最多存 30 封，超了删最旧的。附件只能看到名字，打不开也下不了。</li>
<li>这个页面没有口令：谁知道你的完整地址，谁就能看那个地址的邮件。所以地址别往外发，随机地址也别到处贴。</li>
<li>三个域名都能收信，同一个账号换域名就是另一个邮箱，邮件不互通。</li>
<li>验证码大字是页面从邮件里自动挑的，偶尔可能挑错，拿不准就看邮件原文核对。</li>
</ol></div>
<a href="https://example.com" style="color:var(--blue);text-decoration:none"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" style="vertical-align:-2px" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/></svg> 查 Outlook 名字</a></div>
</div>
<div class="toast" id="toast"></div>
<script>
var DOMAINS=["example.com","example.net","example.org"];
var cur=localStorage.getItem("tm_cur")||"";
function $(id){return document.getElementById(id)}
function toast(s){var t=$("toast");t.textContent=s;t.style.display="block";
setTimeout(function(){t.style.display="none"},1600)}
function flashCopied(btn){if(!btn)return;var lab=btn.querySelector("span");if(!lab)return;
if(btn._ct)clearTimeout(btn._ct);if(!btn._orig)btn._orig=lab.textContent;
lab.textContent="已复制";btn.classList.add("copied");
btn._ct=setTimeout(function(){lab.textContent=btn._orig;btn.classList.remove("copied")},1300)}
function copy(s,msg,btn){function ok(){toast(msg||"已复制");flashCopied(btn)}
function fb(){var ta=document.createElement("textarea");ta.value=s;document.body.appendChild(ta);
ta.select();try{document.execCommand("copy");ok()}catch(e){toast("复制不了，长按手动复制")}ta.remove()}
if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(s).then(ok).catch(fb)}else fb()}
function randPrefix(){var c="abcdefghijklmnopqrstuvwxyz",s="";
var len=3+Math.floor(Math.random()*4); // 3-6 位随机
var letters=len===6&&Math.random()<0.5?4:len; // 只有 6 位时最后两位可以是数字
for(var i=0;i<letters;i++)s+=c[Math.floor(Math.random()*26)];
if(letters<len)s+=String(Math.floor(Math.random()*90)+10);return s}
function validPrefix(p){return /^[a-z0-9]{1,32}$/.test(p)}
function updateUseBtn(){var p=$("prefix").value.trim().toLowerCase();
var same=!!p&&(p+"@"+$("domain").value)===cur;
$("use").classList.toggle("active",same);
$("useLabel").textContent=same?"正在使用":"使用此地址";
$("use").setAttribute("aria-pressed",same?"true":"false")}
function setAddr(a){cur=a;localStorage.setItem("tm_cur",a);$("addr").textContent=a;$("addr").title=a+"（点地址复制）";$("addr").style.fontSize=a.length>24?"15px":a.length>19?"17px":"";var parts=a.split("@");if(parts[0])$("prefix").value=parts[0];if(parts[1])$("domain").value=parts[1];
var h=[];try{h=JSON.parse(localStorage.getItem("tm_hist")||"[]")}catch(e){}
h=h.filter(function(x){return x!==a});h.unshift(a);h=h.slice(0,30);
localStorage.setItem("tm_hist",JSON.stringify(h));renderHist();updateUseBtn();refresh()}
function renderHist(){var h=[];try{h=JSON.parse(localStorage.getItem("tm_hist")||"[]")}catch(e){}
$("histCard").style.display=h.length?"":"none";
$("hist").innerHTML="";
h.forEach(function(a){var s=document.createElement("span");s.textContent=a;
s.onclick=function(){setAddr(a)};$("hist").appendChild(s)})}
function esc(s){return String(s||"").replace(/[&<>"']/g,function(c){
return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
var refreshSeq=0;
function refresh(){if(!cur)return Promise.resolve(false);var seq=++refreshSeq;var addr=cur;
return fetch("/api/mails?address="+encodeURIComponent(cur)).then(function(r){return r.json()})
.then(function(d){if(seq!==refreshSeq||addr!==cur)return;var mails=d.mails||[];
var withCode=mails.filter(function(m){return m.code})[0];
$("codeCard").style.display=withCode?"":"none";
$("bigcode").textContent=withCode?withCode.code:"还没收到";$("bigcode").classList.toggle("empty",!withCode);
if(withCode){$("codestate").innerHTML='<div class="src">来自 '+esc(withCode.from)+'</div><div>点验证码复制</div>'}else{$("codestate").textContent="还没收到，页面自己会刷"}
$("clearMails").style.display=mails.length?"":"none";
if(!mails.length){$("mails").innerHTML='<div class="hint">还没有信。把上面的地址填到注册的地方，信会到这里。</div>';return}
$("mails").innerHTML=mails.map(function(m,i){
var mins=Math.max(0,Math.round((Date.now()-m.ts)/60000));
var rel=mins<1?"刚刚":mins<60?mins+" 分钟前":Math.floor(mins/60)+" 小时前";
var d=new Date(m.ts);var t=String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0");
var long=(m.text||"").length>600;
var att=(m.attachments&&m.attachments.length)?'<div class="att">带附件（这里看不了）：'+esc(m.attachments.join("、"))+"</div>":"";
return '<div class="mail"><div class="s">'+esc(m.subject)+'</div><div class="f">'+
'<span class="from">'+esc(m.from)+'</span><span class="mtime">'+rel+" · "+t+'</span></div><div class="t" id="mt'+i+'">'+
esc(long?m.text.slice(0,600)+"…":m.text)+"</div>"+att+
(long?'<button class="morebtn" data-more="'+i+'"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>展开全文</button>':"")+
'<button class="delbtn" data-del="'+esc(m.id||"")+'"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></svg>删除这封</button></div>'}).join("");
document.querySelectorAll("[data-more]").forEach(function(b){b.onclick=function(){
var m=mails[+b.getAttribute("data-more")];
$("mt"+b.getAttribute("data-more")).textContent=m.text;b.remove()}});
document.querySelectorAll("[data-del]").forEach(function(b){b.onclick=function(){
if(!confirm("删除这封邮件？"))return;
fetch("/api/delete",{method:"POST",headers:{"content-type":"application/json"},
body:JSON.stringify({address:cur,id:b.getAttribute("data-del")})})
.then(function(){toast("已删除");refresh()})}});})
.then(function(){return true})
.catch(function(){if(seq===refreshSeq)$("codestate").textContent="没连上，等会儿自己会再刷";return false})}
$("refreshNow").onclick=function(){var b=$("refreshNow");if(b.disabled)return;
b.disabled=true;b.classList.add("spinning");
refresh().then(function(ok){b.disabled=false;b.classList.remove("spinning");
toast(ok?"已刷新":"没连上，再试一次")})};
DOMAINS.forEach(function(d){var o=document.createElement("option");o.value=d;o.textContent="@"+d;
$("domain").appendChild(o);
var div=document.createElement("div");div.className="dom";
div.innerHTML="<span>@"+d+'</span><span class="ok">可收信</span>';$("doms").appendChild(div)});
$("use").onclick=function(){if($("use").classList.contains("active")){toast("正在使用这个地址");return}
var p=$("prefix").value.trim().toLowerCase();
if(p&&!validPrefix(p)){toast("账号只能用字母和数字，最长 32 位");return}
if(!p){setAddr(randPrefix()+"@"+DOMAINS[Math.floor(Math.random()*DOMAINS.length)]);return}
setAddr(p+"@"+$("domain").value)};
$("prefix").addEventListener("keydown",function(e){if(e.key==="Enter")$("use").click()});
$("prefix").addEventListener("input",updateUseBtn);
$("domain").addEventListener("change",updateUseBtn);
$("rand").onclick=function(){var d=DOMAINS[Math.floor(Math.random()*DOMAINS.length)];
setAddr(randPrefix()+"@"+d)};
$("copy").onclick=function(){copy(cur,"地址已复制",$("copy"))};
$("addr").onclick=function(){copy(cur,"地址已复制")};
$("bigcode").onclick=function(){var c=$("bigcode").textContent;
if(c&&c!=="还没收到")copy(c,"验证码已复制")};
$("codeLink").onclick=function(){
copy(location.origin+"/code?address="+encodeURIComponent(cur),"接码链接已复制",$("codeLink"))};
$("clearMails").onclick=function(){if(!confirm("清空 "+cur+" 的全部邮件？"))return;
fetch("/api/clear",{method:"POST",headers:{"content-type":"application/json"},
body:JSON.stringify({address:cur})}).then(function(){toast("已清空");refresh()})};
$("clearHist").onclick=function(){localStorage.removeItem("tm_hist");renderHist();toast("记录已清空")};
if(cur&&validPrefix(cur.split("@")[0])&&DOMAINS.indexOf(cur.split("@")[1])>=0){setAddr(cur)}
else{setAddr(randPrefix()+"@"+DOMAINS[Math.floor(Math.random()*DOMAINS.length)])}
function syncAuto(){$("autoState").textContent=$("autoRefresh").checked?"开":"关";
$("autoState").classList.toggle("off",!$("autoRefresh").checked)}
var savedAuto=localStorage.getItem("tm_auto");if(savedAuto!==null)$("autoRefresh").checked=savedAuto==="1";
syncAuto();
$("autoRefresh").addEventListener("change",function(){localStorage.setItem("tm_auto",$("autoRefresh").checked?"1":"0");syncAuto();toast($("autoRefresh").checked?"自动刷新已开":"自动刷新已关");if($("autoRefresh").checked)refresh()});
setInterval(function(){if($("autoRefresh").checked&&!document.hidden)refresh()},4000);
document.addEventListener("visibilitychange",function(){
if(!document.hidden&&$("autoRefresh").checked)refresh()});
// ---- 2FA TOTP（本地计算） ----
function b32decode(s){var c="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",bits=0,val=0,out=[];
s=s.toUpperCase().replace(/[^A-Z2-7]/g,"");
for(var i=0;i<s.length;i++){val=(val<<5)|c.indexOf(s[i]);bits+=5;
if(bits>=8){out.push((val>>>(bits-8))&255);bits-=8}}return new Uint8Array(out)}
function totpSecret(){var v=$("totpIn").value.trim();
if(v.indexOf("otpauth://")===0){try{return new URL(v).searchParams.get("secret")||""}catch(e){return ""}}
return v.replace(/\\s+/g,"")}
function updateTotp(){var secret=totpSecret();
if(!secret){$("totpCode").style.display="none";$("totpCode").textContent="未填写";$("totpCode").classList.add("empty");
$("totpState").textContent="只在这台设备上算，不往外发";return}
var counter=Math.floor(Date.now()/30000),msg=new ArrayBuffer(8),dv=new DataView(msg);
dv.setUint32(4,counter>>>0);
crypto.subtle.importKey("raw",b32decode(secret),{name:"HMAC",hash:"SHA-1"},false,["sign"])
.then(function(k){return crypto.subtle.sign("HMAC",k,msg)})
.then(function(sig){var b=new Uint8Array(sig),off=b[b.length-1]&15;
var num=((b[off]&127)<<24)|((b[off+1]&255)<<16)|((b[off+2]&255)<<8)|(b[off+3]&255);
$("totpCode").style.display="";$("totpCode").classList.remove("empty");$("totpCode").textContent=String(num%1000000).padStart(6,"0");
$("totpState").textContent=(30-Math.floor(Date.now()/1000)%30)+" 秒后刷新 · 点验证码复制"})
.catch(function(){$("totpCode").style.display="none";$("totpCode").textContent="未填写";$("totpCode").classList.add("empty");$("totpState").textContent="密钥格式不对，再检查一下"})}
$("totpIn").addEventListener("input",updateTotp);
$("totpCode").onclick=function(){var c=$("totpCode").textContent;
if(c&&c!=="未填写")copy(c,"2FA 验证码已复制")};
$("totpSave").onclick=function(){if($("totpIn").value.trim()){
localStorage.setItem("tm_totp",$("totpIn").value.trim());toast("已保存到这个浏览器")}};
$("totpClear").onclick=function(){localStorage.removeItem("tm_totp");
$("totpIn").value="";updateTotp();toast("已删除")};
var savedTotp=localStorage.getItem("tm_totp");
if(savedTotp){$("totpIn").value=savedTotp}
updateTotp();setInterval(function(){if(!document.hidden)updateTotp()},1000);
</script></body></html>`;

// ---------- HTTP ----------
async function readJson(request, maxBytes) {
  const len = Number(request.headers.get("content-length") || 0);
  if (len > maxBytes) return null;
  const text = await request.text();
  if (text.length > maxBytes) return null;
  try { return JSON.parse(text); } catch { return {}; }
}

export default {
  async email(message, env, ctx) {
    ctx.waitUntil(handleEmail(message, env));
  },
  async fetch(request, env) {
    try { return await handleFetch(request, env); }
    catch { return json({ error: "internal" }, 500); }
  },
};

async function handleFetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (path === "/api/delete" || path === "/api/clear") {
      if (request.method !== "POST") return json({ error: "method" }, 405);
      const body = await readJson(request, 8192);
      if (body === null) return json({ error: "too large" }, 413);
      const addr = validAddress(body.address || "");
      if (!addr) return json({ error: "bad address" }, 400);
      if (path === "/api/delete") {
        const id = String(body.id || "");
        if (!id.startsWith("n:" + addr + ":"))
          return json({ error: "bad id" }, 400);
        await env.DB.prepare("DELETE FROM mails WHERE id = ? AND address = ?").bind(id, addr).run();
        return json({ ok: true });
      }
      const res = await env.DB.prepare("DELETE FROM mails WHERE address = ?").bind(addr).run();
      return json({ ok: true, deleted: (res.meta && res.meta.changes) || 0 });
    }
    if (request.method !== "GET") return json({ error: "method" }, 405);
    if (path === "/api/domains") return json({ domains: DOMAINS });
    if (path === "/api/mails") {
      const mails = await listMails(env, url.searchParams.get("address") || "");
      return json({ mails });
    }
    if (path === "/api/code" || path === "/code") {
      const address = url.searchParams.get("address") || "";
      const mails = await listMails(env, address);
      const hit = mails.find((m) => m.code);
      if (path === "/api/code" && url.searchParams.get("format") === "json") {
        return json({ address: validAddress(address), code: hit ? hit.code : "", ts: hit ? hit.ts : null });
      }
      return new Response(hit ? hit.code : "", {
        headers: { "content-type": "text/plain; charset=utf-8", ...SEC_HEADERS },
      });
    }
    if (path === "/" || path === "/index.html") {
      return new Response(PAGE, {
        headers: {
          "content-type": "text/html; charset=utf-8", ...SEC_HEADERS,
          "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        },
      });
    }
    return new Response("not found", { status: 404, headers: SEC_HEADERS });
}
