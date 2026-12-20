// Tevel quotes – Cloudflare Worker (D1 + KV + Workers AI)
import P1 from './app/part1.txt';
import P2 from './app/part2.txt';
import P2b from './app/part2b.txt';
import P3 from './app/part3.txt';
import P4 from './app/part4.txt';
import P5 from './app/part5.txt';
import P6 from './app/part6.txt';
import P7 from './app/part7.txt';
import A_0ce9be0bf3 from './assets/0ce9be0bf3.svg.txt';
import A_2e8f1cdf19 from './assets/2e8f1cdf19.svg.txt';
import A_3fbe759bc4 from './assets/3fbe759bc4.svg.txt';
import A_48c6b7647f from './assets/48c6b7647f.svg.txt';
import A_725094a9c1 from './assets/725094a9c1.svg.txt';
import A_7662b97524 from './assets/7662b97524.svg.txt';
import A_88689202f5 from './assets/88689202f5.svg.txt';
import A_8a6708d407 from './assets/8a6708d407.svg.txt';
import A_8c4dfe38a7 from './assets/8c4dfe38a7.svg.txt';
import A_96c7922ac7 from './assets/96c7922ac7.svg.txt';
import A_9e039cff16 from './assets/9e039cff16.svg.txt';
import A_b5d83c5b97 from './assets/b5d83c5b97.svg.txt';
import A_cc71e96411 from './assets/cc71e96411.svg.txt';
const ASSETS = {'0ce9be0bf3': A_0ce9be0bf3,'2e8f1cdf19': A_2e8f1cdf19,'3fbe759bc4': A_3fbe759bc4,'48c6b7647f': A_48c6b7647f,'725094a9c1': A_725094a9c1,'7662b97524': A_7662b97524,'88689202f5': A_88689202f5,'8a6708d407': A_8a6708d407,'8c4dfe38a7': A_8c4dfe38a7,'96c7922ac7': A_96c7922ac7,'9e039cff16': A_9e039cff16,'b5d83c5b97': A_b5d83c5b97,'cc71e96411': A_cc71e96411};
const HTML = P1+P2+P2b+P3+P4+P5+P6+P7;
const AI_MODELS = ['@cf/google/gemma-4-26b-a4b-it', '@cf/mistralai/mistral-small-3.1-24b-instruct'];

const SCHEMA = [
  'CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)',
  'CREATE TABLE IF NOT EXISTS quotes (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER)',
  'CREATE TABLE IF NOT EXISTS pubs (pid TEXT PRIMARY KEY, qid TEXT NOT NULL, data TEXT NOT NULL, created INTEGER)',
  'CREATE TABLE IF NOT EXISTS appr (qid TEXT PRIMARY KEY, pid TEXT, data TEXT, at INTEGER)',
  'CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY, qid TEXT, pid TEXT, pay INTEGER, file TEXT, type TEXT, at INTEGER)'
];
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch(SCHEMA.map(q => env.DB.prepare(q)));
  schemaReady = true;
}

const enc = new TextEncoder();
const json = (o, status = 200, headers = {}) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
const err = (msg, status = 400) => json({ error: msg }, status);
const rid = (n = 16) => { const a = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'; const b = crypto.getRandomValues(new Uint8Array(n)); let s = ''; for (const x of b) s += a[x % a.length]; return s; };
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const escAttr = s => String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function kvGet(env, k) { const r = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind(k).first(); return r ? r.v : null; }
async function kvSet(env, k, v) { await env.DB.prepare('INSERT INTO kv (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, v).run(); }

async function pbkdf2(pw, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h, 16)));
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256));
}
async function hmac(keyHex, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(keyHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
function safeEq(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
async function makeCookie(env) {
  let sk = await kvGet(env, 'sk'); if (!sk) { sk = rid(40); await kvSet(env, 'sk', sk); }
  const exp = Date.now() + 60 * 864e5; const v = exp + '.' + await hmac(sk, String(exp));
  return `tv=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${60 * 86400}`;
}
async function authed(req, env) {
  const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)tv=(\d+)\.([0-9a-f]{64})/); if (!m) return false;
  if (Number(m[1]) < Date.now()) return false;
  const sk = await kvGet(env, 'sk'); if (!sk) return false;
  return safeEq(await hmac(sk, m[1]), m[2]);
}

async function readBody(req, max) {
  const len = Number(req.headers.get('content-length') || 0); if (len > max) throw new Error('too_large');
  const buf = await req.arrayBuffer(); if (buf.byteLength > max) throw new Error('too_large'); return buf;
}
const OK_TYPES = /^(image\/(png|jpeg|webp|gif)|application\/pdf)$/;

async function storeFile(env, buf, type, prefix) {
  const id = prefix + rid(20);
  await env.FILES.put(id, buf, { metadata: { type } });
  return id;
}

function page(env, og) {
  const title = og.title || 'הצעת מחיר – תבל';
  const tags = `<meta property="og:title" content="${escAttr(title)}"><meta property="og:description" content="${escAttr(og.desc || 'תבל – סטודיו ובית מלאכה לעיצוב הבית')}"><meta property="og:image" content="${escAttr(og.origin)}/thumb.jpg"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:type" content="website"><meta name="twitter:card" content="summary_large_image"><meta name="robots" content="noindex">`;
  return new Response(HTML.replace('<!--OG-->', tags), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-frame-options': 'DENY', 'referrer-policy': 'same-origin' } });
}

async function liveFor(env, pid) {
  const pub = await env.DB.prepare('SELECT * FROM pubs WHERE pid=?').bind(pid).first(); if (!pub) return null;
  const qr = await env.DB.prepare('SELECT data FROM quotes WHERE id=?').bind(pub.qid).first();
  const snap = JSON.parse(pub.data); const live = qr ? JSON.parse(qr.data) : {};
  const q = { ...snap.q, paid: live.paid || snap.q.paid || [], sigN: live.sigN || '', sigD: live.sigD || '', upd: live.upd || snap.q.upd };
  const a = await env.DB.prepare('SELECT data FROM appr WHERE qid=?').bind(pub.qid).first();
  const rec = (await env.DB.prepare('SELECT pay, file, at FROM receipts WHERE qid=? ORDER BY at').bind(pub.qid).all()).results || [];
  const cfg = JSON.parse((await kvGet(env, 'cfg')) || '{}');
  return { pub, q, s: cfg, appr: a ? JSON.parse(a.data) : null, rec };
}

async function runAI(env, prompt, images) {
  const content = [{ type: 'text', text: prompt }, ...images.map(u => ({ type: 'image_url', image_url: { url: u } }))];
  let lastErr;
  for (const model of AI_MODELS) {
    try {
      const r = await env.AI.run(model, { messages: [{ role: 'user', content }], max_tokens: 4096, temperature: 0.2 });
      const text = typeof r === 'string' ? r : (r.response ?? r.choices?.[0]?.message?.content ?? r.result?.response ?? '');
      if (text && String(text).trim()) return { text: typeof text === 'string' ? text : JSON.stringify(text), model };
      lastErr = new Error('empty');
    } catch (e) { lastErr = e; }
  }
  throw lastErr || new Error('ai_failed');
}

async function keepAppr(env, id, q) {
  const a = await env.DB.prepare('SELECT data FROM appr WHERE qid=?').bind(id).first(); if (!a) return;
  const old = await env.DB.prepare('SELECT data FROM quotes WHERE id=?').bind(id).first(); const o = old ? JSON.parse(old.data) : {};
  for (const k of ['sigN', 'sigD', 'inv']) if (!q[k] && o[k]) q[k] = o[k];
  q.st = Math.max(Number(q.st || 0), Number(o.st || 0), 2);
}
function b64(buf) { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); }
const NIS = n => '₪' + Math.round(Number(n) || 0).toLocaleString('he-IL');
function htmlEsc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }
async function notify(env, origin, ev) {
  if (!env.MAIL_HOOK || !env.MAIL_KEY) return { ok: false, error: 'mail_not_configured' };
  try {
    let q = {}; if (ev.qid) { const r = await env.DB.prepare('SELECT data FROM quotes WHERE id=?').bind(ev.qid).first(); if (r) q = JSON.parse(r.data); }
    const cl = (q.cl && q.cl.n) || 'לקוח'; const no = q.no ? String(q.no) : ''; const proj = q.proj ? ' · ' + q.proj : '';
    const link = ev.pid ? origin + '/q/' + ev.pid : ''; const ed = origin + '/';
    let subject, rows = [], att = [];
    if (ev.kind === 'approve') {
      const a = ev.appr; subject = '✓ ' + cl + ' אישר/ה את הצעת המחיר' + (no ? ' ' + no : '') + proj;
      rows = [['אושר ע"י', a.name], ['תאריך', new Date(a.at).toLocaleString('he-IL', { timeZone: 'Asia/Jerusalem' })], ['חשבונית על שם', a.inv], ['ת.ז. / ח.פ.', a.invid], ['פירוט לחשבונית', a.desc]];
      att.push({ name: 'חתימה - ' + cl + '.png', type: 'image/png', data: a.sig.split(',')[1] });
    } else if (ev.kind === 'receipt') {
      subject = '💰 ' + cl + ' העלה/תה אישור העברה לתשלום ' + (ev.pay + 1) + proj;
      rows = [['לקוח', cl], ['תשלום', String(ev.pay + 1)], ['תאריך', new Date().toLocaleString('he-IL', { timeZone: 'Asia/Jerusalem' })]];
      const ext = ev.type === 'application/pdf' ? 'pdf' : (ev.type.split('/')[1] || 'jpg').replace('jpeg', 'jpg');
      att.push({ name: 'אישור העברה - ' + cl + ' - תשלום ' + (ev.pay + 1) + '.' + ext, type: ev.type, data: b64(ev.buf) });
    } else { subject = 'בדיקה: התראות מייל ממערכת ההצעות של תבל'; rows = [['מצב', 'המיילים מגיעים. מעכשיו תקבלי מייל על כל אישור הצעה ועל כל אישור העברה.']]; }
    const html = '<div dir="rtl" style="font-family:Arial,sans-serif;font-size:15px;color:#1e271a"><h2 style="color:#3A4A37;margin:0 0 12px">' + htmlEsc(subject) + '</h2><table style="border-collapse:collapse">' +
      rows.filter(r => r[1]).map(r => '<tr><td style="padding:4px 0 4px 16px;color:#666">' + htmlEsc(r[0]) + '</td><td style="padding:4px 0"><b>' + htmlEsc(r[1]) + '</b></td></tr>').join('') + '</table>' +
      (att.length ? '<p>' + (ev.kind === 'receipt' ? 'אישור ההעברה מצורף למייל. אחרי שבדקת שהכסף נכנס, סמני את התשלום כשולם בעורך.' : 'החתימה מצורפת למייל.') + '</p>' : '') +
      (link ? '<p><a href="' + link + '" style="color:#9D481E">ההצעה כפי שהלקוח רואה אותה</a></p>' : '') + '<p><a href="' + ed + '" style="color:#9D481E">לעורך ההצעות</a></p></div>';
    const res = await fetch(env.MAIL_HOOK, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ key: env.MAIL_KEY, subject, html, attachments: att }), redirect: 'follow' });
    const t = await res.text(); return { ok: res.ok && /"ok"\s*:\s*true/.test(t), status: res.status, body: t.slice(0, 300) };
  } catch (e) { return { ok: false, error: String(e && e.message || e) }; }
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url); const p = url.pathname; const M = req.method;
    try {
      await ensureSchema(env);
      if ((M === 'GET' || M === 'HEAD') && p === '/thumb.jpg') { const t = await env.FILES.get('thumb', 'arrayBuffer'); if (!t) return new Response('not found', { status: 404 }); return new Response(M === 'HEAD' ? null : t, { headers: { 'content-type': 'image/jpeg', 'cache-control': 'public, max-age=3600' } }); }
      if (M === 'GET' && p.startsWith('/a/')) { const k = p.slice(3).replace(/\.svg$/, ''); const svg = ASSETS[k]; if (!svg) return new Response('not found', { status: 404 }); return new Response(svg, { headers: { 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'public, max-age=86400' } }); }
      if (M === 'GET' && p === '/favicon.ico') return new Response(null, { status: 204 });
      if (M === 'GET' && p.startsWith('/f/')) {
        const id = p.slice(3); if (!/^[a-z]_[A-Za-z0-9]{10,40}$/.test(id)) return new Response('not found', { status: 404 });
        if (id.startsWith('r_') && !(await authed(req, env))) return new Response('not found', { status: 404 });
        const o = await env.FILES.getWithMetadata(id, 'arrayBuffer'); if (!o.value) return new Response('not found', { status: 404 });
        return new Response(o.value, { headers: { 'content-type': (o.metadata && o.metadata.type) || 'application/octet-stream', 'cache-control': 'private, max-age=3600', 'x-content-type-options': 'nosniff', 'content-disposition': 'inline' } });
      }
      if (M === 'GET' && p.startsWith('/q/')) {
        const pid = p.slice(3).replace(/\/$/, '');
        let desc = 'הצעת מחיר והסכם עבודה מתבל';
        if (/^[A-Za-z0-9]{6,40}$/.test(pid)) { const pub = await env.DB.prepare('SELECT data FROM pubs WHERE pid=?').bind(pid).first(); if (pub) { const q = JSON.parse(pub.data).q || {}; desc = 'לכבוד ' + ((q.cl && q.cl.n) || '') + (q.proj ? ' · ' + q.proj : '') + ' · הצעת מחיר והסכם עבודה'; } }
        return page(env, { origin: url.origin, desc });
      }
      if (M === 'GET' && (p === '/' || p === '/index.html')) return page(env, { origin: url.origin, title: 'תבל – הצעות מחיר' });

      // ---- public client API ----
      let m;
      if ((m = p.match(/^\/api\/pub\/([A-Za-z0-9]{6,40})$/)) && M === 'GET') {
        const L = await liveFor(env, m[1]); if (!L) return err('not_found', 404);
        return json({ q: L.q, s: L.s, appr: L.appr, rec: L.rec.map(r => ({ pay: r.pay, at: r.at })) });
      }
      if ((m = p.match(/^\/api\/pub\/([A-Za-z0-9]{6,40})\/approve$/)) && M === 'POST') {
        const pub = await env.DB.prepare('SELECT qid FROM pubs WHERE pid=?').bind(m[1]).first(); if (!pub) return err('not_found', 404);
        const ex = await env.DB.prepare('SELECT qid FROM appr WHERE qid=?').bind(pub.qid).first(); if (ex) return err('ההצעה כבר אושרה', 409);
        const b = JSON.parse(new TextDecoder().decode(await readBody(req, 400000)));
        const name = String(b.name || '').trim().slice(0, 120); if (name.length < 2) return err('חסר שם');
        const sig = String(b.sig || ''); if (!/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(sig) || sig.length > 350000) return err('חתימה לא תקינה');
        const at = Date.now();
        const data = { name, inv: String(b.inv || '').slice(0, 160), invid: String(b.invid || '').slice(0, 40), desc: String(b.desc || '').slice(0, 300), sig, at, ip: req.headers.get('cf-connecting-ip') || '' };
        await env.DB.prepare('INSERT INTO appr (qid,pid,data,at) VALUES (?,?,?,?)').bind(pub.qid, m[1], JSON.stringify(data), at).run();
        const qr = await env.DB.prepare('SELECT data FROM quotes WHERE id=?').bind(pub.qid).first();
        if (qr) { const q = JSON.parse(qr.data); const d = new Date(at + 2 * 3600e3).toISOString().slice(0, 10); q.sigN = name; q.sigD = q.sigD || d; q.inv = [data.inv, data.invid, data.desc].filter(Boolean).join(' · '); q.st = Math.max(Number(q.st || 0), 2); await env.DB.prepare('UPDATE quotes SET data=?, updated=? WHERE id=?').bind(JSON.stringify(q), at, pub.qid).run(); }
        if (ctx) ctx.waitUntil(notify(env, url.origin, { kind: 'approve', qid: pub.qid, pid: m[1], appr: data }));
        return json({ ok: true });
      }
      if ((m = p.match(/^\/api\/pub\/([A-Za-z0-9]{6,40})\/receipt$/)) && M === 'POST') {
        const pub = await env.DB.prepare('SELECT qid FROM pubs WHERE pid=?').bind(m[1]).first(); if (!pub) return err('not_found', 404);
        const cnt = await env.DB.prepare('SELECT COUNT(*) AS n FROM receipts WHERE qid=?').bind(pub.qid).first(); if (cnt && cnt.n >= 30) return err('יותר מדי קבצים', 429);
        const type = (req.headers.get('content-type') || '').split(';')[0].trim(); if (!OK_TYPES.test(type)) return err('סוג קובץ לא נתמך (תמונה או PDF)');
        const buf = await readBody(req, 15 * 1024 * 1024); if (!buf.byteLength) return err('קובץ ריק');
        const file = await storeFile(env, buf, type, 'r_'); const pay = Math.max(0, Math.min(5, parseInt(url.searchParams.get('pay') || '0', 10) || 0));
        await env.DB.prepare('INSERT INTO receipts (id,qid,pid,pay,file,type,at) VALUES (?,?,?,?,?,?,?)').bind(rid(12), pub.qid, m[1], pay, file, type, Date.now()).run();
        if (ctx) ctx.waitUntil(notify(env, url.origin, { kind: 'receipt', qid: pub.qid, pid: m[1], pay, type, buf }));
        return json({ ok: true });
      }

      // ---- auth ----
      if (p === '/api/me' && M === 'GET') { const pw = await kvGet(env, 'pw'); return json({ ok: await authed(req, env), setup: !pw }); }
      if (p === '/api/setup' && M === 'POST') {
        if (await kvGet(env, 'pw')) return err('כבר הוגדרה סיסמה', 403);
        const b = await req.json(); if (!env.SETUP_TOKEN || !safeEq(String(b.t || ''), env.SETUP_TOKEN)) return err('קישור ההגדרה לא תקין', 403);
        const pw = String(b.pw || ''); if (pw.length < 8) return err('סיסמה קצרה מדי');
        const salt = hex(crypto.getRandomValues(new Uint8Array(16))); await kvSet(env, 'pw', salt + ':' + await pbkdf2(pw, salt));
        return json({ ok: true }, 200, { 'set-cookie': await makeCookie(env) });
      }
      if (p === '/api/login' && M === 'POST') {
        const stored = await kvGet(env, 'pw'); if (!stored) return err('no_password', 403);
        const b = await req.json(); const [salt, h] = stored.split(':');
        const fails = Number(await kvGet(env, 'fails') || 0), until = Number(await kvGet(env, 'lock') || 0);
        if (until > Date.now()) return err('יותר מדי ניסיונות. נסי שוב בעוד כמה דקות.', 429);
        if (!safeEq(await pbkdf2(String(b.pw || ''), salt), h)) { await kvSet(env, 'fails', String(fails + 1)); if (fails + 1 >= 8) { await kvSet(env, 'lock', String(Date.now() + 10 * 60e3)); await kvSet(env, 'fails', '0'); } return err('wrong password', 401); }
        await kvSet(env, 'fails', '0');
        return json({ ok: true }, 200, { 'set-cookie': await makeCookie(env) });
      }
      if (p === '/api/logout' && M === 'POST') return json({ ok: true }, 200, { 'set-cookie': 'tv=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' });

      // ---- editor API (auth) ----
      if (p.startsWith('/api/')) {
        if (!(await authed(req, env))) return err('unauthorized', 401);
        if (p === '/api/data' && M === 'GET') {
          const qs = (await env.DB.prepare('SELECT id, data FROM quotes').all()).results.map(r => ({ ...JSON.parse(r.data), id: r.id }));
          const ap = {}; for (const r of (await env.DB.prepare('SELECT qid, data FROM appr').all()).results) ap[r.qid] = JSON.parse(r.data);
          const rec = {}; for (const r of (await env.DB.prepare('SELECT qid, pay, file, type, at FROM receipts ORDER BY at').all()).results) (rec[r.qid] = rec[r.qid] || []).push({ pay: r.pay, file: r.file, type: r.type, at: r.at });
          return json({ quotes: qs, cfg: JSON.parse((await kvGet(env, 'cfg')) || '{}'), appr: ap, rec });
        }
        if ((m = p.match(/^\/api\/quotes\/([A-Za-z0-9_-]{1,64})$/))) {
          if (M === 'PUT') { const b = await readBody(req, 900000); const q = JSON.parse(new TextDecoder().decode(b)); delete q._undo; await keepAppr(env, m[1], q); await env.DB.prepare('INSERT INTO quotes (id,data,updated) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated=excluded.updated').bind(m[1], JSON.stringify(q), Date.now()).run(); return json({ ok: true }); }
          if (M === 'DELETE') { await env.DB.prepare('DELETE FROM quotes WHERE id=?').bind(m[1]).run(); return json({ ok: true }); }
        }
        if ((m = p.match(/^\/api\/quotes\/([A-Za-z0-9_-]{1,64})\/publish$/)) && M === 'POST') {
          const qr = await env.DB.prepare('SELECT data FROM quotes WHERE id=?').bind(m[1]).first(); if (!qr) return err('not_found', 404);
          const q = JSON.parse(qr.data); const { id, st, _undo, aq, inv, aprod, ...body } = q;
          const old = await env.DB.prepare('SELECT pid FROM pubs WHERE qid=? ORDER BY created DESC LIMIT 1').bind(m[1]).first();
          const pid = old ? old.pid : rid(12);
          await env.DB.prepare('INSERT INTO pubs (pid,qid,data,created) VALUES (?,?,?,?) ON CONFLICT(pid) DO UPDATE SET data=excluded.data, created=excluded.created').bind(pid, m[1], JSON.stringify({ q: body }), Date.now()).run();
          q.pid = pid; await env.DB.prepare('UPDATE quotes SET data=? WHERE id=?').bind(JSON.stringify(q), m[1]).run();
          return json({ pid });
        }
        if (p === '/api/thumb' && M === 'POST') { const type = (req.headers.get('content-type') || '').split(';')[0]; if (type !== 'image/jpeg') return err('bad type'); const buf = await readBody(req, 2 * 1024 * 1024); await env.FILES.put('thumb', buf); return json({ ok: true }); }
        if (p === '/api/mailtest' && M === 'POST') { const r = await notify(env, url.origin, { kind: 'test' }); return json(r); }
        if (p === '/api/cfg' && M === 'PUT') { const b = await readBody(req, 100000); JSON.parse(new TextDecoder().decode(b)); await kvSet(env, 'cfg', new TextDecoder().decode(b)); return json({ ok: true }); }
        if (p === '/api/files' && M === 'POST') {
          const type = (req.headers.get('content-type') || '').split(';')[0].trim(); if (!OK_TYPES.test(type)) return err('סוג קובץ לא נתמך (תמונה או PDF)');
          const buf = await readBody(req, 24 * 1024 * 1024); const id = await storeFile(env, buf, type, 'f_'); return json({ id, type });
        }
        if (p === '/api/ai' && M === 'POST') {
          const b = JSON.parse(new TextDecoder().decode(await readBody(req, 12 * 1024 * 1024)));
          const imgs = (Array.isArray(b.images) ? b.images : []).filter(u => /^data:image\/(jpeg|png);base64,/.test(u)).slice(0, 6);
          return json(await runAI(env, String(b.prompt || '').slice(0, 60000), imgs));
        }
        return err('not_found', 404);
      }
      return new Response('not found', { status: 404 });
    } catch (e) {
      const msg = String(e && e.message || e);
      return err(msg === 'too_large' ? 'הקובץ גדול מדי' : msg, msg === 'too_large' ? 413 : 500);
    }
  }
};
