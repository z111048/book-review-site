"use strict";
// 交貨確認頁（2026-12-05）。資料 d/c.bin 由 scripts/review_site/build_confirm.py 產生，加密方式與審查網站相同（同一組密碼）。
// 紀錄存 localStorage（key：confirm:<salt>），每頁記版本 ver；之後若該頁再被修改（ver 變了），會要求重新確認。正式結果用「匯出結果」。
const $ = (s) => document.querySelector(s);
const TYPES = { cut: "切到圖", big: "框太大／多框到東西", extra: "不是圖，要拿掉", text: "圖號／描述不對", other: "其他" };
const PTYPES = { missing: "頁上有圖沒裁到", other: "其他" };
const S = { key: null, cfg: null, list: [], i: 0, rev: {}, filter: "todo", book: "", cache: new Map(), hi: null };
let storeKey = "";
const PWKEY = "bookreview:pw";
const ls = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
             set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* 無痕模式 */ } },
             del: (k) => { try { localStorage.removeItem(k); } catch { /* */ } } };
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function deriveKey(pw, cfg) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(cfg.salt), iterations: cfg.iter }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}
async function fetchDec(name) {
  const r = await fetch(`d/${name}.bin`, { cache: "no-cache" });
  if (!r.ok) throw new Error(`讀取失敗：${r.status}`);
  const buf = new Uint8Array(await r.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, S.key, buf.slice(12));
}
function img(name) {
  if (S.cache.has(name)) return S.cache.get(name);
  const p = fetchDec(name).then((b) => URL.createObjectURL(new Blob([b], { type: "image/webp" })));
  S.cache.set(name, p);
  if (S.cache.size > 80) { const [k, v] = S.cache.entries().next().value; S.cache.delete(k); v.then((u) => URL.revokeObjectURL(u)).catch(() => {}); }
  return p;
}

// ---------- 紀錄 ----------
const pkey = (p) => `${p.code}/${p.pdf}`;
function load() { try { S.rev = JSON.parse(ls.get(storeKey) || "{}"); } catch { S.rev = {}; } }
function save() { ls.set(storeKey, JSON.stringify(S.rev)); }
function dirty() { S.rev._dirty = (S.rev._dirty || 0) + 1; save(); nag(); }
const rec = (p) => { const r = S.rev[pkey(p)]; return r && r.v === p.ver ? r : null; };   // 版本不同＝要重新確認
const done = (p) => { const r = rec(p); return !!(r && r.s); };
const hasBad = (p) => { const r = rec(p); return !!(r && r.s && r.items.length); };
function mk(p) {
  let r = S.rev[pkey(p)];
  if (!r || r.v !== p.ver) r = S.rev[pkey(p)] = { v: p.ver, s: 0, items: [] };
  return r;
}

// ---------- 解鎖 ----------
async function unlock(pw, remember) {
  const msg = $("#lockmsg"); msg.textContent = "解密中…"; $("#unlock").disabled = true;
  try {
    S.cfg = await (await fetch("config.json", { cache: "no-cache" })).json();
    S.key = await deriveKey(pw, S.cfg);
    let m;
    try { m = JSON.parse(new TextDecoder().decode(await fetchDec("c"))); }
    catch (err) { if (err.name === "OperationError") throw new Error("密碼錯誤"); throw err; }
    if (remember) ls.set(PWKEY, pw); else ls.del(PWKEY);
    S.list = m.books.flatMap((b) => b.pages.map((p) => ({ ...p, code: b.code, title: b.title })));
    storeKey = "confirm:" + S.cfg.salt; load();
    $("#pw").value = ""; $("#lock").hidden = true; $("#app").hidden = false; msg.textContent = "";
    $("#cfilter").querySelector('[value="all"]').textContent = `全部 ${S.list.length} 頁`;
    $("#cfilter").querySelector('[value="chg"]').textContent = `只看重新裁切過的（${S.list.filter((p) => p.chg).length} 頁）`;
    const bs = $("#cbook"); bs.length = 1;
    for (const b of m.books) bs.add(new Option(`${b.title}（${b.pages.length} 頁）`, b.code));
    S.filter = (S.rev._last && S.rev._last.filter) || "todo"; $("#cfilter").value = S.filter;
    S.book = (S.rev._last && S.rev._last.book) || ""; if (!m.books.some((b) => b.code === S.book)) S.book = ""; bs.value = S.book;
    const li = S.rev._last ? S.list.findIndex((p) => pkey(p) === S.rev._last.k) : -1;
    S.i = li >= 0 ? li : 0;
    if (!match(cur())) { const j = find(S.i - 1, 1); S.i = j >= 0 ? j : 0; }
    show(); nag();
  } catch (err) {
    msg.textContent = err.message || String(err);
    if (err.message === "密碼錯誤") ls.del(PWKEY);
  } finally { $("#unlock").disabled = false; }
}
$("#lockform").addEventListener("submit", (e) => { e.preventDefault(); unlock($("#pw").value, $("#remember").checked); });
{ const saved = ls.get(PWKEY); if (saved) unlock(saved, true); }

// ---------- 導覽 ----------
const cur = () => S.list[S.i];
function match(p) {
  if (S.book && p.code !== S.book) return false;
  return S.filter === "all" || (S.filter === "todo" ? !done(p) : S.filter === "chg" ? !!p.chg : hasBad(p));
}
function find(i, d) { for (let k = i + d; k >= 0 && k < S.list.length; k += d) if (match(S.list[k])) return k; return -1; }
function go(d) {
  const j = find(S.i, d);
  if (j < 0) { flash(d > 0 ? (S.filter === "todo" ? "後面沒有還沒確認的頁了" : "已是最後一頁") : "已是第一頁"); return; }
  S.i = j; show();
}
function nextTodo() {
  const N = S.list.length;
  for (let k = 1; k <= N; k++) { const j = (S.i + k) % N, p = S.list[j]; if (!done(p) && (!S.book || p.code === S.book)) { S.i = j; show(); return; } }
  flash(S.book ? "這本書都確認過了" : `${S.list.length} 頁都確認過了`);
}
function flash(t) { const n = $("#cnote"); n.textContent = t; n.classList.add("flash"); setTimeout(() => { n.classList.remove("flash"); renderNote(); }, 1500); }
function refilter() { if (!match(cur())) { const j = find(-1, 1); if (j >= 0) S.i = j; else flash("這個篩選沒有頁"); } show(); }
$("#cfilter").addEventListener("change", () => { S.filter = $("#cfilter").value; refilter(); });
$("#cbook").addEventListener("change", () => { S.book = $("#cbook").value; refilter(); });
$("#cprev").addEventListener("click", () => go(-1));
$("#cnext").addEventListener("click", () => go(1));
$("#cnexttodo").addEventListener("click", nextTodo);

// ---------- 畫面 ----------
const NS = "http://www.w3.org/2000/svg";
function progress() {
  const n = S.list.length, d = S.list.filter(done).length, b = S.list.filter(hasBad).length;
  let t = `已確認 ${d}/${n}，標了問題 ${b} 頁`;
  if (S.book) { const L = S.list.filter((p) => p.code === S.book); t += `（這本 ${L.filter(done).length}/${L.length}）`; }
  $("#cprog").textContent = t;
}
function renderNote() {
  const p = cur(), r = rec(p);
  $("#cnote").textContent = !r || !r.s ? "尚未確認" : r.items.length ? `✗ 標了 ${r.items.length} 個問題` : "✓ 已確認沒問題";
  $("#cnote").className = !r || !r.s ? "muted" : r.items.length ? "bad" : "ok";
}
async function show() {
  const p = cur(); S.hi = null;
  S.rev._last = { k: pkey(p), filter: S.filter, book: S.book }; save();
  const lab = p.label === "-" ? "無頁碼" : `印刷頁 ${String(p.label).replace(/^0+(?=\d)/, "")}`;
  $("#cpos").textContent = `${p.title}｜成品第 ${p.pdf} 頁（${lab}）｜${S.i + 1}/${S.list.length}`;
  $("#cstage").style.setProperty("--ar", p.ar);
  $("#cload").hidden = false; $("#cload").textContent = "解密中…"; $("#cimg").removeAttribute("src");
  overlay(); cards(); pageItems(); renderNote(); progress();
  $("#cside").scrollTop = 0;
  try { const u = await img(p.id); if (cur() !== p) return; $("#cimg").src = u; $("#cload").hidden = true; }
  catch (err) { $("#cload").textContent = "原頁解密失敗：" + err.message; }
  // 預先解密後兩頁
  let j = S.i; for (let k = 0; k < 2; k++) { j = find(j, 1); if (j < 0) break; const q = S.list[j]; img(q.id).catch(() => {}); q.boxes.forEach((b) => img(b.cid).catch(() => {})); }
}
function overlay() {
  const p = cur(), r = rec(p), flagged = new Set((r ? r.items : []).filter((x) => x.n).map((x) => x.n));
  const ov = $("#cov"), labs = $("#clabs"); ov.innerHTML = ""; labs.innerHTML = "";
  for (const b of p.boxes) {
    const e = document.createElementNS(NS, "rect");
    e.setAttribute("x", b.b[0]); e.setAttribute("y", b.b[1]); e.setAttribute("width", b.b[2] - b.b[0]); e.setAttribute("height", b.b[3] - b.b[1]);
    e.setAttribute("class", (flagged.has(b.n) ? "flag" : "") + (S.hi === b.n ? " hi" : "")); ov.appendChild(e);
    const l = document.createElement("div"); l.className = "lab"; l.textContent = b.n; l.style.left = b.b[0] + "%"; l.style.top = b.b[1] + "%"; labs.appendChild(l);
  }
}
function cards() {
  const p = cur(), box = $("#ccrops"); box.innerHTML = "";
  if (!p.boxes.length) { box.innerHTML = '<p class="muted">這頁現在沒有裁圖（原本的圖已依決定拿掉或合併到別頁）。確認頁上沒有該裁的圖就按「全部 OK」。</p>'; return; }
  for (const b of p.boxes) {
    const r = rec(p), its = (r ? r.items : []).filter((x) => x.n === b.n);
    const c = document.createElement("article"); c.className = "card" + (its.length ? " bad" : ""); c.dataset.n = b.n;
    const h = document.createElement("header");
    h.innerHTML = `<span class="num"></span><span class="fn"></span>`;
    h.querySelector(".num").textContent = b.n; h.querySelector(".fn").textContent = `${b.file}（${b.w}×${b.h}）`;
    const th = document.createElement("div"); th.className = "thumb"; const im = document.createElement("img"); im.alt = b.file; th.appendChild(im);
    img(b.cid).then((u) => { im.src = u; }).catch(() => { th.textContent = "裁圖解密失敗"; });
    th.addEventListener("click", () => big(b, im));
    c.addEventListener("pointerenter", () => { S.hi = b.n; overlay(); });
    c.addEventListener("pointerleave", () => { S.hi = null; overlay(); });
    const t = document.createElement("p"); t.className = "txt";
    const lead = document.createElement("b"); lead.textContent = b.fig ? b.fig + "　" : (b.src === "AI 看圖描述" ? "［AI 描述］" : "");
    t.appendChild(lead); t.appendChild(document.createTextNode(b.desc.length > 140 ? b.desc.slice(0, 140) + "…" : b.desc));
    const chips = document.createElement("div"); chips.className = "chips";
    for (const [k, v] of Object.entries(TYPES)) {
      const bt = document.createElement("button"); bt.type = "button"; bt.textContent = v; bt.dataset.t = k;
      bt.setAttribute("aria-pressed", its.some((x) => x.t === k) ? "true" : "false");
      bt.addEventListener("click", () => toggle(b.n, k)); chips.appendChild(bt);
    }
    c.append(h, th, t, chips);
    if (its.length) {
      const inp = document.createElement("input"); inp.type = "text"; inp.placeholder = "補充說明（選填）"; inp.value = its[0].note || "";
      inp.addEventListener("input", () => { its.forEach((x) => { x.note = inp.value; }); save(); });
      c.appendChild(inp);
    }
    box.appendChild(c);
  }
}
function toggle(n, t) {
  const p = cur(), r = mk(p), k = r.items.findIndex((x) => x.n === n && x.t === t);
  if (k >= 0) r.items.splice(k, 1);
  else { const note = (r.items.find((x) => x.n === n) || {}).note || ""; r.items.push({ n, t, note }); }
  r.s = 1; dirty(); overlay(); cards(); renderNote(); progress();
  const inp = document.querySelector(`.card[data-n="${n}"] input`); if (inp && k < 0) inp.focus();
}
function pageItems() {
  const p = cur(), r = rec(p), box = $("#cpageitems"); box.innerHTML = "";
  (r ? r.items : []).forEach((it, k) => {
    if (it.n) return;
    const d = document.createElement("div"); d.className = "pi";
    const s = document.createElement("span"); s.textContent = PTYPES[it.t] || it.t;
    const del = document.createElement("button"); del.type = "button"; del.textContent = "刪除";
    del.addEventListener("click", () => { r.items.splice(k, 1); dirty(); pageItems(); renderNote(); progress(); });
    const inp = document.createElement("input"); inp.type = "text"; inp.placeholder = "在哪裡、是什麼圖（例如：右下角的小插圖）"; inp.value = it.note || "";
    inp.addEventListener("input", () => { it.note = inp.value; save(); });
    d.append(s, del, inp); box.appendChild(d);
  });
}
$("#cmiss").addEventListener("click", () => {
  const r = mk(cur()); r.items.push({ t: "missing", note: "" }); r.s = 1; dirty(); pageItems(); renderNote(); progress();
  const ins = document.querySelectorAll("#cpageitems input"); if (ins.length) ins[ins.length - 1].focus();
});
function markOk() {
  const p = cur(), r = rec(p);
  if (r && r.items.length && !confirm("這頁已標了問題，確定改成全部 OK 並清除？")) return;
  const n = mk(p); n.items = []; n.s = 1; dirty(); progress(); advance();
}
function markDone() {
  const p = cur(), r = mk(p);
  if (!r.items.length) { markOk(); return; }
  r.s = 1; dirty(); progress(); advance();
}
function advance() { const j = find(S.i, 1); if (j >= 0) { S.i = j; show(); } else if (S.filter === "todo") nextTodo(); else { show(); flash("已是最後一頁"); } }
$("#cok").addEventListener("click", markOk);
$("#cdone").addEventListener("click", markDone);

function big(b, im) {
  if (!im.src) return;
  const o = $("#cbig"); o.querySelector("img").src = im.src; o.querySelector("p").textContent = `#${b.n} ${b.file}（點一下關閉）`; o.hidden = false;
}
$("#cbig").addEventListener("click", () => { $("#cbig").hidden = true; });

document.addEventListener("keydown", (e) => {
  if ($("#app").hidden || e.target.matches("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) return;
  if (!$("#cbig").hidden) { if (e.key === "Escape" || e.key === " ") { e.preventDefault(); $("#cbig").hidden = true; } return; }
  const k = e.key;
  if (k === " ") { e.preventDefault(); markOk(); }
  else if (k === "Enter") { e.preventDefault(); markDone(); }
  else if (k === "ArrowRight") { e.preventDefault(); go(1); }
  else if (k === "ArrowLeft") { e.preventDefault(); go(-1); }
  else if (k === "n" || k === "N") nextTodo();
});
function nag() {
  const n = S.rev._dirty || 0, el = $("#cnag");
  el.hidden = n < 40; if (!el.hidden) el.textContent = `已有 ${n} 筆變更還沒匯出，建議按「匯出結果」保存（進度只存在這個瀏覽器裡）。`;
}

// ---------- 匯出／匯入 ----------
const HEAD = ["書代號", "書名", "成品頁", "印刷頁", "結果", "框序號", "圖檔", "備註", "版本"];
const clean = (s) => String(s ?? "").replace(/[\t\r\n]+/g, " ");
function exportText() {
  const L = [`# 交貨確認結果 v1\t匯出時間 ${new Date().toISOString()}`, HEAD.join("\t")]; let n = 0;
  for (const p of S.list) {
    const r = rec(p); if (!r || !r.s) continue;
    const base = [p.code, p.title, p.pdf, p.label];
    if (!r.items.length) { L.push([...base, "ok", "", "", "", p.ver].join("\t")); n++; continue; }
    for (const it of r.items) {
      const f = it.n ? p.boxes.find((x) => x.n === it.n) : null;
      L.push([...base, it.t, it.n || "", f ? f.file : "", clean(it.note), p.ver].join("\t")); n++;
    }
  }
  return { text: L.join("\n") + "\n", n };
}
$("#cexport").addEventListener("click", () => {
  const { text, n } = exportText();
  if (!n) { alert("還沒有任何確認紀錄。"); return; }
  const a = document.createElement("a"), d = new Date(), pad = (x) => String(x).padStart(2, "0");
  a.download = `交貨確認_${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}.txt`;
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  S.rev._dirty = 0; save(); nag();
});
$("#cimport").addEventListener("click", () => $("#cimportfile").click());
$("#cimportfile").addEventListener("change", async () => {
  const f = $("#cimportfile").files[0]; $("#cimportfile").value = ""; if (!f) return;
  try {
    const lines = (await f.text()).replace(/^﻿/, "").split(/\r?\n/);
    if (!/^# 交貨確認結果 v1/.test(lines[0] || "")) throw new Error("不是本網頁匯出的檔案");
    const byk = new Map(S.list.map((p) => [pkey(p), p])), got = {}; let skip = 0;
    for (const ln of lines.slice(2)) {
      if (!ln.trim()) continue;
      const [code, , pdf, , t, n, , note, ver] = ln.split("\t"), p = byk.get(`${code}/${pdf}`);
      if (!p) throw new Error("找不到頁：" + ln.slice(0, 50));
      if (ver !== p.ver) { skip++; continue; }   // 匯出後這頁又改過：舊結果不匯入
      const r = got[pkey(p)] || (got[pkey(p)] = { v: p.ver, s: 1, items: [] });
      if (t !== "ok") { const it = { t }; if (n) it.n = +n; if (note) it.note = note; r.items.push(it); }
    }
    const k = Object.keys(got).length;
    if (!confirm(`匯入 ${k} 頁的紀錄${skip ? `（另有 ${skip} 筆因頁面之後又修改過而略過）` : ""}。這些頁在本瀏覽器的現有紀錄會被取代，確定？`)) return;
    Object.assign(S.rev, got); save(); show(); alert("匯入完成。");
  } catch (err) { alert("匯入失敗：" + err.message); }
});
