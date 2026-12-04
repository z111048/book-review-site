"use strict";
// 裁圖審查網頁（2026-12-03 v2）。資料由 scripts/review_site/build.py 以 AES-256-GCM 加密；金鑰 = PBKDF2-SHA256(密碼, salt)。
// 審查紀錄存 localStorage（方便用），正式結果用「匯出文字檔」。可選擇在這台裝置記住密碼。
const $ = (s) => document.querySelector(s);
const TYPES = { ok: "沒問題", missing: "漏截", leader: "引線／標註沒包到", cut: "切到圖", caption: "包到圖說", merge: "多張併一框", extra: "不是圖", order: "順序錯", other: "其他" };
const S = { key: null, cfg: null, books: [], book: null, idx: 0, rev: {}, sel: null, cache: new Map(), zoom: false, draw: false, filter: "all" };
let storeKey = "";
const PWKEY = "bookreview:pw";
const ls = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
             set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* 無痕模式等 */ } },
             del: (k) => { try { localStorage.removeItem(k); } catch { /* */ } } };

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function deriveKey(pw, cfg) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(cfg.salt), iterations: cfg.iter },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}
async function fetchDec(name) {
  const r = await fetch(`d/${name}.bin`, { cache: "no-cache" });
  if (!r.ok) throw new Error(`讀取失敗：${r.status}`);
  const buf = new Uint8Array(await r.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, S.key, buf.slice(12));
}

// ---------- 儲存 ----------
function load() { try { S.rev = JSON.parse(ls.get(storeKey) || "{}"); } catch { S.rev = {}; } }
function save() { ls.set(storeKey, JSON.stringify(S.rev)); }
function dirty() { S.rev._dirty = (S.rev._dirty || 0) + 1; save(); showNag(); }
const pageRec = (code, pdf, make) => {
  const b = S.rev[code] || (make ? (S.rev[code] = { p: {} }) : null);
  if (!b) return null;
  return b.p[pdf] || (make ? (b.p[pdf] = { r: 0, items: [] }) : null);
};

// 本輪重新裁切的頁（p.ver）：舊紀錄的版本不同＝需要重新審查；第一次動作時把舊紀錄移到 r.old、重新開始
const stale = (p, r) => !!p.ver && (!r || r.v !== p.ver);
const todo = (p, r) => !r || !r.r || stale(p, r);
function curRec(make) {
  const p = cur(); const r = pageRec(S.book.code, p.pdf, make);
  if (r && make && p.ver && r.v !== p.ver) { if (r.r || r.items.length) r.old = { items: r.items, r: r.r }; r.items = []; r.r = 0; r.v = p.ver; }
  return r;
}

// ---------- 解鎖（可記住密碼） ----------
async function unlock(pw, remember) {
  const msg = $("#lockmsg"); msg.textContent = "解密中…"; $("#unlock").disabled = true;
  try {
    S.cfg = await (await fetch("config.json", { cache: "no-cache" })).json();
    S.key = await deriveKey(pw, S.cfg);
    let m;
    try { m = JSON.parse(new TextDecoder().decode(await fetchDec("m"))); }
    catch (err) { if (err.name === "OperationError") throw new Error("密碼錯誤"); throw err; }
    if (remember) ls.set(PWKEY, pw); else ls.del(PWKEY);
    S.books = m.books; storeKey = "bookreview:" + S.cfg.salt; load();
    $("#pw").value = ""; $("#lock").hidden = true; $("#app").hidden = false; msg.textContent = "";
    initApp();
  } catch (err) {
    msg.textContent = err.message || String(err);
    if (err.message === "密碼錯誤") ls.del(PWKEY);   // 記住的密碼已失效（例如換了密碼）
  } finally { $("#unlock").disabled = false; }
}
$("#lockform").addEventListener("submit", (e) => { e.preventDefault(); unlock($("#pw").value, $("#remember").checked); });
$("#logout").addEventListener("click", () => {
  if (!confirm("登出並清除這台裝置記住的密碼？（審查進度會保留）")) return;
  ls.del(PWKEY); location.reload();
});
{ const saved = ls.get(PWKEY); if (saved) unlock(saved, true); }

// ---------- 主畫面 ----------
function initApp() {
  const sel = $("#book"); sel.innerHTML = "";
  S.books.forEach((b, i) => { const o = document.createElement("option"); o.value = i; sel.appendChild(o); });
  refreshBookNames();
  const last = S.rev._last || {};
  S.filter = last.filter || "all"; $("#filter").value = S.filter;
  sel.value = String(Math.max(0, S.books.findIndex((b) => b.code === last.code)));
  sel.addEventListener("change", () => openBook(+sel.value, 0));
  $("#filter").addEventListener("change", () => { S.filter = $("#filter").value; if (!match(cur())) { const j = findFrom(S.idx, 1); if (j >= 0) S.idx = j; } show(); });
  openBook(+sel.value, last.code === S.books[+sel.value].code ? last.idx || 0 : 0);
  showNag();
}
function bookStats(b) {
  const p = (S.rev[b.code] || { p: {} }).p; let done = 0, bad = 0;
  let chg = 0, chgDone = 0;
  for (const pg of b.pages) {
    const r = p[pg.pdf];
    if (r && r.r && !stale(pg, r)) { done++; if (r.items.length) bad++; }
    if (pg.ver) { chg++; if (!todo(pg, r)) chgDone++; }
  }
  return { done, bad, total: b.pages.length, sus: b.pages.filter((x) => (x.sus || 0) >= .3).length, chg, chgDone };
}
function refreshBookNames() {
  [...$("#book").options].forEach((o, i) => { const b = S.books[i], s = bookStats(b); o.textContent = `${b.title}（${s.done}/${s.total}）` + (s.chg ? `［複查 ${s.chgDone}/${s.chg}］` : ""); });
}
function openBook(i, idx) {
  S.book = S.books[i]; S.idx = Math.min(Math.max(0, idx), S.book.pages.length - 1);
  if (!match(cur())) { const j = findFrom(S.idx, 1); if (j >= 0) S.idx = j; }
  show();
}
const cur = () => S.book.pages[S.idx];
const pgName = (p) => (p.label === "-" ? "無頁碼" : `印刷 ${p.label.replace(/^0+(?=\d)/, "")}`);
function match(p) {
  const r = pageRec(S.book.code, p.pdf);
  switch (S.filter) {
    case "sus": return (p.sus || 0) >= .3;
    case "figs": return p.boxes.length > 0;
    case "todo": return !r || !r.r;
    case "bad": return !!(r && r.items.length && !stale(p, r));
    case "chg": return !!p.ver;
    case "chgtodo": return !!p.ver && todo(p, r);
    default: return true;
  }
}
function findFrom(i, dir) {   // 從 i（不含）往 dir 方向找第一個符合篩選的頁
  const N = S.book.pages.length;
  for (let k = i + dir; k >= 0 && k < N; k += dir) if (match(S.book.pages[k])) return k;
  return -1;
}

async function getImg(p) {
  if (S.cache.has(p.id)) return S.cache.get(p.id);
  const pr = fetchDec(p.id).then((buf) => URL.createObjectURL(new Blob([buf], { type: "image/webp" })));
  S.cache.set(p.id, pr);
  if (S.cache.size > 12) { const [k, v] = S.cache.entries().next().value; S.cache.delete(k); v.then((u) => URL.revokeObjectURL(u)).catch(() => {}); }
  return pr;
}
async function show() {
  const p = cur(); S.sel = null;
  S.rev._last = { code: S.book.code, idx: S.idx, filter: S.filter }; save();
  $("#pos").textContent = `成品第 ${p.pdf} 頁（${pgName(p)}）　${S.idx + 1}/${S.book.pages.length}`;
  $("#stage").style.setProperty("--ar", p.ar);
  $("#loading").hidden = false; $("#loading").textContent = "解密中…";
  drawOverlay(); renderSide();
  try {
    const url = await getImg(p);
    if (cur() !== p) return;
    $("#img").src = url; $("#loading").hidden = true;
  } catch (err) { $("#loading").textContent = "圖片解密失敗：" + err.message; }
  let j = S.idx; for (let k = 0; k < 2; k++) { j = findFrom(j, 1); if (j < 0) break; getImg(S.book.pages[j]).catch(() => {}); }
}
function go(d) {
  const j = findFrom(S.idx, d);
  if (j < 0) { flash(d > 0 ? (S.filter === "all" ? "已是最後一頁" : "後面沒有符合篩選的頁了") : "已是第一頁"); return; }
  S.idx = j; setDraw(false); show(); if (window.innerWidth <= 800) window.scrollTo({ top: 0 });
}
function flash(t) { const s = $("#status"); const o = s.textContent; s.textContent = t; setTimeout(() => renderSide(), 1200); }

// ---------- 疊圖 ----------
const NS = "http://www.w3.org/2000/svg";
function rect(b, cls) { const r = document.createElementNS(NS, "rect"); r.setAttribute("x", b[0]); r.setAttribute("y", b[1]); r.setAttribute("width", b[2] - b[0]); r.setAttribute("height", b[3] - b[1]); r.setAttribute("class", cls); return r; }
function drawOverlay() {
  const ov = $("#ov"), p = cur(), rec = pageRec(S.book.code, p.pdf) || { items: [] };
  ov.innerHTML = ""; ov.classList.toggle("nobox", !$("#showbox").checked);
  let labs = $("#stage .labs"); if (!labs) { labs = document.createElement("div"); labs.className = "labs"; $("#stage").appendChild(labs); }
  labs.innerHTML = "";
  const flagged = new Set(rec.items.filter((it) => it.n).map((it) => it.n));
  if ($("#showbox").checked) for (const f of p.boxes) {
    for (const m of f.masks) ov.appendChild(rect(m, "mask"));
    const r = rect(f.b, "fig" + (S.sel === f.n ? " sel" : "") + (flagged.has(f.n) ? " flag" : ""));
    r.dataset.n = f.n; ov.appendChild(r);
    const l = document.createElement("div"); l.className = "lab"; l.textContent = f.n;
    l.style.left = f.b[0] + "%"; l.style.top = f.b[1] + "%"; labs.appendChild(l);
  }
  rec.items.filter((it) => it.t === "missing").forEach((it, k) => {
    ov.appendChild(rect(it.b, "miss"));
    const l = document.createElement("div"); l.className = "lab m"; l.textContent = "漏" + (k + 1);
    l.style.left = it.b[0] + "%"; l.style.top = it.b[1] + "%"; labs.appendChild(l);
  });
}

// 畫漏截框：電腦上直接拖曳；觸控裝置需先開「畫漏截範圍」（避免和捲動衝突）。點框＝選框。
function setDraw(on) { S.draw = on; $("#drawmode").setAttribute("aria-pressed", on ? "true" : "false"); $("#stage").classList.toggle("drawing", on); }
$("#drawmode").addEventListener("click", () => setDraw(!S.draw));
let drag = null;
function ptPct(e) { const r = $("#ov").getBoundingClientRect(); return [Math.min(100, Math.max(0, (e.clientX - r.left) / r.width * 100)), Math.min(100, Math.max(0, (e.clientY - r.top) / r.height * 100))]; }
$("#ov").addEventListener("pointerdown", (e) => {
  if (e.button !== 0) return;
  const canDraw = S.draw || e.pointerType === "mouse";
  drag = { a: ptPct(e), el: null, n: e.target.dataset ? e.target.dataset.n : undefined, canDraw, touch: e.pointerType !== "mouse" };
  if (canDraw) $("#ov").setPointerCapture(e.pointerId);
});
$("#ov").addEventListener("pointermove", (e) => {
  if (!drag || !drag.canDraw) return;
  const b = ptPct(e), a = drag.a;
  if (!drag.el && Math.hypot(b[0] - a[0], b[1] - a[1]) < 1) return;
  if (!drag.el) { drag.el = rect([0, 0, 0, 0], "miss"); $("#ov").appendChild(drag.el); }
  const x0 = Math.min(a[0], b[0]), y0 = Math.min(a[1], b[1]);
  drag.el.setAttribute("x", x0); drag.el.setAttribute("y", y0); drag.el.setAttribute("width", Math.abs(b[0] - a[0])); drag.el.setAttribute("height", Math.abs(b[1] - a[1]));
});
$("#ov").addEventListener("pointercancel", () => { if (drag && drag.el) drag.el.remove(); drag = null; });
$("#ov").addEventListener("pointerup", (e) => {
  if (!drag) return;
  const b = ptPct(e), a = drag.a, d = drag; drag = null;
  if (d.el) {
    const box = [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])].map((v) => Math.round(v * 10) / 10);
    if (box[2] - box[0] >= 1.5 && box[3] - box[1] >= 1.5) { addItem({ t: "missing", b: box }); if (d.touch) setDraw(false); }
    else drawOverlay();
  } else if (d.n && Math.hypot(b[0] - a[0], b[1] - a[1]) < 2) { S.sel = S.sel === +d.n ? null : +d.n; drawOverlay(); renderSide(); if (S.sel) $("#boxpanel").scrollIntoView({ block: "nearest", behavior: "smooth" }); }
});

// ---------- 判定 ----------
function addItem(it, focus) {
  const r = curRec(true); r.items.push(it); r.r = 1; dirty(); drawOverlay(); renderSide(); refreshBookNames();
  if (focus) { const ins = document.querySelectorAll("#items input"); if (ins.length) ins[ins.length - 1].focus(); }
}
function markOk() {
  const r = pageRec(S.book.code, cur().pdf);
  if (r && r.items.length && !stale(cur(), r) && !confirm("這頁已標了問題，確定改成「沒問題」並清除？")) return;
  const n = curRec(true); n.items = []; n.r = 1; dirty(); refreshBookNames(); go(1);
}
function markDone() { const r = curRec(true); r.r = 1; dirty(); refreshBookNames(); go(1); }
$("#ok").addEventListener("click", markOk); $("#mok").addEventListener("click", markOk);
$("#done").addEventListener("click", markDone); $("#mdone").addEventListener("click", markDone);
$("#prev").addEventListener("click", () => go(-1)); $("#mprev").addEventListener("click", () => go(-1));
$("#next").addEventListener("click", () => go(1)); $("#mnext").addEventListener("click", () => go(1));
function nextUnreviewed() {
  const p = (S.rev[S.book.code] || { p: {} }).p, N = S.book.pages.length;
  for (let k = 1; k <= N; k++) { const i = (S.idx + k) % N, pg = S.book.pages[i], r = p[pg.pdf]; if (todo(pg, r) && match(pg)) { S.idx = i; show(); return; } }
  alert("這本書每一頁都審查過了。");
}
document.querySelectorAll("#boxpanel [data-t]").forEach((btn) => btn.addEventListener("click", () => {
  if (!S.sel) return;
  const t = btn.dataset.t; addItem({ t, n: S.sel, note: "" }, t === "other" || t === "merge"); S.sel = null; drawOverlay(); renderSide();
}));
$("#order").addEventListener("click", () => addItem({ t: "order", note: "" }, true));
$("#other").addEventListener("click", () => addItem({ t: "other", note: "" }, true));
$("#clear").addEventListener("click", () => {
  const b = S.rev[S.book.code]; if (!b || !b.p[cur().pdf]) return;
  if (!confirm("清除這頁的審查紀錄？")) return;
  delete b.p[cur().pdf]; dirty(); drawOverlay(); renderSide(); refreshBookNames();
});
$("#showbox").addEventListener("change", drawOverlay);
$("#zoom").addEventListener("click", toggleZoom);
function toggleZoom() { S.zoom = !S.zoom; $("#viewer").classList.toggle("zoomed", S.zoom); $("#zoom").textContent = S.zoom ? "縮回" : "放大"; }

const PH = { other: "說明問題（選填）", order: "正確順序，例如 2,1,3（選填）", merge: "幾張、怎麼分（選填）" };
function renderSide() {
  const p = cur(), r = pageRec(S.book.code, p.pdf), st = $("#status");
  if (stale(p, r)) { st.textContent = "本次已重新裁切，請重新審查"; st.className = ""; }
  else if (!r || !r.r) { st.textContent = "尚未審查"; st.className = ""; }
  else if (!r.items.length) { st.textContent = "✓ 沒問題"; st.className = "ok"; }
  else { st.textContent = `✗ 有 ${r.items.length} 個問題`; st.className = "bad"; }
  const sn = $("#susnote"), msg = [];
  if (p.ver) msg.push("↻ 本頁已依審查結果重新裁切（12/04）" + (p.was ? "。你上次標的問題：" + p.was.join("；") : "") + "。請確認是否已修好。");
  if ((p.sus || 0) >= .3 && !p.ver) msg.push(`⚠ 程式認為這頁可疑（${Math.round(p.sus * 100)}%），請特別留意漏截或引線。`);
  sn.hidden = !msg.length; sn.textContent = msg.join("\n");
  const s = bookStats(S.book); $("#prog").textContent = `已審 ${s.done}/${s.total}，有問題 ${s.bad} 頁，可疑 ${s.sus} 頁` + (s.chg ? `，重新裁切 ${s.chg} 頁（已複查 ${s.chgDone}）` : "");
  $("#boxpanel").hidden = !S.sel;
  if (S.sel) { const f = p.boxes.find((x) => x.n === S.sel); $("#boxsel").textContent = `第 ${S.sel} 框（${f ? f.file : ""}）的問題是？`; }
  const ul = $("#items"); ul.innerHTML = "";
  let mk = 0;
  (r ? r.items : []).forEach((it, k) => {
    const li = document.createElement("li"), sp = document.createElement("span");
    let t = TYPES[it.t]; if (it.t === "missing") t += ` ${++mk}`; if (it.n) t = `第 ${it.n} 框：` + t;
    sp.textContent = t; li.appendChild(sp);
    const del = document.createElement("button"); del.type = "button"; del.textContent = "刪除";
    del.addEventListener("click", () => { r.items.splice(k, 1); dirty(); drawOverlay(); renderSide(); refreshBookNames(); });
    li.appendChild(del);
    const inp = document.createElement("input"); inp.type = "text"; inp.value = it.note || ""; inp.placeholder = PH[it.t] || "備註（選填）";
    inp.addEventListener("input", () => { it.note = inp.value; save(); });
    li.appendChild(inp); ul.appendChild(li);
  });
  const ol = $("#filelist"); ol.innerHTML = "";
  for (const f of p.boxes) { const li = document.createElement("li"); li.value = f.n; li.textContent = f.file; ol.appendChild(li); }
  $("#files").querySelector("summary").textContent = `本頁圖檔（${p.boxes.length}）`;
}
function showNag() {
  const n = S.rev._dirty || 0, el = $("#exportnag");
  el.hidden = n < 30; if (!el.hidden) el.textContent = `已有 ${n} 筆變更還沒匯出，建議按「匯出文字檔」保存（進度只存在這個瀏覽器裡）。`;
}

document.addEventListener("keydown", (e) => {
  if ($("#app").hidden || e.target.matches("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) return;
  const k = e.key;
  if (k === " ") { e.preventDefault(); markOk(); }
  else if (k === "Enter") { e.preventDefault(); markDone(); }
  else if (k === "ArrowRight") { e.preventDefault(); go(1); }
  else if (k === "ArrowLeft") { e.preventDefault(); go(-1); }
  else if (k === "n" || k === "N") nextUnreviewed();
  else if (k === "o" || k === "O") $("#order").click();
  else if (k === "d" || k === "D") setDraw(!S.draw);
  else if (k === "z" || k === "Z") toggleZoom();
  else if (k === "b" || k === "B") { $("#showbox").checked = !$("#showbox").checked; drawOverlay(); }
  else if (k === "Escape" && S.sel) { S.sel = null; drawOverlay(); renderSide(); }
});

// ---------- 匯出／匯入 ----------
const HEAD = ["書代號", "成品頁", "印刷頁", "類型", "框序號", "範圍x0,y0,x1,y1(%)", "圖檔", "備註"];
const clean = (s) => String(s ?? "").replace(/[\t\r\n]+/g, " ");
function exportText() {
  const L = [`# 裁圖審查結果 v1\t匯出時間 ${new Date().toISOString()}`, HEAD.join("\t")];
  let n = 0;
  for (const b of S.books) {
    const p = (S.rev[b.code] || { p: {} }).p;
    for (const pg of b.pages) {
      const r = p[pg.pdf]; if (!r || !r.r || stale(pg, r)) continue;   // 重新裁切後尚未複查的頁：舊紀錄不匯出
      const base = [b.code, pg.pdf, pg.label];
      if (!r.items.length) { L.push([...base, "ok", "", "", "", ""].join("\t")); n++; continue; }
      for (const it of r.items) {
        const f = it.n ? pg.boxes.find((x) => x.n === it.n) : null;
        L.push([...base, it.t, it.n || "", it.b ? it.b.join(",") : "", f ? f.file : "", clean(it.note)].join("\t")); n++;
      }
    }
  }
  return { text: L.join("\n") + "\n", n };
}
$("#export").addEventListener("click", () => {
  const { text, n } = exportText();
  if (!n) { alert("還沒有任何審查紀錄。"); return; }
  const a = document.createElement("a");
  const d = new Date(), pad = (x) => String(x).padStart(2, "0");
  a.download = `裁圖審查_${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}.txt`;
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  S.rev._dirty = 0; save(); showNag();
});
$("#importbtn").addEventListener("click", () => $("#importfile").click());
$("#importfile").addEventListener("change", async () => {
  const f = $("#importfile").files[0]; $("#importfile").value = ""; if (!f) return;
  try {
    const res = importText(await f.text());
    if (!confirm(`匯入 ${res.pages} 頁的紀錄（${res.books.size} 本書）。這些書在本瀏覽器的現有紀錄會被取代，確定？`)) return;
    for (const code of res.books) S.rev[code] = res.rev[code];
    save(); refreshBookNames(); drawOverlay(); renderSide(); alert("匯入完成。");
  } catch (err) { alert("匯入失敗：" + err.message); }
});
function importText(text) {
  const lines = text.replace(/^﻿/, "").split(/\r?\n/);
  if (!/^# 裁圖審查結果 v1/.test(lines[0] || "")) throw new Error("不是本網頁匯出的檔案");
  const codes = new Set(S.books.map((b) => b.code)), rev = {}, books = new Set(); let pages = 0;
  // 匯出時間晚於本輪重新裁切（2026-12-04T00:30Z 上線）的檔案，重新裁切頁的紀錄算新版（複查結果）
  const tm = (lines[0].match(/匯出時間 (\S+)/) || [])[1], fresh = tm && new Date(tm) >= new Date("2026-12-04T00:30:00Z");
  const pv = {}; for (const b of S.books) for (const pg of b.pages) if (pg.ver) pv[b.code + "/" + pg.pdf] = pg.ver;
  for (const ln of lines.slice(2)) {
    if (!ln.trim()) continue;
    const c = ln.split("\t"); const [code, pdf, , t, n, box, , note] = c;
    if (!codes.has(code) || !TYPES[t]) throw new Error("格式不符：" + ln.slice(0, 60));
    books.add(code); rev[code] = rev[code] || { p: {} };
    const r = rev[code].p[pdf] || (pages++, (rev[code].p[pdf] = { r: 1, items: [], ...(fresh && pv[code + "/" + pdf] ? { v: pv[code + "/" + pdf] } : {}) }));
    if (t === "ok") continue;
    const it = { t }; if (n) it.n = +n; if (box) it.b = box.split(",").map(Number); if (note) it.note = note;
    r.items.push(it);
  }
  return { rev, books, pages };
}
