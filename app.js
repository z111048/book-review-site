"use strict";
// 裁圖審查網頁（2026-12-03）。資料由 scripts/review_site/build.py 以 AES-256-GCM 加密；金鑰 = PBKDF2-SHA256(密碼, salt)。
// 審查紀錄存 localStorage（方便用），正式結果用「匯出文字檔」。
const $ = (s) => document.querySelector(s);
const TYPES = { ok: "沒問題", missing: "漏截", cut: "切到圖／沒包到引線", caption: "包到圖說", merge: "多張併一框", extra: "不是圖", order: "順序錯", other: "其他" };
const S = { key: null, cfg: null, books: [], book: null, idx: 0, rev: {}, sel: null, cache: new Map(), zoom: false };
let storeKey = "";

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
function load() { try { S.rev = JSON.parse(localStorage.getItem(storeKey) || "{}"); } catch { S.rev = {}; } }
function save() { try { localStorage.setItem(storeKey, JSON.stringify(S.rev)); } catch { /* 無痕模式等：只存在記憶體 */ } }
const pageRec = (code, pdf, make) => {
  const b = S.rev[code] || (make ? (S.rev[code] = { p: {} }) : null);
  if (!b) return null;
  return b.p[pdf] || (make ? (b.p[pdf] = { r: 0, items: [] }) : null);
};

// ---------- 解鎖 ----------
$("#lockform").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = $("#lockmsg"); msg.textContent = "解密中…"; $("#unlock").disabled = true;
  try {
    S.cfg = await (await fetch("config.json", { cache: "no-cache" })).json();
    S.key = await deriveKey($("#pw").value, S.cfg);
    let m;
    try { m = JSON.parse(new TextDecoder().decode(await fetchDec("m"))); }
    catch (err) { if (err.name === "OperationError") throw new Error("密碼錯誤"); throw err; }
    S.books = m.books; storeKey = "bookreview:" + S.cfg.salt; load();
    $("#pw").value = ""; $("#lock").hidden = true; $("#app").hidden = false;
    initApp();
  } catch (err) { msg.textContent = err.message || String(err); }
  finally { $("#unlock").disabled = false; }
});

// ---------- 主畫面 ----------
function initApp() {
  const sel = $("#book"); sel.innerHTML = "";
  S.books.forEach((b, i) => { const o = document.createElement("option"); o.value = i; sel.appendChild(o); });
  refreshBookNames();
  const last = S.rev._last || {};
  sel.value = String(Math.max(0, S.books.findIndex((b) => b.code === last.code)));
  sel.addEventListener("change", () => openBook(+sel.value, 0));
  openBook(+sel.value, last.code === S.books[+sel.value].code ? last.idx || 0 : 0);
}
function bookStats(b) {
  const p = (S.rev[b.code] || { p: {} }).p; let done = 0, bad = 0;
  for (const pg of b.pages) { const r = p[pg.pdf]; if (r && r.r) { done++; if (r.items.length) bad++; } }
  return { done, bad, total: b.pages.length };
}
function refreshBookNames() {
  [...$("#book").options].forEach((o, i) => { const b = S.books[i], s = bookStats(b); o.textContent = `${b.title}（${s.done}/${s.total}）`; });
}
function openBook(i, idx) { S.book = S.books[i]; S.idx = Math.min(Math.max(0, idx), S.book.pages.length - 1); show(); }
const cur = () => S.book.pages[S.idx];
const pgName = (p) => (p.label === "-" ? "無頁碼" : `印刷 ${p.label.replace(/^0+(?=\d)/, "")}`);

async function getImg(p) {
  if (S.cache.has(p.id)) return S.cache.get(p.id);
  const pr = fetchDec(p.id).then((buf) => URL.createObjectURL(new Blob([buf], { type: "image/webp" })));
  S.cache.set(p.id, pr);
  if (S.cache.size > 12) { const [k, v] = S.cache.entries().next().value; S.cache.delete(k); v.then((u) => URL.revokeObjectURL(u)).catch(() => {}); }
  return pr;
}
async function show() {
  const p = cur(); S.sel = null;
  S.rev._last = { code: S.book.code, idx: S.idx }; save();
  $("#pos").textContent = `成品第 ${p.pdf} 頁（${pgName(p)}）　${S.idx + 1}/${S.book.pages.length}`;
  $("#stage").style.setProperty("--ar", p.ar);
  $("#loading").hidden = false; $("#loading").textContent = "解密中…";
  drawOverlay(); renderSide();
  try {
    const url = await getImg(p);
    if (cur() !== p) return;
    $("#img").src = url; $("#loading").hidden = true;
  } catch (err) { $("#loading").textContent = "圖片解密失敗：" + err.message; }
  for (const k of [1, 2]) { const q = S.book.pages[S.idx + k]; if (q) getImg(q).catch(() => {}); }
}
function go(d) { const n = S.idx + d; if (n < 0 || n >= S.book.pages.length) return; S.idx = n; show(); }

// ---------- 疊圖 ----------
const NS = "http://www.w3.org/2000/svg";
function rect(b, cls) { const r = document.createElementNS(NS, "rect"); r.setAttribute("x", b[0]); r.setAttribute("y", b[1]); r.setAttribute("width", b[2] - b[0]); r.setAttribute("height", b[3] - b[1]); r.setAttribute("class", cls); return r; }
function drawOverlay() {
  const ov = $("#ov"), p = cur(), rec = pageRec(S.book.code, p.pdf) || { items: [] };
  ov.innerHTML = ""; ov.classList.toggle("nobox", !$("#showbox").checked);
  let labs = $("#stage .labs"); if (!labs) { labs = document.createElement("div"); labs.className = "labs"; $("#stage").appendChild(labs); }
  labs.innerHTML = ""; labs.hidden = !$("#showbox").checked;
  const flagged = new Set(rec.items.filter((it) => it.n).map((it) => it.n));
  for (const f of p.boxes) {
    for (const m of f.masks) ov.appendChild(rect(m, "mask"));
    const r = rect(f.b, "fig" + (S.sel === f.n ? " sel" : "") + (flagged.has(f.n) ? " flag" : ""));
    r.dataset.n = f.n; ov.appendChild(r);
    const l = document.createElement("div"); l.className = "lab"; l.textContent = f.n;
    l.style.left = f.b[0] + "%"; l.style.top = f.b[1] + "%"; labs.appendChild(l);
  }
  rec.items.filter((it) => it.t === "missing").forEach((it, k) => {
    ov.appendChild(rect(it.b, "miss"));
    const l = document.createElement("div"); l.className = "lab m"; l.textContent = "漏" + (k + 1);
    l.style.left = it.b[0] + "%"; l.style.top = it.b[1] + "%"; labs.appendChild(l); labs.hidden = false;
  });
}

// 拖曳畫漏截框；點框＝選框
let drag = null;
function ptPct(e) { const r = $("#ov").getBoundingClientRect(); return [Math.min(100, Math.max(0, (e.clientX - r.left) / r.width * 100)), Math.min(100, Math.max(0, (e.clientY - r.top) / r.height * 100))]; }
$("#ov").addEventListener("pointerdown", (e) => {
  if (e.button !== 0) return;
  $("#ov").setPointerCapture(e.pointerId);
  drag = { a: ptPct(e), el: null, n: e.target.dataset ? e.target.dataset.n : undefined };
});
$("#ov").addEventListener("pointermove", (e) => {
  if (!drag) return;
  const b = ptPct(e), a = drag.a;
  if (!drag.el && Math.hypot(b[0] - a[0], b[1] - a[1]) < 1) return;
  if (!drag.el) { drag.el = rect([0, 0, 0, 0], "miss"); $("#ov").appendChild(drag.el); }
  const x0 = Math.min(a[0], b[0]), y0 = Math.min(a[1], b[1]);
  drag.el.setAttribute("x", x0); drag.el.setAttribute("y", y0); drag.el.setAttribute("width", Math.abs(b[0] - a[0])); drag.el.setAttribute("height", Math.abs(b[1] - a[1]));
});
$("#ov").addEventListener("pointercancel", () => { if (drag && drag.el) drag.el.remove(); drag = null; });   // 手機上變成捲動時取消
$("#ov").addEventListener("pointerup", (e) => {
  if (!drag) return;
  const b = ptPct(e), a = drag.a, d = drag; drag = null;
  if (d.el) {
    const box = [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])].map((v) => Math.round(v * 10) / 10);
    if (box[2] - box[0] >= 1.5 && box[3] - box[1] >= 1.5) addItem({ t: "missing", b: box }); else drawOverlay();
  } else if (d.n) { S.sel = S.sel === +d.n ? null : +d.n; drawOverlay(); renderSide(); }
});

// ---------- 判定 ----------
function addItem(it) { const r = pageRec(S.book.code, cur().pdf, true); r.items.push(it); r.r = 1; save(); drawOverlay(); renderSide(); refreshBookNames(); }
function markReviewed() { const r = pageRec(S.book.code, cur().pdf, true); r.r = 1; save(); refreshBookNames(); }
$("#ok").addEventListener("click", () => {
  const r = pageRec(S.book.code, cur().pdf);
  if (r && r.items.length && !confirm("這頁已標了問題，確定改成「沒問題」並清除？")) return;
  const n = pageRec(S.book.code, cur().pdf, true); n.items = []; n.r = 1; save(); refreshBookNames(); go(1);
});
$("#done").addEventListener("click", () => { markReviewed(); go(1); });
$("#prev").addEventListener("click", () => go(-1));
$("#next").addEventListener("click", () => go(1));
$("#nextun").addEventListener("click", nextUnreviewed);
function nextUnreviewed() {
  const p = (S.rev[S.book.code] || { p: {} }).p, N = S.book.pages.length;
  for (let k = 1; k <= N; k++) { const i = (S.idx + k) % N, r = p[S.book.pages[i].pdf]; if (!r || !r.r) { S.idx = i; show(); return; } }
  alert("這本書每一頁都審查過了。");
}
document.querySelectorAll("#boxpanel [data-t]").forEach((btn) => btn.addEventListener("click", () => {
  if (!S.sel) return;
  const t = btn.dataset.t;
  const note = t === "merge" || t === "cut" ? (prompt("補充說明（可留空）：", "") ?? "") : "";
  addItem({ t, n: S.sel, note }); S.sel = null; drawOverlay(); renderSide();
}));
$("#order").addEventListener("click", () => { const note = prompt("正確順序（例如 2,1,3；可留空）：", ""); if (note === null) return; addItem({ t: "order", note }); });
$("#other").addEventListener("click", () => { const note = prompt("備註：", ""); if (!note) return; addItem({ t: "other", note }); });
$("#clear").addEventListener("click", () => {
  const b = S.rev[S.book.code]; if (!b || !b.p[cur().pdf]) return;
  if (!confirm("清除這頁的審查紀錄？")) return;
  delete b.p[cur().pdf]; save(); drawOverlay(); renderSide(); refreshBookNames();
});
$("#showbox").addEventListener("change", drawOverlay);
$("#zoom").addEventListener("click", toggleZoom);
function toggleZoom() { S.zoom = !S.zoom; $("#viewer").classList.toggle("zoomed", S.zoom); $("#zoom").textContent = S.zoom ? "縮回" : "放大"; }

function renderSide() {
  const p = cur(), r = pageRec(S.book.code, p.pdf), st = $("#status");
  if (!r || !r.r) { st.textContent = "尚未審查"; st.className = ""; }
  else if (!r.items.length) { st.textContent = "✓ 沒問題"; st.className = "ok"; }
  else { st.textContent = `✗ 有 ${r.items.length} 個問題`; st.className = "bad"; }
  const s = bookStats(S.book); $("#prog").textContent = `本書已審 ${s.done}/${s.total}，有問題 ${s.bad} 頁`;
  $("#boxpanel").hidden = !S.sel;
  if (S.sel) { const f = p.boxes.find((x) => x.n === S.sel); $("#boxsel").textContent = `已選第 ${S.sel} 框（${f ? f.file : ""}）：這個框的問題是？`; }
  const ul = $("#items"); ul.innerHTML = "";
  let mk = 0;
  (r ? r.items : []).forEach((it, k) => {
    const li = document.createElement("li"), sp = document.createElement("span");
    let t = TYPES[it.t]; if (it.t === "missing") t += ` ${++mk}`; if (it.n) t += `：第 ${it.n} 框`; if (it.note) t += `（${it.note}）`;
    sp.textContent = t; li.appendChild(sp);
    const del = document.createElement("button"); del.type = "button"; del.textContent = "刪除";
    del.addEventListener("click", () => { r.items.splice(k, 1); save(); drawOverlay(); renderSide(); refreshBookNames(); });
    li.appendChild(del); ul.appendChild(li);
  });
  const ol = $("#filelist"); ol.innerHTML = "";
  for (const f of p.boxes) { const li = document.createElement("li"); li.value = f.n; li.textContent = f.file; ol.appendChild(li); }
  $("#files").querySelector("summary").textContent = `本頁圖檔（${p.boxes.length}）`;
}

document.addEventListener("keydown", (e) => {
  if ($("#app").hidden || e.target.matches("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) return;
  const k = e.key;
  if (k === " ") { e.preventDefault(); $("#ok").click(); }
  else if (k === "Enter") { e.preventDefault(); $("#done").click(); }
  else if (k === "ArrowRight") { e.preventDefault(); go(1); }
  else if (k === "ArrowLeft") { e.preventDefault(); go(-1); }
  else if (k === "n" || k === "N") nextUnreviewed();
  else if (k === "o" || k === "O") $("#order").click();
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
      const r = p[pg.pdf]; if (!r || !r.r) continue;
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
  for (const ln of lines.slice(2)) {
    if (!ln.trim()) continue;
    const c = ln.split("\t"); const [code, pdf, , t, n, box, , note] = c;
    if (!codes.has(code) || !TYPES[t]) throw new Error("格式不符：" + ln.slice(0, 60));
    books.add(code); rev[code] = rev[code] || { p: {} };
    const r = rev[code].p[pdf] || (pages++, (rev[code].p[pdf] = { r: 1, items: [] }));
    if (t === "ok") continue;
    const it = { t }; if (n) it.n = +n; if (box) it.b = box.split(",").map(Number); if (note) it.note = note;
    r.items.push(it);
  }
  return { rev, books, pages };
}
