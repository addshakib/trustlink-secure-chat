"use strict";
const $ = (id) => document.getElementById(id);
const S = { state: {}, lastId: -1, hasChat: false, hasEnc: false };
const STEPS = ["Connected over TCP", "Clear-text chat", "Public keys exchanged", "Fingerprints verified (both sides)",
               "AES-256 key agreed", "Encrypted chat"];

/* ---------------------------------------------------------------- API */
async function post(path, body) {
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
                                  body: JSON.stringify(body || {}) });
    const j = await r.json();
    if (!j.ok) toast(j.error || "Error");
    return j;
  } catch (e) { toast("Backend not reachable"); return { ok: false }; }
}
function toast(msg, ok) {
  const t = document.createElement("div");
  t.className = "toast" + (ok ? " ok" : ""); t.textContent = msg;
  $("toasts").appendChild(t); setTimeout(() => t.remove(), 4500);
}
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const clock = (ts) => new Date(ts * 1000).toLocaleTimeString();
const fresh = (ev) => Date.now() / 1000 - ev.ts < 3;

/* ------------------------------------------------------------- events */
const es = new EventSource("/api/events");
es.onmessage = (e) => {
  const ev = JSON.parse(e.data);
  if (ev.id <= S.lastId) return;
  S.lastId = ev.id;
  const fn = HANDLERS[ev.type]; if (fn) fn(ev);
};
const HANDLERS = {
  state(ev) { S.state = ev.state; renderState(); },
  chat(ev) { addChat(ev); },
  wire(ev) { addWire(ev); },
  log(ev) {
    const d = document.createElement("div"); d.className = "logline " + ev.level;
    d.innerHTML = `<time>${clock(ev.ts)}</time><span>${esc(ev.text)}</span>`;
    $("logList").prepend(d);
    if (fresh(ev) && (ev.level === "error")) toast(ev.text);
  },
  verify_start(ev) {
    if ($("verifyList").querySelector("p")) $("verifyList").innerHTML = "";
    const g = document.createElement("div"); g.className = "vgroup"; g.id = "vg-" + ev.id;
    g.innerHTML = `<h3>${esc(ev.title)}</h3>`;
    $("verifyList").prepend(g); S.curGroup = g;
    if (fresh(ev)) activateTab("sec");
  },
  verify(ev) {
    const row = document.createElement("div"); row.className = "vstep " + (ev.ok ? "ok" : "bad");
    row.innerHTML = `<span class="ic">${ev.ok ? "&#10003;" : "&#10007;"}</span><span>[${ev.n}/${ev.total}] ${esc(ev.text)}</span>`;
    S.curGroup && S.curGroup.appendChild(row);
  },
  verify_result(ev) {
    const row = document.createElement("div"); row.className = "vres " + (ev.ok ? "ok" : "bad");
    row.textContent = (ev.ok ? "\u2714 " : "\u2716 ") + ev.text;
    S.curGroup && S.curGroup.appendChild(row);
    if (fresh(ev)) toast(ev.text, ev.ok);
  },
};

/* --------------------------------------------------------------- chat */
function addChat(ev) {
  const box = $("messages"); const d = document.createElement("div");
  if (ev.dir === "sys") { d.className = "sys"; d.textContent = ev.text; }
  else {
    S.hasChat = true; if (ev.encrypted) S.hasEnc = true;
    d.className = "msg " + ev.dir;
    const who = ev.dir === "out" ? "You" : (S.state.peer_name || "Peer");
    const tag = ev.encrypted
      ? `<span class="t-enc">&#128274; AES-256-GCM${ev.seq ? " &middot; seq " + ev.seq : ""}</span>`
      : `<span class="t-clr">&#128275; clear text${ev.warn ? " (unexpected!)" : ""}</span>`;
    d.innerHTML = `<div class="who">${esc(who)}</div>${esc(ev.text)}<div class="meta">${tag}<span>${clock(ev.ts)}</span></div>`;
  }
  box.appendChild(d); box.scrollTop = box.scrollHeight; renderSteps();
}

/* --------------------------------------------------------------- wire */
function addWire(ev) {
  const d = document.createElement("div");
  d.className = "wire" + (ev.clear ? " clear" : "") + (ev.encrypted ? " enc" : "");
  d.innerHTML = `<div class="wh"><span class="dir ${ev.dir}">${ev.dir === "out" ? "&#8594; SENT" : "&#8592; RECEIVED"}</span>
    <span>${esc(ev.kind)}</span><span class="muted">${clock(ev.ts)}</span></div>
    <pre>${esc(JSON.stringify(ev.frame, null, 1))}</pre><div class="note">${esc(ev.note)}</div>`;
  $("wireList").prepend(d);
}

/* -------------------------------------------------------------- state */
function renderState() {
  const s = S.state;
  if (s.connected && !S.prevConn) { S.hasChat = false; S.hasEnc = false; }
  S.prevConn = s.connected;
  $("chipProfile").textContent = s.profile; $("myFp").textContent = s.my_fp;
  $("keyNote").textContent = s.created ? "New key generated on first launch" : "Key loaded from " + s.keys_dir;
  const pill = $("connPill");
  if (s.connected) { pill.className = "pill on"; pill.textContent = "Connected \u00b7 " + s.peer_addr; }
  else if (s.listening) { pill.className = "pill wait"; pill.textContent = "Waiting for peer..."; }
  else if (s.connecting) { pill.className = "pill wait"; pill.textContent = "Connecting..."; }
  else { pill.className = "pill off"; pill.textContent = "Disconnected"; }
  $("peerLine").textContent = s.connected ? `Chatting with ${s.peer_name}` : "Not connected";
  const busy = s.connected || s.listening || s.connecting;
  $("btnConnect").classList.toggle("hidden", busy); $("btnDisconnect").classList.toggle("hidden", !busy);
  $("btnSendKey").disabled = !s.connected;
  const mutual = s.peer_fp && s.peer_verified_me;
  $("btnKeyAgree").disabled = !(s.connected && mutual);
  $("btnKeyAgree").textContent = s.session ? "Renew session key" : "Start key agreement";
  $("chkPlain").disabled = !s.session; $("chkPlain").checked = s.mode === "plain";
  $("btnTamper").disabled = !(s.connected && s.peer_fp); $("btnReplay").disabled = !s.connected;
  $("msgInput").disabled = !s.connected; $("btnSend").disabled = !s.connected;
  const enc = s.session && s.mode === "auto", b = $("chanBadge");
  b.className = "badge " + (enc ? "enc" : "clear");
  b.innerHTML = enc ? "&#128274; Encrypted &middot; AES-256-GCM" : "&#128275; Clear text";
  $("verifyModal").classList.toggle("hidden", !s.pending_fp);
  if (s.pending_fp) $("pendingFp").textContent = s.pending_fp;
  $("trustBox").innerHTML = trustBox(`You verified ${esc(s.peer_name)}`, s.peer_fp)
    + trustBox(`${esc(s.peer_name)} verified you`, s.peer_verified_me ? s.my_fp : null)
    + trustBox("Session key", s.session ? "AES-256 active" : null)
    + trustBox("Key sent by you", s.my_key_sent ? "yes" : null);
  renderSteps();
}
function trustBox(title, val) {
  return `<div class="tbox ${val ? "ok" : ""}"><b>${title}</b><span>${val ? "&#10003; " + esc(val).slice(0, 24) + (val.length > 24 ? "&hellip;" : "") : "&mdash;"}</span></div>`;
}
function renderSteps() {
  const s = S.state;
  const done = [s.connected, S.hasChat, s.my_key_sent && (s.peer_fp || s.pending_fp), s.peer_fp && s.peer_verified_me,
                s.session, s.session && S.hasEnc].map(Boolean);
  const firstOpen = done.indexOf(false);
  $("steps").innerHTML = STEPS.map((t, i) =>
    `<li class="${done[i] ? "done" : i === firstOpen ? "active" : ""}"><span class="dot">${done[i] ? "&#10003;" : i + 1}</span>${t}</li>`).join("");
}

/* ------------------------------------------------------------- inputs */
function activateTab(name) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
  document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + name));
}
document.querySelectorAll(".tab").forEach((t) => t.onclick = () => activateTab(t.dataset.tab));
function sendMsg() {
  const i = $("msgInput"), v = i.value.trim(); if (!v) return;
  i.value = ""; post("/api/send", { text: v });
}
$("btnSend").onclick = sendMsg;
$("msgInput").addEventListener("keydown", (e) => { if (e.key === "Enter") sendMsg(); });
$("btnConnect").onclick = () => { $("connectModal").classList.remove("hidden"); $("ipInput").focus(); };
$("connCancel").onclick = () => $("connectModal").classList.add("hidden");
$("connGo").onclick = async () => {
  const mode = document.querySelector("input[name=cmode]:checked").value;
  const r = await post("/api/connect", { mode, ip: $("ipInput").value, port: +$("portInput").value });
  if (r.ok) $("connectModal").classList.add("hidden");
};
$("btnDisconnect").onclick = () => post("/api/disconnect");
$("btnSendKey").onclick = () => post("/api/sendkey");
$("btnKeyAgree").onclick = () => post("/api/keyagree");
$("btnTrust").onclick = () => post("/api/trust");
$("btnReject").onclick = () => post("/api/reject");
$("chkPlain").onchange = (e) => post("/api/mode", { mode: e.target.checked ? "plain" : "auto" });
$("btnTamper").onclick = () => post("/api/demo/tamper");
$("btnReplay").onclick = () => post("/api/demo/replay");
$("btnCopyFp").onclick = () => navigator.clipboard && navigator.clipboard.writeText($("myFp").textContent).then(() => toast("Fingerprint copied", true));
