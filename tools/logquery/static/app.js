/* LogQuery — клиент конструктора запросов Graylog */
"use strict";

const FIELDS = [];            // каталог полей (из /api/fields)
const OPS = ["равно","не равно","содержит","не содержит","в списке",
             "соответствует regex","существует","не существует","больше","меньше"];
let LAST = null;              // последний ответ /api/search
let COLUMNS = [];             // закреплённых колонок нет — выбирает пользователь

/* ----------------------------- утилиты ----------------------------- */
const $ = id => document.getElementById(id);
function esc(s){ return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }
// Graylog хранит время в UTC ("yyyy-MM-dd HH:mm:ss.SSS") — показываем в Екатеринбурге
const TZ = "Asia/Yekaterinburg";
const fmtTime = new Intl.DateTimeFormat("ru-RU", { timeZone: TZ, day: "2-digit", month: "2-digit",
  year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
function toMs(ts){
  const m = String(ts || "").match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?/);
  if(!m) return NaN;
  return Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${m[7] ? "." + m[7].padEnd(3,"0") : ""}Z`);
}
function localTime(ts){
  const ms = toMs(ts);
  if(isNaN(ms)) return String(ts || "");
  return fmtTime.format(ms).replace(",", "") + (String(ts).includes(".") ? "." + String(ts).split(".")[1].slice(0,3) : "");
}
function hl(s){ // подсветка токенов Lucene
  return esc(s)
    .replace(/\b(AND|OR|NOT|TO)\b/g,'<span class="tok-log">$1</span>')
    .replace(/("[^"]*"|\/[^/]*\/)/g,'<span class="tok-v">$1</span>')
    .replace(/(^|\s|\()([a-zA-Z_][\w.]*)(:)/g,'$1<span class="tok-f">$2</span><span class="tok-op">:</span>');
}
function showErr(msg){
  const b = $("errbar");
  if(!msg){ b.style.display="none"; return; }
  b.textContent = msg; b.style.display = "block";
}
async function api(path, opts){
  const r = await fetch(path, opts);
  if(r.status === 401){ location.href = "/login"; throw new Error("auth"); }
  const d = await r.json().catch(() => ({}));
  if(!r.ok) throw new Error(d.message || ("HTTP " + r.status));
  return d;
}
function setStat(html, isErr){
  $("stat").innerHTML = '<span class="dot' + (isErr ? " err" : "") + '"></span>' + html;
}

/* ----------------------------- конструктор ----------------------------- */
function fieldInput(val){
  return `<input class="field" list="fieldlist" value="${esc(val)}" placeholder="поле" oninput="renderQ()">`;
}
function opSelect(op){
  return `<select class="op" onchange="opChanged(this)">` +
    OPS.map(o => `<option ${o===op?"selected":""}>${o}</option>`).join("") + `</select>`;
}
function andorBtns(join){
  return `<div class="andor">
    <button class="${join!=="OR"?"on-a":""}" onclick="setJoin(this,'AND')">AND</button>
    <button class="${join==="OR"?"on-o":""}" onclick="setJoin(this,'OR')">OR</button></div>`;
}
function regexBadge(row){
  const op = row.querySelector(".op").value;
  const old = row.querySelector(".rxb");
  if(old) old.remove();
  if(!op.includes("regex")) return;
  const v = row.querySelector(".val").value;
  const span = document.createElement("span");
  span.className = "rxb";
  try { new RegExp(v); span.className += " regex-ok"; span.textContent = "✓ regex"; }
  catch(e){ span.className += " regex-bad"; span.textContent = "✗ " + e.message.slice(0,40); }
  row.insertBefore(span, row.querySelector(".join"));
}
function opChanged(sel){ regexBadge(sel.closest(".cond")); renderQ(); }
function condRow(c){
  c = c || {f:"", op:"содержит", v:"", join:"AND"};
  const d = document.createElement("div");
  d.className = "cond";
  d.innerHTML = `${fieldInput(c.f)}${opSelect(c.op)}
    <input class="val" value="${esc(c.v)}" placeholder="значение" oninput="regexBadge(this.closest('.cond'));renderQ()">
    <span class="join"><span class="lbl">след.</span>${andorBtns(c.join)}</span>
    <button class="del" title="удалить" onclick="this.parentElement.remove();renderQ()">🗑</button>`;
  regexBadge(d);
  return d;
}
function setJoin(btn, kind){
  btn.parentElement.querySelectorAll("button").forEach(b => b.className = "");
  btn.className = kind === "AND" ? "on-a" : "on-o";
  renderQ();
}
function addCond(){ $("builder").appendChild(condRow()); renderQ(); }
function addGroup(){
  const g = document.createElement("div");
  g.className = "group";
  g.innerHTML = `<div class="ghead"><span class="tag">ГРУППА</span>${andorBtns("AND")}
    <span class="hint">внутри группы</span>
    <button class="del" onclick="this.closest('.group').remove();renderQ()">🗑</button></div>
    <div class="indent"></div>
    <button class="btn" style="margin:4px 0 8px" onclick="addCondToGroup(this)">＋ условие в группу</button>`;
  $("builder").appendChild(g); renderQ();
}
function addCondToGroup(btn){ btn.previousElementSibling.appendChild(condRow()); renderQ(); }
function clearAll(){ $("builder").innerHTML = ""; renderQ(); }
function loadExample(){
  clearAll();
  const b = $("builder");
  b.appendChild(condRow({f:"source", op:"равно", v:"rt-tester", join:"AND"}));
  b.appendChild(condRow({f:"message", op:"содержит", v:"", join:null}));
  renderQ();
}

function luceneOp(f, op, v){
  v = (v || "").trim();
  const escq = s => s.replace(/"/g, '\\"');
  switch(op){
    case "равно":        return v ? `${f}:"${escq(v)}"` : null;
    case "не равно":     return v ? `NOT ${f}:"${escq(v)}"` : null;
    case "содержит":     return v ? `${f}:*${escq(v)}*` : null;
    case "не содержит":  return v ? `NOT ${f}:*${escq(v)}*` : null;
    case "в списке":     return v ? `${f}:(${v.split(",").map(x=>'"'+escq(x.trim())+'"').join(" OR ")})` : null;
    case "соответствует regex": return v ? `${f}:/${v}/` : null;
    case "существует":    return `_exists_:${f}`;
    case "не существует": return `NOT _exists_:${f}`;
    case "больше":       return v ? `${f}:>${v}` : null;
    case "меньше":       return v ? `${f}:<${v}` : null;
  }
  return null;
}
function joinOf(row){
  if(row.querySelector(".andor .on-o")) return "OR";
  return "AND";
}
function collectParts(container, rowsSel){
  const parts = [];
  container.querySelectorAll(rowsSel).forEach((r, i) => {
    const q = luceneOp(r.querySelector(".field").value.trim(),
                       r.querySelector(".op").value,
                       r.querySelector(".val").value);
    if(!q) return;
    if(parts.length) parts.push(joinOf(r));
    parts.push(q);
  });
  return parts;
}
function buildQuery(){
  const parts = [];
  [...$("builder").children].forEach(el => {
    if(el.classList.contains("cond")){
      const q = luceneOp(el.querySelector(".field").value.trim(),
                         el.querySelector(".op").value,
                         el.querySelector(".val").value);
      if(!q) return;
      if(parts.length) parts.push(joinOf(el));
      parts.push(q);
    } else if(el.classList.contains("group")){
      const gp = collectParts(el, ":scope > .indent .cond");
      if(gp.length){
        if(parts.length) parts.push("AND");
        parts.push("(" + gp.join(" ") + ")");
      }
    }
  });
  return parts.join(" ");
}
function renderQ(){
  const q = buildQuery();
  $("qtext").innerHTML = hl(q) || '<span class="hint">— добавьте условие (пустой запрос = все сообщения) —</span>';
}

/* ----------------------------- выполнение ----------------------------- */
function rangeChanged(){
  $("crange").classList.toggle("on", $("range").value === "custom");
}
function currentRange(){
  if($("range").value === "custom") return {custom:true};
  return {minutes: parseInt($("range").value, 10)};
}
async function runQuery(){
  const btn = $("runbtn");
  const q = buildQuery();
  const range = currentRange();
  if(range.custom){
    showErr("Произвольный интервал пока не поддержан бэкендом — выберите готовое окно.");
    return;
  }
  showErr(null);
  btn.disabled = true; btn.textContent = "⏳ Выполняю…";
  setStat("запрос к Graylog…");
  const t0 = performance.now();
  try{
    const d = await api("/api/search", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({q, minutes: range.minutes,
                            streams: $("stream").value ? [$("stream").value] : [],
                            limit: 200})
    });
    LAST = d;
    const took = Math.round(performance.now() - t0);
    setStat(`${d.total.toLocaleString("ru-RU")} событий · ответ Graylog ${d.took_ms} мс · всего ${took} мс`);
    $("fq").textContent = d.query;
    renderResults();
  }catch(e){
    setStat("ошибка запроса", true);
    showErr("Graylog не принял запрос:\n" + e.message +
            "\n\nПроверьте синтаксис Lucene: поля без пробелов, regex в /…/, фразы в кавычках.");
  }finally{
    btn.disabled = false; btn.textContent = "▶ Выполнить";
  }
}

/* ----------------------------- результаты ----------------------------- */
function msgValue(f, msg){
  if(f === "timestamp") return msg.timestamp || "";
  const v = msg.fields[f];
  if(v === undefined || v === null) return "";
  if(typeof v === "object") return JSON.stringify(v);
  return String(v);
}
function severityBadge(v){
  const s = v.toLowerCase();
  return `<span class="sev ${esc(s)}">${esc(v.toUpperCase())}</span>`;
}
function allFieldNames(){
  const names = new Set();
  (LAST?.messages || []).forEach(m => Object.keys(m.fields).forEach(k => {
    if(!k.startsWith("gl2_")) names.add(k);
  }));
  return names;
}
function renderResults(){
  renderTable();
  renderHist();
  renderFieldsPanel();
  renderAgg();
}
function renderTable(){
  const msgs = LAST?.messages || [];
  const cols = COLUMNS;
  $("rhead").innerHTML = cols.map(c => `<th>${esc(c)}</th>`).join("");
  const tb = $("tbody");
  if(!cols.length){
    $("rhead").innerHTML = "";
    tb.innerHTML = '<tr><td class="hint" style="padding:18px">Колонки не выбраны — отметьте поля галочками в правой панели</td></tr>';
    return;
  }
  if(!msgs.length){
    tb.innerHTML = '<tr><td class="hint" style="padding:18px">Сообщений не найдено — расширьте интервал или измените условия</td></tr>';
    return;
  }
  tb.innerHTML = msgs.map(m => `<tr>` + cols.map(c => {
    const v = msgValue(c, m);
    if(c === "severity" && v) return `<td>${severityBadge(v)}</td>`;
    if(c === "timestamp") return `<td class="mono" style="color:var(--dim);white-space:nowrap" title="UTC: ${esc(m.timestamp)}">${esc(localTime(v))}</td>`;
    return `<td class="msg">${esc(v)}</td>`;
  }).join("") + `</tr>`).join("");
}
function renderHist(){
  const c = $("hist"), ctx = c.getContext("2d");
  c.width = c.offsetWidth * 2; c.height = c.offsetHeight * 2;
  const W = c.width, H = c.height;
  ctx.clearRect(0,0,W,H);
  const msgs = LAST?.messages || [];
  if(!msgs.length){ $("hinfo").textContent = "нет данных"; return; }
  const ts = msgs.map(m => toMs(m.timestamp)).filter(t => !isNaN(t));
  if(!ts.length){ $("hinfo").textContent = "нет данных"; return; }
  const min = Math.min(...ts), max = Math.max(...ts);
  const span = Math.max(max - min, 60000);
  const N = Math.min(90, Math.max(20, Math.floor(msgs.length / 3)));
  const bw = W / N;
  const buckets = new Array(N).fill(0);
  ts.forEach(t => buckets[Math.min(N-1, Math.floor((t - min) / span * N))]++);
  const peak = Math.max(...buckets, 1);
  for(let i = 0; i < N; i++){
    const h = buckets[i] / peak * H * 0.82;
    ctx.fillStyle = "#2f7cf6";
    ctx.fillRect(i * bw + 1, H - h, Math.max(bw - 2, 1), h);
  }
  const f = new Intl.DateTimeFormat("ru-RU", { timeZone: TZ, hour: "2-digit", minute: "2-digit", hour12: false });
  $("hinfo").textContent = `${msgs.length} сообщ. · ${f.format(min)}–${f.format(max)} (Екб) · пик ${peak}`;
}
function histClick(ev){
  if(!LAST?.messages?.length) return;
  const c = $("hist"), r = c.getBoundingClientRect();
  const frac = (ev.clientX - r.left) / r.width;
  const ts = LAST.messages.map(m => toMs(m.timestamp)).filter(t => !isNaN(t));
  const min = Math.min(...ts), max = Math.max(...ts);
  const t = new Date(min + frac * (max - min));
  const local = new Date(t.getTime() - t.getTimezoneOffset() * 60000);
  $("cfrom").value = local.toISOString().slice(0,16);
  showErr("Клик по гистограмме подставил момент времени в поле произвольного интервала.\nПроизвольный интервал в поиске подключим следующим шагом.");
  $("range").value = "custom"; rangeChanged();
}
function renderFieldsPanel(){
  const names = [...allFieldNames()].sort();
  const filter = $("fsearch").value.trim().toLowerCase();
  const msgs = LAST?.messages || [];
  const cov = f => msgs.length ? Math.round(msgs.filter(m => m.fields[f] !== undefined).length / msgs.length * 100) : 0;
  $("colfields").innerHTML = names.filter(f => !filter || f.toLowerCase().includes(filter)).slice(0, 80)
    .map(f => {
      const on = COLUMNS.includes(f);
      return `<label class="fitem" title="${on ? "убрать колонку" : "добавить колонку"}">
        <input type="checkbox" ${on ? "checked" : ""} onchange="toggleCol('${esc(f)}',this.checked)"> ${esc(f)}
        <span class="cnt">${cov(f)}%</span></label>`;
    }).join("") || '<span class="hint">—</span>';
  $("ifields").innerHTML = '<span class="hint">галочками слева собирайте колонки таблицы</span>';
}
function toggleCol(f, on){
  if(on && !COLUMNS.includes(f)) COLUMNS.push(f);
  if(!on) COLUMNS = COLUMNS.filter(c => c !== f);
  renderTable();
  renderFieldsPanel();
}
function renderAgg(){
  const gb = $("gb");
  const msgs = LAST?.messages || [];
  $("agg-hint").textContent = `по выборке (до ${msgs.length} сообщ.)`;
  if(!gb.value){ renderTable(); return; }
  const counts = {};
  msgs.forEach(m => { const k = msgValue(gb.value, m) || "—"; counts[k] = (counts[k] || 0) + 1; });
  const rows = Object.entries(counts).sort((a,b) => b[1]-a[1]).slice(0,100);
  $("rhead").innerHTML = `<th>${esc(gb.value)}</th><th>count</th>`;
  $("tbody").innerHTML = rows.length
    ? rows.map(([k,v]) => `<tr><td class="msg">${esc(k)}</td><td class="mono">${v}</td></tr>`).join("")
    : '<tr><td class="hint" style="padding:18px">пусто</td></tr>';
}
function exportCSV(){
  if(!LAST?.messages?.length){ showErr("Нет данных для экспорта — выполните запрос."); return; }
  const cols = COLUMNS.length ? COLUMNS : [...allFieldNames()]; // не выбрано — все поля выборки
  const lines = [cols.join(";")];
  LAST.messages.forEach(m => lines.push(cols.map(c => {
    const v = msgValue(c, m).replace(/"/g, '""');
    return `"${v}"`;
  }).join(";")));
  const blob = new Blob(["\ufeff" + lines.join("\n")], {type: "text/csv;charset=utf-8"});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `logquery-${new Date().toISOString().slice(0,19).replace(/[:T]/g,"-")}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
}
function logout(){ location.href = "/logout"; }

/* ----------------------------- инициализация ----------------------------- */
async function init(){
  try{
    const me = await api("/api/whoami");
    $("userline").textContent = me.user + " · " + me.graylog;
  }catch(e){ return; }
  try{
    const s = await api("/api/streams");
    $("stream").innerHTML = '<option value="">Все потоки</option>' +
      s.streams.map(x => `<option value="${x.id}">${esc(x.title)}</option>`).join("");
  }catch(e){ showErr("Не удалось загрузить потоки: " + e.message); }
  try{
    const f = await api("/api/fields");
    FIELDS.push(...f.fields);
    $("fieldlist").innerHTML = f.fields.map(x => `<option value="${esc(x)}">`).join("");
    $("gb").innerHTML = '<option value="">—</option>' + f.fields.map(x => `<option>${esc(x)}</option>`).join("");
  }catch(e){ /* поля останутся ручным вводом */ }
  renderQ(); // пустой конструктор: первый запрос собирает сам пользователь
}
init();
