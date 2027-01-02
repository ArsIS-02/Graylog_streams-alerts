/* LogQuery — клиент конструктора запросов Graylog */
"use strict";

const FIELDS = [];            // каталог полей (из /api/fields)
// операторы — ключи; отображение через i18n (op_*), значение в запросе не зависит от языка.
// Семантика — только то, что реально поддерживает Graylog 7.x / Lucene:
// ведущий wildcard (*value) Graylog отклоняет — не используем.
const OPS = ["eq","neq","token","phrase","starts","notcontains","inlist",
             "regex","exists","notexists","gt","lt","range"];
let LAST = null;              // последний ответ /api/search
let COLUMNS = [];             // закреплённых колонок нет — выбирает пользователь
let LANG = localStorage.getItem("lq_lang") || "ru";
let THEME = localStorage.getItem("lq_theme") || "dark";

/* ----------------------------- i18n и тема ----------------------------- */
const I18N = {
  ru: {
    app_name: "LogQuery",
    r15: "Последние 15 минут", r60: "Последний час", r360: "Последние 6 часов",
    r1440: "Последние 24 часа", r10080: "Последние 7 дней",
    rcustom: "Произвольный интервал…", all_streams: "Все потоки",
    streams_loading: "Все потоки (загрузка…)",
    csv: "CSV", logout: "Выход", run: "Выполнить", run_wait: "Выполняю…",
    ready: "готов",
    builder: "Конструктор условий",
    add_cond: "Добавить условие", add_group: "Создать группу",
    clear: "Очистить всё", example: "Пример",
    builder_hint: "Поля можно вводить вручную — подсказки из каталога Graylog",
    agg: "АГРЕГАЦИЯ", group_by: "Группировка:",
    op_eq: "равно", op_neq: "не равно",
    op_token: "содержит слово", op_phrase: "содержит фразу",
    op_starts: "начинается с", op_notcontains: "не содержит слово",
    op_inlist: "в списке",
    op_regex: "соответствует regex", op_exists: "существует",
    op_notexists: "не существует", op_gt: "больше", op_lt: "меньше",
    op_range: "в диапазоне [a TO b]",
    query_title: "Запрос (Lucene)",
    run_first: "выполните запрос",
    no_data: "Нет данных — выполните запрос",
    fields: "Поля", filter_fields: "Фильтр полей…",
    fields_sel: "Поля выборки — колонки таблицы",
    q_empty: "— добавьте условие (пустой запрос = все сообщения) —",
    st_querying: "запрос к Graylog…",
    st_events: "{n} событий · ответ Graylog {g} мс · всего {t} мс",
    err_status: "ошибка запроса",
    err_graylog: "Graylog не принял запрос:\n{msg}\n\nПроверьте синтаксис Lucene: поля без пробелов, regex в /…/, фразы в кавычках.",
    err_custom: "Клик по гистограмме подставил момент времени в поле произвольного интервала.\nПроизвольный интервал в поиске подключим следующим шагом.",
    no_cols: "Колонки не выбраны — отметьте поля галочками в правой панели",
    no_msgs: "Сообщений не найдено — расширьте интервал или измените условия",
    no_data_dyn: "Нет данных — выполните запрос",
    agg_hint: "по выборке (до {n} сообщ.)",
    fields_hint: "галочками слева собирайте колонки таблицы",
    ph_field: "поле",
    ph_value: "значение",
    lbl_next: "след.",
    in_group: "внутри группы",
  },
  en: {
    app_name: "LogQuery",
    r15: "Last 15 minutes", r60: "Last hour", r360: "Last 6 hours",
    r1440: "Last 24 hours", r10080: "Last 7 days",
    rcustom: "Custom range…", all_streams: "All streams",
    streams_loading: "All streams (loading…)",
    csv: "CSV", logout: "Logout", run: "Run", run_wait: "Running…",
    ready: "ready",
    builder: "Condition builder",
    add_cond: "Add condition", add_group: "Create group",
    clear: "Clear all", example: "Example",
    builder_hint: "Type fields manually — suggestions come from the Graylog catalog",
    agg: "AGGREGATION", group_by: "Group by:",
    op_eq: "equals", op_neq: "not equals",
    op_token: "matches token", op_phrase: "contains phrase",
    op_starts: "starts with", op_notcontains: "not token",
    op_inlist: "in list",
    op_regex: "matches regex", op_exists: "exists",
    op_notexists: "not exists", op_gt: "greater", op_lt: "less",
    op_range: "in range [a TO b]",
    query_title: "Query (Lucene)",
    run_first: "run the query",
    no_data: "No data — run the query",
    fields: "Fields", filter_fields: "Filter fields…",
    fields_sel: "Sample fields — table columns",
    q_empty: "— add a condition (empty query = all messages) —",
    st_querying: "querying Graylog…",
    st_events: "{n} events · Graylog {g} ms · total {t} ms",
    err_status: "query failed",
    err_graylog: "Graylog rejected the query:\n{msg}\n\nCheck Lucene syntax: fields without spaces, regex in /…/, phrases in quotes.",
    err_custom: "Histogram click put the moment into the custom range field.\nCustom range search will be enabled in the next iteration.",
    no_cols: "No columns selected — tick fields in the right panel",
    no_msgs: "No messages found — widen the range or adjust conditions",
    no_data_dyn: "No data — run the query",
    agg_hint: "over sample (up to {n} msgs)",
    fields_hint: "use the checkboxes to build table columns",
    ph_field: "field",
    ph_value: "value",
    lbl_next: "next",
    in_group: "inside group",
  }
};
function t(k, p){
  let s = (I18N[LANG] && I18N[LANG][k]) || I18N.ru[k] || k;
  if(p) for(const key in p) s = s.replace("{" + key + "}", p[key]);
  return s;
}
function applyLang(){
  document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
  // селекты операторов в строках условий — переводим, сохраняя выбранный ключ
  document.querySelectorAll(".cond select.op").forEach(sel => {
    const cur = sel.value;
    sel.innerHTML = OPS.map(k => `<option value="${k}">${esc(t("op_" + k))}</option>`).join("");
    sel.value = cur;
  });
  renderGbBtn();
  $("langbtn").textContent = LANG === "ru" ? "EN" : "RU";
  document.documentElement.lang = LANG;
  localStorage.setItem("lq_lang", LANG);
  renderQ();
  if(LAST) renderResults(); else { renderTable(); renderFieldsPanel(); }
}
function toggleLang(){ LANG = LANG === "ru" ? "en" : "ru"; applyLang(); }
function applyTheme(){
  document.documentElement.dataset.theme = THEME;
  const bd = $("btn-theme-dark"), bl = $("btn-theme-light");
  if(bd) bd.classList.toggle("active", THEME === "dark");
  if(bl) bl.classList.toggle("active", THEME === "light");
  localStorage.setItem("lq_theme", THEME);
  if(LAST) renderHist();
}
function setTheme(theme){ THEME = theme === "light" ? "light" : "dark"; applyTheme(); }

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
  return `<span class="fldwrap"><input class="field" value="${esc(val)}" data-i18n-ph="ph_field" placeholder="поле" autocomplete="off" spellcheck="false"><div class="fldlist"></div></span>`;
}
function bindFieldDropdown(row){
  const wrap = row.querySelector(".fldwrap");
  if(!wrap) return;
  const input = wrap.querySelector("input.field");
  const list = wrap.querySelector(".fldlist");
  let open = false;
  function renderList(){
    const q = input.value.trim().toLowerCase();
    const items = FIELDS.filter(f => !q || f.toLowerCase().includes(q)).slice(0, 200);
    list.innerHTML = items.map(f =>
      `<div class="it ${f === input.value ? "on" : ""}" data-v="${esc(f)}">${esc(f)}</div>`).join("")
      || `<div class="it" style="color:var(--dim);cursor:default">—</div>`;
  }
  function show(){ renderList(); list.classList.add("open"); open = true; }
  function hide(){ list.classList.remove("open"); open = false; }
  input.addEventListener("focus", show);
  input.addEventListener("input", () => { renderQ(); open ? renderList() : show(); });
  input.addEventListener("keydown", e => {
    if(e.key === "Escape"){ hide(); input.blur(); }
  });
  list.addEventListener("mousedown", e => {
    const it = e.target.closest(".it[data-v]");
    if(!it) return;
    e.preventDefault();
    input.value = it.dataset.v;
    hide();
    renderQ();
  });
  if(!globalThis._fldDocBound){
    globalThis._fldDocBound = true;
    document.addEventListener("mousedown", e => {
      document.querySelectorAll(".fldwrap, .gbwrap").forEach(w => {
        if(!w.contains(e.target)) w.querySelector(".fldlist").classList.remove("open");
      });
    });
  }
}
function opSelect(op){
  return `<select class="op" onchange="opChanged(this)">` +
    OPS.map(k => `<option value="${k}" ${k===op?"selected":""}>${esc(t("op_" + k))}</option>`).join("") + `</select>`;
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
  if(op !== "regex") return;
  const v = row.querySelector(".val").value;
  const span = document.createElement("span");
  span.className = "rxb";
  try { new RegExp(v); span.className += " regex-ok"; span.textContent = "✓ regex"; }
  catch(e){ span.className += " regex-bad"; span.textContent = "✗ " + e.message.slice(0,40); }
  row.insertBefore(span, row.querySelector(".join"));
}
function opChanged(sel){ regexBadge(sel.closest(".cond")); renderQ(); }
function condRow(c){
  c = c || {f:"", op:"token", v:"", join:"AND"};
  const d = document.createElement("div");
  d.className = "cond";
  d.innerHTML = `${fieldInput(c.f)}${opSelect(c.op)}
    <input class="val" value="${esc(c.v)}" data-i18n-ph="ph_value" placeholder="значение" oninput="regexBadge(this.closest('.cond'));renderQ()">
    <span class="join"><span class="lbl" data-i18n="lbl_next">след.</span>${andorBtns(c.join)}</span>
    <button class="del" title="удалить" onclick="this.parentElement.remove();renderQ()">🗑</button>`;
  regexBadge(d);
  bindFieldDropdown(d);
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
    <span class="hint" data-i18n="in_group">внутри группы</span>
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
  b.appendChild(condRow({f:"source", op:"eq", v:"rt-tester", join:"AND"}));
  b.appendChild(condRow({f:"message", op:"token", v:"", join:null}));
  renderQ();
}

function luceneOp(f, op, v){
  v = (v || "").trim();
  const escq = s => s.replace(/"/g, '\\"');
  switch(op){
    case "eq":        return v ? `${f}:"${escq(v)}"` : null;
    case "neq":       return v ? `NOT ${f}:"${escq(v)}"` : null;
    case "token":     return v ? `${f}:${escq(v)}` : null;
    case "phrase":    return v ? `${f}:"${escq(v)}"` : null;
    case "starts":    return v ? `${f}:${escq(v)}*` : null;
    case "notcontains": return v ? `NOT ${f}:${escq(v)}` : null;
    case "inlist":    return v ? `${f}:(${v.split(",").map(x=>'"'+escq(x.trim())+'"').join(" OR ")})` : null;
    case "regex":     return v ? `${f}:/${v}/` : null;
    case "exists":    return `_exists_:${f}`;
    case "notexists": return `NOT _exists_:${f}`;
    case "gt":        return v ? `${f}:>${v}` : null;
    case "lt":        return v ? `${f}:<${v}` : null;
    case "range":     return v ? `${f}:[${v}]` : null;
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
  $("qtext").innerHTML = hl(q) || '<span class="hint">' + esc(t("q_empty")) + '</span>';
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
  btn.disabled = true; btn.innerHTML = "⏳ " + esc(t("run_wait"));
  setStat(t("st_querying"));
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
    setStat(t("st_events", {n: d.total.toLocaleString(LANG === "ru" ? "ru-RU" : "en-US"), g: d.took_ms, t: took}));
    $("fq").textContent = d.query;
    renderResults();
  }catch(e){
    setStat(t("err_status"), true);
    showErr(t("err_graylog", {msg: e.message}));
  }finally{
    btn.disabled = false; btn.innerHTML = "▶ " + esc(t("run"));
  }
}

/* ----------------------------- группировка (несколько полей) ----------------------------- */
let GB = [];  // выбранные поля группировки
function renderGbBtn(){
  const b = $("gbbtn");
  if(!b) return;
  b.textContent = GB.length ? GB.join(", ") : "—";
}
function toggleGbList(){
  const list = $("gblist");
  const open = list.classList.toggle("open");
  if(open) renderGbList();
}
function renderGbList(){
  const list = $("gblist");
  list.innerHTML = FIELDS.map(f =>
    `<div class="it"><label style="display:flex;align-items:center;cursor:pointer">
       <input type="checkbox" ${GB.includes(f) ? "checked" : ""} onchange="toggleGbField('${esc(f)}',this.checked)"> ${esc(f)}
     </label></div>`).join("");
}
function toggleGbField(f, on){
  if(on && !GB.includes(f)) GB.push(f);
  if(!on) GB = GB.filter(x => x !== f);
  renderGbBtn();
  renderAgg();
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
    tb.innerHTML = '<tr><td class="hint" style="padding:18px">' + esc(t("no_cols")) + '</td></tr>';
    return;
  }
  if(!msgs.length){
    tb.innerHTML = '<tr><td class="hint" style="padding:18px">' + esc(t("no_msgs")) + '</td></tr>';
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
  showErr(t("err_custom"));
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
  $("ifields").innerHTML = '<span class="hint">' + esc(t("fields_hint")) + '</span>';
}
function toggleCol(f, on){
  if(on && !COLUMNS.includes(f)) COLUMNS.push(f);
  if(!on) COLUMNS = COLUMNS.filter(c => c !== f);
  renderTable();
  renderFieldsPanel();
}
function renderAgg(){
  const msgs = LAST?.messages || [];
  $("agg-hint").textContent = t("agg_hint", {n: msgs.length});
  if(!GB.length){ renderTable(); return; }
  const counts = {};
  msgs.forEach(m => {
    const k = GB.map(f => msgValue(f, m) || "—").join(" | ") || "—";
    counts[k] = (counts[k] || 0) + 1;
  });
  const rows = Object.entries(counts).sort((a,b) => b[1]-a[1]).slice(0,100);
  $("rhead").innerHTML = GB.map(f => `<th>${esc(f)}</th>`).join("") + `<th>count</th>`;
  $("tbody").innerHTML = rows.length
    ? rows.map(([k,v]) => `<tr>${k.split(" | ").map(c => `<td class="msg">${esc(c)}</td>`).join("")}<td class="mono">${v}</td></tr>`).join("")
    : '<tr><td class="hint" style="padding:18px">—</td></tr>';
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
  applyTheme();
  try{
    const me = await api("/api/whoami");
    $("userline").textContent = me.user + " · " + me.graylog;
  }catch(e){ return; }
  try{
    const s = await api("/api/streams");
    $("stream").innerHTML = '<option value="">' + esc(t("all_streams")) + '</option>' +
      s.streams.map(x => `<option value="${x.id}">${esc(x.title)}</option>`).join("");
  }catch(e){ showErr("Не удалось загрузить потоки: " + e.message); }
  try{
    const f = await api("/api/fields");
    FIELDS.push(...f.fields);
    $("gbbtn").textContent = "—";
  }catch(e){ /* поля останутся ручным вводом */ }
  applyLang(); // язык + первичная отрисовка (конструктор стартует пустым)
}
init();
