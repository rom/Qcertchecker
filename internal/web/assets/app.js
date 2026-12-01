// qcertchecker web UI. Plain DOM, no dependencies.
//
// Security note: every server-provided string (banners, certificate subjects,
// SANs, comments, log lines …) is attacker-influenced. All of it is inserted
// via textContent / createTextNode through the el() helper below; innerHTML is
// never used with dynamic data.
"use strict";

(function () {
  // ---------------------------------------------------------------- helpers
  const $ = (id) => document.getElementById(id);

  // el(tag, props, ...children): props may contain class, title, text, attrs
  // (object), on (object of event handlers), plus a few direct DOM props.
  // String/number children become text nodes; null/false are skipped;
  // arrays are flattened.
  function el(tag, props, ...children) {
    const n = document.createElement(tag);
    if (props) {
      for (const k of Object.keys(props)) {
        const v = props[k];
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") n.className = v;
        else if (k === "text") n.textContent = String(v);
        else if (k === "title") n.title = String(v);
        else if (k === "attrs") for (const a of Object.keys(v)) { if (v[a] !== undefined && v[a] !== null) n.setAttribute(a, String(v[a])); }
        else if (k === "on") for (const ev of Object.keys(v)) n.addEventListener(ev, v[ev]);
        else if (k === "dataset") for (const d of Object.keys(v)) n.dataset[d] = String(v[d]);
        else n[k] = v;
      }
    }
    appendKids(n, children);
    return n;
  }
  function appendKids(n, kids) {
    for (const c of kids) {
      if (c === null || c === undefined || c === false) continue;
      if (Array.isArray(c)) appendKids(n, c);
      else if (c instanceof Node) n.appendChild(c);
      else n.appendChild(document.createTextNode(String(c)));
    }
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function show(n, on) { n.classList.toggle("hidden", !on); }
  // say(node, id, params) sets a translated status text that is re-translated
  // when the language changes (sayAll). id may also be a function → string.
  const SAID = new Set();
  function say(node, id, params) {
    if (!node) return;
    if (!id) { node._say = null; node.textContent = ""; SAID.delete(node); return; }
    node._say = { id, params };
    SAID.add(node);
    node.textContent = typeof id === "function" ? id() : _t(id, params);
  }
  function sayAll() { for (const n of SAID) if (n._say) n.textContent = typeof n._say.id === "function" ? n._say.id() : _t(n._say.id, n._say.params); }
  const isArr = (a) => Array.isArray(a) && a.length > 0;
  const has = (v) => v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0);

  function store(key, val) { try { localStorage.setItem("qcc." + key, val); } catch (e) { /* ignore */ } }
  function load(key) { try { return localStorage.getItem("qcc." + key); } catch (e) { return null; } }

  // ------------------------------------------------------------------ i18n
  // Catalogs live in i18n.js (window.QCC_I18N). Message ids are the English
  // source texts (gettext style): _t("Cipher suites") looks the id up in the
  // active catalog and falls back to the id itself, so English needs no
  // entries except the "ref.*" Reference sections and "enum.*" overrides.
  //   _t(id, {n: 3})         translate + substitute {name} placeholders
  //   _n(one, other, n, p)   plural: picks one/other with Intl.PluralRules
  //   _v(kind, value)        label for a machine value sent by the server
  //                          (severity, strength, status …); sorting keeps
  //                          using the raw value
  //   N_(id)                 marks an id for extraction without translating
  //                          (constant tables are translated where used)
  const CATALOGS = window.QCC_I18N || { en: { name: "English", locale: "en-GB", msgs: {} } };
  let LANG = "en";
  const MISSING = new Set(); // ids missing in the active non-English catalog (debug aid)
  function msgs() { return (CATALOGS[LANG] && CATALOGS[LANG].msgs) || {}; }
  function fill(str, params) {
    if (!params) return str;
    return str.replace(/\{(\w+)\}/g, (m, k) => (params[k] !== undefined && params[k] !== null ? String(params[k]) : m));
  }
  function _t(id, params) {
    const c = msgs();
    let str = c[id];
    if (str === undefined) {
      if (LANG !== "en" && /[a-z]{2}/.test(id)) MISSING.add(id);
      str = (CATALOGS.en && CATALOGS.en.msgs && CATALOGS.en.msgs[id]) || id;
    }
    return fill(str, params);
  }
  const N_ = (id) => id;
  function locale() { return (CATALOGS[LANG] && CATALOGS[LANG].locale) || "en-GB"; }
  function _n(one, other, n, params) {
    let cat = "other";
    try { cat = new Intl.PluralRules(locale()).select(n); } catch (e) { cat = n === 1 ? "one" : "other"; }
    return _t(cat === "one" ? one : other, Object.assign({ n: fmtNum(n) }, params || {}));
  }
  function _v(kind, v) {
    if (v === undefined || v === null || v === "") return v;
    const k = "enum." + kind + "." + v;
    const c = msgs();
    if (c[k] !== undefined) return c[k];
    const en = CATALOGS.en && CATALOGS.en.msgs ? CATALOGS.en.msgs[k] : undefined;
    if (LANG !== "en" && /[a-z]{2}/.test(String(v))) MISSING.add(k);
    return en !== undefined ? en : String(v);
  }
  function fmtNum(n) {
    if (typeof n !== "number") return String(n);
    try { return new Intl.NumberFormat(locale()).format(n); } catch (e) { return String(n); }
  }

  async function api(path, opts) {
    let res;
    try {
      res = await fetch(path, opts);
    } catch (e) {
      throw new Error(_t("network error: {msg}", { msg: e.message }));
    }
    let data = null;
    const txt = await res.text();
    try { data = txt ? JSON.parse(txt) : null; } catch (e) { data = null; }
    if (!res.ok || (data && typeof data === "object" && !Array.isArray(data) && data.error)) {
      const msg = (data && data.error) || (txt && txt.length < 300 ? txt.trim() : "") || ("HTTP " + res.status);
      throw new Error(msg);
    }
    return data;
  }

  function fmtSize(n) {
    if (typeof n !== "number") return "";
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KiB";
    return (n / 1048576).toFixed(1) + " MiB";
  }
  // Dates of certificates etc. are shown in UTC, formatted for the locale.
  function fmtDate(s, dayOnly) {
    if (!s) return "";
    const d = new Date(s);
    if (isNaN(d.getTime()) || d.getFullYear() < 1971) return "";
    const o = { year: "numeric", month: "2-digit", day: "2-digit", timeZone: "UTC" };
    if (!dayOnly) { o.hour = "2-digit"; o.minute = "2-digit"; o.hourCycle = "h23"; }
    try { return new Intl.DateTimeFormat(locale(), o).format(d) + (dayOnly ? "" : " UTC"); } catch (e) {
      return d.toISOString().replace("T", " ").replace(/:\d\d(\.\d+)?Z$/, " UTC");
    }
  }
  function fmtLocal(s) {
    const d = new Date(s);
    if (isNaN(d.getTime())) return String(s || "");
    try { return d.toLocaleString(locale()); } catch (e) { return d.toLocaleString(); }
  }

  async function copyText(text, btn) {
    let ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (e) { ok = false; }
    if (!ok) {
      const ta = el("textarea", { value: text, attrs: { readonly: "" } });
      ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      ta.remove();
    }
    if (btn) {
      const old = btn.textContent;
      btn.textContent = ok ? _t("copied") : _t("failed");
      btn.classList.toggle("done", ok);
      setTimeout(() => { btn.textContent = old; btn.classList.remove("done"); }, 1200);
    }
  }
  function copyBtn(text, label) {
    return el("button", {
      type: "button", class: "copy-btn", text: _t("copy"), title: _t("Copy {what} to clipboard", { what: label || "" }),
      attrs: { "aria-label": _t("Copy {what}", { what: label || _t("value") }) },
      on: { click: (e) => { e.preventDefault(); e.stopPropagation(); copyText(text, e.currentTarget); } },
    });
  }

  // ------------------------------------------------------------- vocabulary
  const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1, ok: 0 };
  const sevRank = (s) => (s in SEV_RANK ? SEV_RANK[s] : 1);
  function worstOf(findings) {
    let w = null;
    for (const f of findings || []) if (w === null || sevRank(f.severity) > sevRank(w)) w = f.severity || "info";
    return w;
  }
  function sevPill(s) {
    const v = SEV_RANK[s] !== undefined ? s : "info";
    return el("span", { class: "sev sev-" + v, text: _v("sev", s || "info") });
  }
  function strPill(s) {
    const v = ["strong", "acceptable", "weak", "insecure"].includes(s) ? s : "unknown";
    const tips = {
      strong: N_("Modern and recommended"), acceptable: N_("Safe but not best practice"),
      weak: N_("Deprecated, disable when possible"), insecure: N_("Broken, disable now"), unknown: N_("Not rated"),
    };
    return el("span", { class: "str str-" + v, text: _v("str", s || "unknown"), title: _t(tips[v]) });
  }
  const Q_TIPS = {
    "post-quantum": N_("Pure post-quantum algorithm (ML-KEM, ML-DSA, SLH-DSA …)"),
    "pq-hybrid": N_("Classical + post-quantum combination; safe if either part holds"),
    "quantum-vulnerable": N_("Classical public-key crypto, broken by Shor's algorithm"),
  };
  function qPill(q, emptyText) {
    if (!q) return emptyText === undefined ? null : el("span", { class: "qpill q-na", text: emptyText, title: _t("Not applicable / unknown") });
    const cls = Q_TIPS[q] ? "q-" + q : "q-na";
    return el("span", { class: "qpill " + cls, text: _v("q", q), title: Q_TIPS[q] ? _t(Q_TIPS[q]) : "" });
  }
  const GRADE_TIPS = { T: N_("Certificate chain is not trusted"), M: N_("Certificate name does not match the host") };
  function gradeBadge(g, ifTrusted, small) {
    const sz = small ? " grade-sm" : "";
    if (!g) return el("span", { class: "grade grade-none" + sz, text: "–", title: _t("No grade") });
    const key = g.replace("+", "plus").replace("-", "minus").replace(/[^A-Za-z]/g, "");
    let tip = _t("Grade {g}", { g }) + (GRADE_TIPS[g] ? " — " + _t(GRADE_TIPS[g]) : "");
    if (ifTrusted) tip += "; " + (g === "M" ? _t("would be {g} if the name matched", { g: ifTrusted }) : _t("would be {g} if trusted", { g: ifTrusted }));
    return el("span", { class: "grade grade-" + key + sz, text: g, title: tip, attrs: { "aria-label": tip } });
  }
  // gradeBlock: badge plus the "A if trusted" hint for T / M grades.
  function gradeBlock(g, ifTrusted, small) {
    if (!ifTrusted) return gradeBadge(g, null, small);
    return el("span", { class: "grade-wrap" + (small ? " gw-sm" : "") }, gradeBadge(g, ifTrusted, small),
      el("span", { class: "grade-if", text: g === "M" ? _t("{g} if name ok", { g: ifTrusted }) : _t("{g} if trusted", { g: ifTrusted }), attrs: { "aria-hidden": "true" } }));
  }
  function tlsPill(v) {
    if (!v) return null;
    const r = tlsRank(v);
    const cls = r === null ? "proto-unknown" : r <= 1 ? "proto-bad" : r <= 3 ? "proto-warn" : "proto-good";
    return el("span", { class: "proto " + cls, text: v, title: _t("Newest accepted protocol version: {v}", { v }) });
  }
  // expiryState: "bad" | "warn" | "ok" | null for a days-left value and the
  // findings that came with it (an "expiry" finding of medium/high = warn).
  function expiryState(days, findings) {
    if (typeof days !== "number") return null;
    if (days < 0) return "bad";
    let w = -1;
    for (const f of findings || []) if (f.category === "expiry") w = Math.max(w, sevRank(f.severity));
    if (w >= 5) return "bad";
    if (w >= 3) return "warn";
    return "ok";
  }
  function daysShort(days, state) {
    if (typeof days !== "number") return null;
    const txt = days < 0 ? _t("expired {n} d ago", { n: fmtNum(-days) }) : _t("{n} d", { n: fmtNum(days) });
    return el("span", { class: "days-" + (state || "ok"), text: txt });
  }
  function boolCell(label, v, opts) {
    // opts.good: which value is good (true/false); null = neutral
    opts = opts || {};
    let txt = "—", cls = "v-unk";
    if (v === true || v === false) {
      txt = v ? _t("yes") : _t("no");
      if (opts.good === undefined || opts.good === null) cls = "";
      else cls = v === opts.good ? "v-good" : (opts.bad === "warn" ? "v-warn" : "v-bad");
    }
    return el("div", { class: "kv-cell", title: opts.tip || "" },
      el("span", { class: "k", text: label }), el("span", { class: "v " + cls, text: txt }));
  }
  function textCell(label, v, cls, tip) {
    return el("div", { class: "kv-cell", title: tip || "" },
      el("span", { class: "k", text: label }), el("span", { class: "v " + (has(v) ? (cls || "") : "v-unk"), text: has(v) ? v : "—" }));
  }
  function chips(list, mono) {
    return el("div", { class: "chips" }, (list || []).map((x) => el("span", { class: "chip", text: x })));
  }
  // ------------------------------------------------------- sortable tables
  // Sort state per table key, kept in memory so it survives the periodic
  // re-render while a scan is running (and switching between results).
  const SORT = new Map();
  const STR_RANK = { insecure: 3, weak: 2, acceptable: 1, strong: 0 };
  const GRADE_LIST = ["A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"];
  // higher = worse, so "descending" lists the worst grades first
  const GRADE_RANK = { "A+": 0, A: 1, "A-": 2, B: 3, C: 4, D: 5, E: 6, F: 7, T: 8, M: 8 };
  const VULN_RANK = { vulnerable: 3, inconclusive: 2, "not tested": 1, "not vulnerable": 0 };
  const Q_RANK = { "post-quantum": 2, "pq-hybrid": 1, "quantum-vulnerable": 0 };
  const TLS_VERSIONS = ["SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"];
  // tlsRank: SSLv2 0, SSLv3 1, TLS 1.0 2 … TLS 1.3 5; null when unknown.
  function tlsRank(v) {
    const s = String(v || "");
    let m = /SSL\s*v?([23])/i.exec(s);
    if (m) return Number(m[1]) - 2;
    m = /TLS\s*v?1(?:\.([0-3]))?/i.exec(s);
    if (m) return 2 + Number(m[1] || 0);
    return null;
  }
  // Types whose first click sorts descending (worst / newest / best first).
  const DESC_FIRST = new Set(["sev", "str", "grade", "vuln", "q", "tls", "bool"]);
  function sortKey(type, v) {
    if (v === undefined || v === null || v === "") return null;
    switch (type) {
      case "num": { const n = typeof v === "number" ? v : parseFloat(v); return isNaN(n) ? null : n; }
      case "sev": return v in SEV_RANK ? SEV_RANK[v] : 1;
      case "str": return v in STR_RANK ? STR_RANK[v] : null;
      case "grade": return v in GRADE_RANK ? GRADE_RANK[v] : null;
      case "vuln": return v in VULN_RANK ? VULN_RANK[v] : null;
      case "q": return v in Q_RANK ? Q_RANK[v] : null;
      case "tls": return tlsRank(v);
      case "date": { const t = Date.parse(v); return isNaN(t) ? null : t; }
      case "bool": return v ? 1 : 0;
      default: return String(v).toLowerCase();
    }
  }
  // dataTable renders a table whose column headers are sort buttons.
  //   o.key      sort-state key (stable across re-renders)
  //   o.cols     [{h: label, title, type: num|sev|str|grade|vuln|q|tls|date|bool|text, get(row, i),
  //               first: "asc"|"desc" (direction of the first click, default by type)}]
  //              a column without get is not sortable
  //   o.rows     data rows; o.row(d, i) builds the <tr>
  //   o.groupBy  optional: rows are grouped (first-appearance order) and
  //              sorted within each group; o.groupRow(groupKey, rows) builds
  //              the group header row.
  // Empty values always sort last; ties keep the original order.
  function dataTable(o) {
    const cols = o.cols;
    const items = (o.rows || []).map((d, i) => ({ d, i, k: cols.map((c) => (c.get ? sortKey(c.type, c.get(d, i)) : null)) }));
    const tbody = el("tbody");
    const ths = [];
    const state = () => SORT.get(o.key) || null;
    function order(list) {
      const s = state();
      if (!s || !cols[s.col] || !cols[s.col].get) return list;
      const mul = s.dir === "desc" ? -1 : 1;
      return list.slice().sort((a, b) => {
        const x = a.k[s.col], y = b.k[s.col];
        if (x === null || y === null) return x === y ? a.i - b.i : (x === null ? 1 : -1);
        const r = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
        return r ? r * mul : a.i - b.i;
      });
    }
    function paint() {
      const s = state();
      cols.forEach((c, ci) => {
        if (!c.get) return;
        const th = ths[ci];
        const on = !!s && s.col === ci;
        th.setAttribute("aria-sort", on ? (s.dir === "asc" ? "ascending" : "descending") : "none");
        th.classList.toggle("sorted", on);
        th.querySelector(".sort-ind").textContent = on ? (s.dir === "asc" ? "▲" : "▼") : "↕";
      });
      clear(tbody);
      if (o.groupBy) {
        const groups = new Map();
        for (const it of items) {
          const g = o.groupBy(it.d);
          if (!groups.has(g)) groups.set(g, []);
          groups.get(g).push(it);
        }
        for (const [g, list] of groups) {
          if (o.groupRow) appendKids(tbody, [o.groupRow(g, list.map((x) => x.d))]);
          for (const it of order(list)) tbody.appendChild(o.row(it.d, it.i));
        }
      } else {
        for (const it of order(items)) tbody.appendChild(o.row(it.d, it.i));
      }
    }
    cols.forEach((c, ci) => {
      if (!c.get) { ths.push(el("th", { text: c.h, title: c.title || null })); return; }
      const btn = el("button", {
        type: "button", class: "sort-btn", title: (c.title ? c.title + " · " : "") + _t("Sort by {col}", { col: c.h }),
        on: {
          click: () => {
            const s = state();
            const dir = s && s.col === ci ? (s.dir === "asc" ? "desc" : "asc") : (c.first || (DESC_FIRST.has(c.type) ? "desc" : "asc"));
            SORT.set(o.key, { col: ci, dir });
            paint();
          },
        },
      }, c.h, el("span", { class: "sort-ind", attrs: { "aria-hidden": "true" } }));
      ths.push(el("th", { class: "sortable" }, btn));
    });
    paint();
    return el("div", { class: "tbl-wrap" + (o.wrapClass ? " " + o.wrapClass : "") },
      el("table", { class: "tbl" + (o.cls ? " " + o.cls : "") }, el("thead", null, el("tr", null, ths)), tbody));
  }
  function td(content, cls, title) {
    return el("td", { class: cls || null, title: title || null }, content === undefined || content === null || content === "" ? "" : content);
  }
  // kv builder: only adds rows whose value is present.
  function kvList() {
    const dl = el("dl", { class: "kv" });
    dl.add = function (label, value, ddClass, tip) {
      if (value === undefined || value === null || value === "" || value === false) return dl;
      if (Array.isArray(value) && value.length === 0) return dl;
      dl.appendChild(el("dt", { text: label, title: tip || null }));
      dl.appendChild(el("dd", { class: ddClass || null }, value));
      return dl;
    };
    return dl;
  }
  function sub(title, count, ...body) {
    return el("div", { class: "sub" },
      el("h4", null, title, count !== null && count !== undefined ? el("span", { class: "cnt", text: "(" + count + ")" }) : null),
      body);
  }
  function subCollapsible(title, count, open, ...body) {
    const d = el("details", { class: "sub" },
      el("summary", null, title, count !== null && count !== undefined ? el("span", { class: "cnt", text: "(" + count + ")" }) : null),
      body);
    d.open = !!open;
    return d;
  }

  // --------------------------------------------------------------- findings
  function findingsTable(findings, key) {
    const list = (findings || []).slice().sort((a, b) =>
      sevRank(b.severity) - sevRank(a.severity) ||
      String(a.category || "").localeCompare(String(b.category || "")) ||
      String(a.title || "").localeCompare(String(b.title || "")));
    return dataTable({
      key: key + ":findings", rows: list,
      cols: [
        { h: _t("Severity"), type: "sev", get: (f) => f.severity || "info" },
        { h: _t("Category"), get: (f) => f.category },
        { h: _t("Finding"), get: (f) => f.title },
        { h: _t("Detail"), get: (f) => f.detail },
      ],
      row: (f) => el("tr", null,
        td(sevPill(f.severity), "nowrap"),
        td(_v("cat", f.category) || "", "dim nowrap"),
        td(f.title || ""),
        td(f.detail || "", "dim")),
    });
  }
  function sevCounts(findings) {
    const c = {};
    for (const f of findings || []) c[f.severity || "info"] = (c[f.severity || "info"] || 0) + 1;
    return c;
  }
  function sevCountPills(findings) {
    const c = sevCounts(findings);
    const out = [];
    for (const s of ["critical", "high", "medium", "low"]) if (c[s]) out.push(el("span", { class: "sev sev-" + s, text: fmtNum(c[s]) + " " + _v("sev", s), title: _n("{n} {sev} finding", "{n} {sev} findings", c[s], { sev: _v("sev", s) }) }));
    return out;
  }

  // ---------------------------------------------------------------- quantum
  function quantumBox(q) {
    if (!q) return null;
    const goodKex = q.keyExchange === "post-quantum" || q.keyExchange === "pq-hybrid";
    return el("div", { class: "qbox " + (goodKex ? "q-good" : "q-bad") },
      el("h4", null, "⚛ " + _t("Quantum readiness")),
      el("div", { class: "qbox-row" },
        el("span", null, el("span", { class: "lbl", text: _t("Key exchange"), title: _t("Protection of session keys against harvest-now-decrypt-later") }), qPill(q.keyExchange, _t("unknown"))),
        el("span", null, el("span", { class: "lbl", text: _t("Authentication"), title: _t("Certificates / host keys") }), qPill(q.authentication, _t("unknown")))),
      q.verdict ? el("p", { class: "verdict", text: q.verdict }) : null,
      isArr(q.pqAlgorithms) ? el("div", { class: "algs" }, el("span", { class: "lbl", text: _t("PQ algorithms: ") }), chips(q.pqAlgorithms)) : null);
  }

  // -------------------------------------------------------------------- TLS
  function protoClass(p) {
    const n = String(p.name || "");
    if (p.error && !p.supported) return "proto-unknown";
    const legacy = /SSL/i.test(n) ? "bad" : /1\.[01]\b|1\.0|1\.1/.test(n) ? "warn" : "good";
    if (!p.supported) return legacy === "good" ? "proto-good-off" : "proto-off";
    return "proto-" + legacy;
  }
  function protocolRow(protocols) {
    return el("div", { class: "pill-row" }, (protocols || []).map((p) => {
      const state = p.error && !p.supported ? _t("unknown: {err}", { err: p.error }) : p.supported ? _t("supported") : _t("not supported");
      return el("span", { class: "proto " + protoClass(p), text: p.name, title: p.name + " — " + state });
    }));
  }
  function cipherTable(suites, order, key) {
    suites = suites || [];
    // position within its protocol group = server preference position
    const pos = new Map(), seen = {};
    for (const c of suites) { const p = c.protocol || "?"; seen[p] = (seen[p] || 0) + 1; pos.set(c, seen[p]); }
    const so = (c) => (order ? order[c.protocol || "?"] : undefined);
    return dataTable({
      key: key + ":ciphers", rows: suites, groupBy: (c) => c.protocol || "?",
      groupRow: (proto, list) => {
        const o = order ? order[proto] : undefined;
        return el("tr", { class: "grp" }, el("td", { attrs: { colspan: 10 } },
          proto, " ", el("span", { class: "ord", text: _n("{n} suite", "{n} suites", list.length) }),
          o === true ? el("span", { class: "ord", text: _t("· server order enforced"), title: _t("The server picks the suite from its own preference list (# = server preference)") }) :
          o === false ? el("span", { class: "ord", text: _t("· client order"), title: _t("The server follows the client's preference") }) : null));
      },
      cols: [
        { h: "#", title: _t("Position in server preference order"), type: "num", get: (c) => (so(c) === true ? pos.get(c) : null) },
        { h: _t("Cipher suite"), get: (c) => c.name },
        { h: _t("Kex"), get: (c) => c.keyExchange },
        { h: _t("Auth"), get: (c) => c.auth },
        { h: _t("Cipher"), get: (c) => c.cipher },
        { h: _t("Bits"), type: "num", get: (c) => c.bits },
        { h: "MAC", get: (c) => c.mac || (c.aead ? "AEAD" : "") },
        { h: "PFS", type: "bool", title: _t("Forward secrecy"), get: (c) => !!c.pfs },
        { h: _t("Strength"), type: "str", get: (c) => c.strength },
        { h: _t("Note / kex detail"), get: (c) => [c.note, c.kexDetail].filter(Boolean).join(" · ") },
      ],
      row: (c) => el("tr", null,
        td(so(c) === true ? String(pos.get(c)) : "", "num dim"),
        td(c.name, "mono", c.id !== undefined ? "0x" + Number(c.id).toString(16).padStart(4, "0") : null),
        td(c.keyExchange || ""),
        td(c.auth || ""),
        td(c.cipher || ""),
        td(c.bits ? String(c.bits) : "", "num"),
        td(c.mac || (c.aead ? "AEAD" : ""), "nowrap"),
        td(c.pfs ? el("span", { class: "yes", text: "✓", title: _t("Forward secrecy") }) : el("span", { class: "no", text: "✗", title: _t("No forward secrecy") })),
        td(strPill(c.strength)),
        td([c.note || "", c.note && c.kexDetail ? " · " : "", c.kexDetail ? el("span", { class: "mono", text: c.kexDetail }) : null], "dim")),
    });
  }
  function groupsTable(groups, negotiated, key) {
    return dataTable({
      key: key + ":groups", rows: groups || [],
      cols: [
        { h: _t("Group"), get: (g) => g.name },
        { h: _t("Protocol"), type: "tls", get: (g) => g.protocol },
        { h: _t("Quantum"), type: "q", get: (g) => g.quantum },
        { h: _t("Bits"), type: "num", get: (g) => g.bits },
        { h: _t("Strength"), type: "str", get: (g) => g.strength },
      ],
      row: (g) => el("tr", null,
        td([el("span", { class: "mono", text: g.name }), g.name && g.name === negotiated ? el("span", { class: "ord", text: _t("· negotiated"), title: _t("Chosen for a modern client") }) : null]),
        td(g.protocol || "", "dim nowrap"),
        td(qPill(g.quantum, "—")),
        td(g.bits ? String(g.bits) : "", "num"),
        td(strPill(g.strength))),
    });
  }

  // -------------------------------------------------------- vulnerabilities
  const VULN_CLS = { vulnerable: "vs-bad", "not vulnerable": "vs-ok", inconclusive: "vs-warn", "not tested": "vs-na" };
  const VULN_TIPS = {
    vulnerable: N_("The server is affected"), "not vulnerable": N_("Checked: not affected"),
    inconclusive: N_("The check could not reach a verdict"), "not tested": N_("Not checked (e.g. intrusive probes skipped)"),
  };
  function vulnPill(st) {
    return el("span", { class: "vstat " + (VULN_CLS[st] || "vs-na"), text: _v("vuln", st || "unknown"), title: VULN_TIPS[st] ? _t(VULN_TIPS[st]) : "" });
  }
  const vulnCount = (s) => (s.tls && s.tls.vulnerabilities ? s.tls.vulnerabilities.filter((v) => v.status === "vulnerable").length : 0);
  function vulnTable(vulns, key) {
    const list = (vulns || []).slice().sort((a, b) =>
      (VULN_RANK[b.status] || 0) - (VULN_RANK[a.status] || 0) || sevRank(b.severity) - sevRank(a.severity));
    return dataTable({
      key: key + ":vulns", rows: list,
      cols: [
        { h: _t("Vulnerability"), get: (v) => v.name || v.id },
        { h: "CVE", get: (v) => v.cve },
        { h: _t("Status"), type: "vuln", get: (v) => v.status },
        { h: _t("Severity"), type: "sev", title: _t("Severity if vulnerable"), get: (v) => v.severity },
        { h: _t("Check"), title: _t("active = probed on the wire; derived = concluded from the scan data"), get: (v) => (v.active ? "active" : "derived") },
        { h: _t("Detail"), get: (v) => v.detail },
      ],
      row: (v) => el("tr", { class: v.status === "vulnerable" ? "row-bad" : null },
        td(v.name || v.id || "", "nowrap", v.id || null),
        td(v.cve || "", "mono nowrap"),
        td(vulnPill(v.status), "nowrap"),
        td(el("span", { class: v.status === "vulnerable" ? null : "muted" }, sevPill(v.severity)), "nowrap"),
        td(el("span", {
          class: "tag " + (v.active ? "tag-active" : "tag-derived"), text: v.active ? _v("check", "active") : _v("check", "derived"),
          title: v.active ? _t("Actively probed on the wire") : _t("Derived from the protocol / cipher scan data"),
        })),
        td(v.detail || "", "dim")),
    });
  }

  // ----------------------------------------------------- client simulation
  function simTable(sims, key) {
    return dataTable({
      key: key + ":sims", rows: sims || [],
      cols: [
        { h: _t("Client"), get: (x) => x.client },
        { h: _t("Protocol"), type: "tls", get: (x) => x.protocol },
        { h: _t("Cipher"), get: (x) => x.cipher },
        { h: _t("Group"), get: (x) => x.group },
        { h: "PQ", type: "q", title: _t("Quantum readiness of the negotiated key exchange"), get: (x) => x.quantum },
        { h: _t("Error"), get: (x) => x.error },
      ],
      row: (x) => {
        const pq = x.quantum === "pq-hybrid" || x.quantum === "post-quantum";
        return el("tr", { class: x.error ? "row-bad" : null },
          td(x.client || "", "nowrap"),
          td(x.protocol ? el("span", { class: "proto " + protoClass({ name: x.protocol, supported: true }), text: x.protocol }) : "", "nowrap"),
          td(x.cipher || "", "mono"),
          td(x.group ? el("span", { class: "mono", text: x.group }) : "", "nowrap"),
          td(pq ? el("span", { class: "qpill q-" + x.quantum, text: "PQ", title: _t(Q_TIPS[x.quantum]) }) : (x.quantum ? el("span", { class: "no", text: "—", title: _v("q", x.quantum) }) : ""), "nowrap"),
          td(x.error ? el("span", { class: "error", text: x.error }) : ""));
      },
    });
  }

  // ------------------------------------------------------------ HTTP headers
  function httpBox(h) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Status"), h.status ? String(h.status) : "", null, "HTTP status of GET /"));
    g.appendChild(textCell(_t("Server"), h.server, "mono", "Server response header"));
    const days = h.hstsMaxAge ? Math.floor(h.hstsMaxAge / 86400) : 0;
    if (h.hsts) {
      g.appendChild(textCell(_t("HSTS max-age"), _n("{n} day", "{n} days", days), days >= 180 ? "v-good" : "v-warn",
        _t("Strict-Transport-Security max-age ({s} s); ≥ 180 days recommended", { s: fmtNum(h.hstsMaxAge || 0) })));
    } else {
      g.appendChild(textCell("HSTS", _t("missing"), "v-bad", _t("No Strict-Transport-Security header: first visits can be downgraded to HTTP")));
    }
    g.appendChild(boolCell(_t("includeSubDomains"), h.hsts ? !!h.hstsIncludeSubdomains : null, { good: true, bad: "warn", tip: _t("HSTS also covers all subdomains") }));
    g.appendChild(boolCell(_t("preload"), h.hsts ? !!h.hstsPreload : null, { good: true, bad: "warn", tip: _t("HSTS preload directive (browser preload list)") }));
    g.appendChild(textCell("Content-Encoding", h.contentEncoding || _t("none"), h.contentEncoding ? "v-warn" : "v-good",
      _t("HTTP compression of responses (BREACH surface)")));
    g.appendChild(boolCell("HPKP", !!h.hpkp, { good: false, bad: "warn", tip: _t("HTTP Public Key Pinning is deprecated and can lock out users") }));
    return [g,
      h.hsts ? el("p", { class: "note mono", text: "Strict-Transport-Security: " + h.hsts }) : null,
      h.contentEncoding ? el("p", { class: "note", text: _t("Responses are compressed ({enc}). If a page reflects user input next to secrets such as CSRF tokens, BREACH can recover them; disable compression for such pages or mask the secrets.", { enc: h.contentEncoding }) }) : null,
      h.hpkp ? el("p", { class: "note", text: _t("HPKP (Public-Key-Pins) is deprecated and ignored by browsers; remove the header.") }) : null,
      h.error ? el("p", { class: "error", text: _t("HTTP error: {err}", { err: h.error }) }) : null];
  }
  function tlsMisc(t) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Negotiated group"), t.negotiatedGroup, "mono", "Key-exchange group a modern client ends up with"));
    if (t.sni) g.appendChild(textCell("SNI", t.sni));
    if (t.starttls) g.appendChild(textCell("STARTTLS", t.starttls));
    g.appendChild(textCell("ALPN", isArr(t.alpn) ? t.alpn.join(", ") : ""));
    g.appendChild(boolCell(_t("Chain trusted"), t.chainTrusted, { good: true, tip: _t("Chain validates against the system trust store") }));
    g.appendChild(boolCell(_t("Hostname match"), t.hostnameMatch, { good: true, tip: _t("Leaf certificate covers the scanned host name") }));
    g.appendChild(boolCell(_t("OCSP stapled"), !!t.ocspStapled, { good: true, bad: "warn", tip: _t("OCSP response stapled in the handshake") }));
    g.appendChild(boolCell(_t("Secure renegotiation"), t.secureRenegotiation, { good: true, tip: "RFC 5746" }));
    g.appendChild(boolCell(_t("Compression"), t.compression, { good: false, tip: _t("TLS compression enables CRIME") }));
    g.appendChild(boolCell(_t("Session tickets"), t.sessionTicket, { good: null }));
    g.appendChild(boolCell(_t("Extended master secret"), t.extendedMasterSecret, { good: true, bad: "warn", tip: "RFC 7627" }));
    g.appendChild(boolCell(_t("Fallback SCSV"), t.fallbackScsv, { good: true, bad: "warn", tip: _t("RFC 7507 downgrade protection") }));
    g.appendChild(boolCell(_t("Heartbeat"), t.heartbeat, { good: false, bad: "warn", tip: _t("Heartbeat extension (Heartbleed surface)") }));
    return g;
  }
  function tlsSection(t, key) {
    const out = [];
    out.push(sub(_t("Protocols"), null, protocolRow(t.protocols)));
    out.push(sub(_t("Connection properties"), null, tlsMisc(t),
      t.chainError ? el("p", { class: "error", text: _t("Chain error: {err}", { err: t.chainError }) }) : null));
    if (t.http) out.push(sub(_t("HTTP headers"), null, httpBox(t.http)));
    if (isArr(t.cipherSuites)) {
      out.push(subCollapsible(_t("Cipher suites"), t.cipherSuites.length, false, cipherTable(t.cipherSuites, t.serverCipherOrder, key)));
    }
    if (isArr(t.groups)) out.push(subCollapsible(_t("Key-exchange groups"), t.groups.length, true, groupsTable(t.groups, t.negotiatedGroup, key)));
    if (isArr(t.simulations)) {
      const nPQ = t.simulations.filter((x) => x.quantum === "pq-hybrid" || x.quantum === "post-quantum").length;
      const nErr = t.simulations.filter((x) => x.error).length;
      const d = subCollapsible(_t("Client simulations"), t.simulations.length, false,
        el("p", { class: "note", text: _t("What common clients would negotiate with this server: {pq} with a post-quantum key exchange", { pq: fmtNum(nPQ) }) + (nErr ? ", " + _t("{n} failing", { n: fmtNum(nErr) }) : "") + "." }),
        simTable(t.simulations, key));
      out.push(d);
    }
    if (isArr(t.signatureSchemes)) out.push(subCollapsible(_t("Signature schemes"), t.signatureSchemes.length, false, chips(t.signatureSchemes)));
    if (isArr(t.missingIntermediates)) {
      const mi = t.missingIntermediates;
      out.push(el("div", { class: "warnbox", attrs: { role: "note" } },
        el("h4", null, "⚠ " + _n("Missing intermediate certificate — fetched from the AIA URL", "Missing intermediate certificates — fetched from the AIA URL", mi.length)),
        el("p", { class: "note", text: _t("The server should send these certificates itself. Browsers can fetch them via AIA, but many clients (Android apps, Java, curl, Go) cannot and fail to validate the chain.") }),
        mi.map((c, i) => certCard(c, { key: key + ":missing" + i }))));
    }
    if (isArr(t.chains)) {
      const chainsEl = t.chains.map((chain, i) => el("div", { class: "chain" },
        t.chains.length > 1 ? el("p", { class: "chain-head", text: _t("Chain {i} of {n}", { i: i + 1, n: t.chains.length }) + " (" + _n("{n} certificate", "{n} certificates", chain.length) + ")" }) : null,
        (chain || []).map((c, j) => certCard(c, { chainPos: j, chainLen: chain.length, key: key + ":chain" + i + "." + j }))));
      out.push(subCollapsible(t.chains.length > 1 ? _t("Certificate chains") : _t("Certificate chain"), t.chains.reduce((a, c) => a + (c ? c.length : 0), 0), true, chainsEl));
    }
    return out;
  }

  // -------------------------------------------------------------------- SSH
  function algTable(algs, key) {
    return dataTable({
      key, rows: algs || [],
      cols: [
        { h: _t("Algorithm"), get: (a) => a.name },
        { h: _t("Strength"), type: "str", get: (a) => a.strength },
        { h: _t("Quantum"), type: "q", get: (a) => a.quantum },
        { h: _t("Note"), get: (a) => a.note },
      ],
      row: (a) => el("tr", null,
        td(a.name, "mono"), td(strPill(a.strength)), td(qPill(a.quantum, "—")), td(a.note || "", "dim")),
    });
  }
  function sshSection(s, key) {
    const out = [];
    const kv = kvList();
    kv.add(_t("Banner"), s.banner, "mono");
    kv.add(_t("Protocol"), s.protoVersion);
    kv.add(_t("Software"), s.software, "mono");
    kv.add(_t("Comments"), s.comments);
    out.push(sub(_t("Server"), null, kv));
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell(_t("Strict KEX"), s.strictKex === undefined ? null : !!s.strictKex, { good: true, tip: _t("kex-strict-s-v00@openssh.com — Terrapin (CVE-2023-48795) mitigation") }));
    g.appendChild(boolCell(_t("ext-info"), s.extInfo === undefined ? false : !!s.extInfo, { good: null, tip: _t("RFC 8308 extension negotiation") }));
    g.appendChild(boolCell(_t("First KEX follows"), s.firstKexFollows === undefined ? false : !!s.firstKexFollows, { good: null }));
    g.appendChild(textCell(_t("Compression"), isArr(s.compression) ? s.compression.join(", ") : "", "mono"));
    out.push(g);
    const tables = [[N_("Key exchange"), s.kexAlgorithms, true], [N_("Host-key algorithms"), s.hostKeyAlgorithms, true], [N_("Ciphers"), s.ciphers, false], [N_("MACs"), s.macs, false]];
    for (const [title, algs, open] of tables) if (isArr(algs)) out.push(subCollapsible(_t(title), algs.length, open, algTable(algs, key + ":ssh:" + title)));
    if (isArr(s.hostKeys)) out.push(subCollapsible(_t("Host keys"), s.hostKeys.length, true, s.hostKeys.map((c, i) => certCard(c, { key: key + ":hostkey" + i }))));
    if (isArr(s.hostKeyErrors)) out.push(sub(_t("Host-key errors"), s.hostKeyErrors.length, el("ul", { class: "plain" }, s.hostKeyErrors.map((e) => el("li", { class: "error", text: e })))));
    return out;
  }

  // ------------------------------------------------------- change tracking
  // A change touching identity (not a plain renewal) is shown as serious.
  const SERIOUS_CHANGE = /^(subject:|issuer:|names removed|public key:|SSH principals)/i;
  const CHANGE_TIPS = {
    new: N_("First time this certificate / key was seen"),
    unchanged: N_("Same as at the previous check"),
    changed: N_("Differs from the previous check"),
    excluded: N_("Excluded from the certificate cache"),
  };
  function changeSerious(ch) {
    return !!ch && ch.status === "changed" && !ch.renewal && (ch.changes || []).some((x) => SERIOUS_CHANGE.test(String(x)));
  }
  function changePill(ch) {
    if (!ch || !ch.status) return null;
    const st = ch.status;
    const cls = st === "changed" ? (changeSerious(ch) ? "ch-bad" : "ch-warn") : st === "new" ? "ch-new" : st === "unchanged" ? "ch-ok" : "ch-na";
    const txt = st === "changed" && ch.renewal ? _v("change", "renewed") : _v("change", st);
    let tip = CHANGE_TIPS[st] ? _t(CHANGE_TIPS[st]) : st;
    if (st === "changed") tip += (ch.renewal ? " (" + _t("renewal: same identity, new validity") + ")" : "") + (isArr(ch.changes) ? ": " + ch.changes.join("; ") : "");
    return el("span", { class: "badge chg " + cls, text: txt, title: tip });
  }
  // allCerts: every CertInfo of a service (served chains + SSH host keys).
  function svcCerts(s) {
    const out = [];
    if (s.tls) for (const ch of s.tls.chains || []) for (const c of ch || []) out.push(c);
    if (s.ssh) for (const c of s.ssh.hostKeys || []) out.push(c);
    return out;
  }
  const changedCount = (s) => svcCerts(s).filter((c) => c.change && c.change.status === "changed").length;

  // ------------------------------------------------------------ certificate
  const KIND_LABEL = {
    "x509-certificate": N_("X.509 certificate"), "x509-csr": "CSR", "x509-crl": "CRL",
    "public-key": N_("public key"), "private-key": N_("private key"), "ssh-public-key": N_("SSH public key"),
    "ssh-certificate": N_("SSH certificate"), "ssh-private-key": N_("SSH private key"), "pkcs12": "PKCS#12",
  };
  const kindLabel = (k) => (KIND_LABEL[k] ? _t(KIND_LABEL[k]) : k);
  function daysText(d) {
    if (typeof d !== "number") return null;
    if (d < 0) return el("span", { class: "days-bad", text: _n("expired {n} day ago", "expired {n} days ago", -d) });
    const cls = d < 30 ? "days-warn" : "days-ok";
    return el("span", { class: cls, text: _n("{n} day left", "{n} days left", d) });
  }
  function listOrCollapsible(list, threshold) {
    if (!isArr(list)) return null;
    if (list.length <= threshold) return chips(list);
    const d = el("details", { class: "inline" },
      el("summary", { text: _t("+{more} more ({total} total)", { more: list.length - threshold, total: list.length }) }), chips(list.slice(threshold)));
    return [chips(list.slice(0, threshold)), d];
  }
  function fpRow(value, label) {
    if (!value) return null;
    return el("div", { class: "fp" }, el("code", { text: value }), copyBtn(value, label));
  }
  function certTitle(c) {
    if (c.commonName) return c.commonName;
    if (c.subject) return c.subject;
    if (c.sshKeyId) return c.sshKeyId;
    if (c.comment) return c.comment;
    if (c.sshKeyType) return c.sshKeyType;
    if (c.keyAlgorithm) return _t("{alg} key", { alg: c.keyAlgorithm });
    return kindLabel(c.kind) || _t("item");
  }
  function certCard(c, opts) {
    opts = opts || {};
    const card = el("div", { class: "cert" });
    // ---- header
    const badges = [];
    if (opts.chainPos !== undefined) {
      const pos = opts.chainPos === 0 ? _t("leaf") : c.selfSigned ? _t("root") : _t("intermediate");
      badges.push(el("span", { class: "cert-idx", text: "#" + opts.chainPos + " " + pos }));
    }
    badges.push(el("span", { class: "badge b-kind", text: kindLabel(c.kind) || _t("unknown") }));
    if (c.isCA) badges.push(el("span", { class: "badge b-ca", text: "CA", title: _t("basicConstraints CA:TRUE") }));
    if (c.selfSigned) badges.push(el("span", { class: "badge b-self", text: _t("self-signed") }));
    if (c.trusted === true) badges.push(el("span", { class: "badge b-ok", text: _t("trusted") }));
    if (c.trusted === false) badges.push(el("span", { class: "badge b-bad", text: _t("untrusted") }));
    if (c.encrypted === true) badges.push(el("span", { class: "badge b-ok", text: _t("encrypted"), title: _t("Private key is passphrase-protected") }));
    if (c.encrypted === false) badges.push(el("span", { class: "badge b-self", text: _t("unencrypted"), title: _t("Private key is stored without a passphrase") }));
    if (c.mustStaple) badges.push(el("span", { class: "badge", text: _t("must-staple") }));
    if (c.change) badges.push(changePill(c.change));
    if (typeof c.daysLeft === "number" && c.daysLeft < 0) badges.push(el("span", { class: "badge b-bad", text: _t("expired") }));
    const w = worstOf(c.findings);
    if (w && sevRank(w) >= 2) badges.push(sevPill(w));
    card.appendChild(el("div", { class: "cert-head" }, el("span", { class: "cert-title", text: certTitle(c) }), badges));

    // ---- body
    const kv = kvList();
    if (c.subject && c.subject !== certTitle(c)) kv.add(_t("Subject"), c.subject);
    kv.add(_t("Issuer"), c.issuer);
    kv.add("SANs", listOrCollapsible(c.sans, 8), null);
    if (c.notBefore || c.notAfter) {
      kv.add(_t("Validity"), [fmtDate(c.notBefore) || "?", " → ", fmtDate(c.notAfter) || "?",
        typeof c.daysLeft === "number" ? " · " : "", daysText(c.daysLeft),
        c.validityDays ? el("span", { class: "no", text: " · " + _t("{n}-day lifetime", { n: fmtNum(c.validityDays) }) }) : null]);
    } else if (typeof c.daysLeft === "number") {
      kv.add(_t("Validity"), daysText(c.daysLeft));
    }
    const keyBits = [];
    if (c.keyAlgorithm) keyBits.push(c.keyAlgorithm);
    if (c.keyBits) keyBits.push(_t("{n} bits", { n: c.keyBits }));
    if (c.curve) keyBits.push(c.curve);
    if (c.keyFamily && c.keyFamily !== c.keyAlgorithm) keyBits.push(_t("family {f}", { f: c.keyFamily }));
    if (c.securityBits) keyBits.push(_t("≈{n}-bit security", { n: c.securityBits }));
    if (c.rsaExponent) keyBits.push("e=" + c.rsaExponent);
    kv.add(_t("Key"), keyBits.join(" · "), null, c.keyOid ? "OID " + c.keyOid : null);
    if (c.keyQuantum || c.sigQuantum) {
      kv.add(_t("Quantum"), el("span", { class: "pill-row" },
        c.keyQuantum ? el("span", null, el("span", { class: "no", text: _t("key") + " " }), qPill(c.keyQuantum)) : null,
        c.sigQuantum ? el("span", null, el("span", { class: "no", text: _t("signature") + " " }), qPill(c.sigQuantum)) : null));
    }
    kv.add(_t("Signature"), c.signatureAlgorithm ? c.signatureAlgorithm + (c.signatureHash ? " (" + c.signatureHash + ")" : "") : "", null, c.signatureOid ? "OID " + c.signatureOid : null);
    kv.add(_t("Serial"), c.serial, "mono");
    if (c.version) kv.add(_t("Version"), "v" + c.version);
    if (c.pathLen !== undefined && c.pathLen !== null) kv.add(_t("Path length"), String(c.pathLen));
    kv.add(_t("Key usage"), isArr(c.keyUsage) ? chips(c.keyUsage) : null);
    kv.add(_t("Ext. key usage"), isArr(c.extKeyUsage) ? chips(c.extKeyUsage) : null);
    kv.add(_t("Policies"), isArr(c.policies) ? chips(c.policies) : null);
    kv.add("OCSP", isArr(c.ocspServers) ? c.ocspServers.join("\n") : null, "mono");
    kv.add("CRL", isArr(c.crlPoints) ? c.crlPoints.join("\n") : null, "mono");
    kv.add(_t("CA issuers (AIA)"), isArr(c.issuerUrls) ? c.issuerUrls.join("\n") : null, "mono");
    if (c.sctCount) kv.add("SCTs", String(c.sctCount), null, _t("Embedded Certificate Transparency timestamps"));
    kv.add(_t("Extensions"), listOrCollapsible(c.extensions, 6));
    // SSH
    kv.add(_t("SSH key type"), c.sshKeyType, "mono");
    kv.add(_t("SSH cert type"), c.sshCertType);
    kv.add(_t("Key ID"), c.sshKeyId, "mono");
    kv.add(_t("Principals"), isArr(c.sshPrincipals) ? chips(c.sshPrincipals) : null);
    kv.add(_t("Signing CA"), c.sshCaKey, "mono");
    kv.add(_t("Critical options"), isArr(c.sshCriticalOptions) ? chips(c.sshCriticalOptions) : null);
    kv.add(_t("SSH extensions"), isArr(c.sshExtensions) ? chips(c.sshExtensions) : null);
    kv.add(_t("Comment"), c.comment);
    kv.add(_t("Source"), c.source, "mono");
    if (c.change) {
      const ch = c.change;
      if (ch.status === "changed" && isArr(ch.changes)) {
        kv.add(ch.renewal ? _t("Renewal") : _t("Changes"), el("ul", { class: "plain changes" + (changeSerious(ch) ? " serious" : "") },
          ch.changes.map((x) => el("li", { text: x }))));
      }
      kv.add(_t("Previous SHA-256"), ch.status === "changed" ? fpRow(ch.previousFingerprint, "previous SHA-256 fingerprint") : null, null, "Fingerprint seen at the previous check");
      kv.add(_t("First seen"), fmtDate(ch.firstSeen), null, "First time the certificate cache recorded this key");
      kv.add(_t("Last checked"), fmtDate(ch.lastSeen), null, "Previous check that saw it");
      kv.add(_t("Cache key"), ch.cacheKey, "mono");
    }
    kv.add("SHA-256", fpRow(c.fingerprintSha256, _t("SHA-256 fingerprint")));
    kv.add("SHA-1", fpRow(c.fingerprintSha1, _t("SHA-1 fingerprint")));
    kv.add("SPKI SHA-256", fpRow(c.spkiSha256, _t("SPKI SHA-256 pin")), null, _t("Base64 SHA-256 of the SubjectPublicKeyInfo (pinning)"));
    // make multi-line URL lists render one per line
    for (const dd of kv.querySelectorAll("dd.mono")) dd.style.whiteSpace = "pre-line";
    card.appendChild(kv);

    if (isArr(c.findings)) {
      const open = sevRank(worstOf(c.findings)) >= 3;
      const d = el("details", { class: "inline" }, el("summary", { text: _t("Findings ({n})", { n: c.findings.length }) }),
        findingsTable(c.findings, opts.key || ("cert:" + (c.fingerprintSha256 || c.serial || certTitle(c)))));
      d.open = open;
      card.appendChild(d);
    }
    if (c.pem) {
      card.appendChild(el("details", { class: "inline" },
        el("summary", null, "PEM ", copyBtn(c.pem, "PEM")),
        el("pre", { class: "pem", text: c.pem })));
    }
    return card;
  }

  // ------------------------------------------------- RDP / IKE / DNS(SEC)
  const PROTO_NAMES = { tls: "TLS", ssh: "SSH", rdp: "RDP", ike: "IKE", dns: "DNS", dnssec: "DNSSEC", smb: "SMB", kerberos: "Kerberos", snmp: "SNMP", openvpn: "OpenVPN", quic: "QUIC", wireguard: "WireGuard", nts: "NTS", ipmi: "IPMI", vnc: "VNC", ldap: "LDAP", mssql: "SQL Server", radsec: "RadSec", mongodb: "MongoDB", redis: "Redis" };
  // UDP-only protocols: the card header shows "port/udp" so a QUIC card is
  // distinguishable from the TCP (TLS) card of the same host:port.
  const UDP_PROTOS = new Set(["quic", "wireguard", "ipmi"]);
  const protoName = (p) => PROTO_NAMES[p] || _v("proto", p || "unknown");
  function protoPill(p) {
    return el("span", { class: "proto proto-svc proto-" + (PROTO_NAMES[p] ? p : "other"), text: protoName(p) });
  }
  // tick: ✓ / ✗ / — with colour; good = which value is good (null = neutral).
  function tick(v, good, title) {
    if (v !== true && v !== false) return el("span", { class: "no", text: "—", title: title || _t("unknown") });
    const ok = good === null || good === undefined ? null : v === good;
    return el("span", { class: ok === null ? "" : ok ? "yes" : "no-bad", text: v ? "✓" : "✗", title: (title ? title + ": " : "") + (v ? _t("yes") : _t("no")) });
  }
  function acceptPill(supported, bad) {
    return el("span", { class: "vstat " + (supported ? (bad ? "vs-bad" : "vs-ok") : "vs-na"), text: supported ? _t("accepted") : _t("refused") });
  }
  function kvCellNode(label, node, tip) {
    return el("div", { class: "kv-cell", title: tip || "" }, el("span", { class: "k", text: label }), el("span", { class: "v" }, node));
  }

  function rdpBox(r, key) {
    const out = [];
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell(_t("NLA required"), !!r.nlaRequired, { good: true, bad: "warn", tip: _t("The server only accepts CredSSP (Network Level Authentication)") }));
    g.appendChild(boolCell(_t("Standard RDP security"), !!r.standardSecurity, { good: false, tip: _t("Legacy RDP encryption: RC4, no server authentication") }));
    out.push(g);
    if (isArr(r.protocols)) {
      out.push(dataTable({
        key: key + ":rdp", rows: r.protocols,
        cols: [
          { h: _t("Security protocol"), get: (x) => x.name },
          { h: _t("Accepted"), type: "bool", get: (x) => !!x.supported },
          { h: _t("Detail"), get: (x) => x.detail },
        ],
        row: (x) => {
          const legacy = /standard/i.test(x.name || "");
          return el("tr", { class: x.supported && legacy ? "row-bad" : null },
            td(x.name || "", "nowrap", x.flag !== undefined ? _t("flag {f}", { f: "0x" + Number(x.flag).toString(16) }) : null),
            td(acceptPill(!!x.supported, legacy), "nowrap"),
            td(x.detail || "", "dim"));
        },
      }));
    }
    if (r.error) out.push(el("p", { class: "error", text: _t("RDP error: {err}", { err: r.error }) }));
    return sub(_t("RDP security"), null, out);
  }

  // ------------------------------------------------------------ SMB
  const isSMB1 = (name) => /^SMB\s*1\b/i.test(String(name || ""));
  function smbBox(m, key) {
    const out = [];
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Max dialect"), m.maxDialect, "mono", _t("Newest dialect the server negotiates")));
    g.appendChild(boolCell("SMBv1", !!m.smb1, { good: false, tip: _t("SMB 1 is the protocol attacked by EternalBlue / WannaCry") }));
    g.appendChild(boolCell(_t("Signing enabled"), !!m.signingEnabled, { good: true, bad: "warn" }));
    g.appendChild(boolCell(_t("Signing required"), !!m.signingRequired, { good: true, bad: "warn", tip: _t("Required signing prevents NTLM relay attacks") }));
    g.appendChild(boolCell(_t("Encryption capable"), !!m.encryptionCapable, { good: true, bad: "warn", tip: _t("SMB 3.x encryption capability") }));
    g.appendChild(textCell(_t("Preauth integrity"), m.preauthIntegrity, "mono", _t("SMB 3.1.1 pre-authentication integrity hash")));
    out.push(g);
    if (isArr(m.dialects)) {
      out.push(dataTable({
        key: key + ":smb", rows: m.dialects,
        cols: [
          { h: _t("Dialect"), get: (x) => x.name },
          { h: _t("Code"), type: "num", get: (x) => x.code },
          { h: _t("Accepted"), type: "bool", get: (x) => !!x.supported },
        ],
        row: (x) => {
          const v1 = isSMB1(x.name);
          return el("tr", { class: x.supported && v1 ? "row-bad" : null },
            td(x.name || "", "nowrap"),
            td(x.code ? "0x" + Number(x.code).toString(16).padStart(4, "0") : "", "mono dim"),
            td(acceptPill(!!x.supported, v1), "nowrap"));
        },
      }));
    }
    const kv = kvList();
    kv.add(_t("Encryption ciphers"), isArr(m.ciphers) ? chips(m.ciphers) : null);
    kv.add(_t("Signing algorithms"), isArr(m.signingAlgorithms) ? chips(m.signingAlgorithms) : null);
    kv.add(_t("Compression"), isArr(m.compression) ? chips(m.compression) : null);
    const ntlm = (m.authMechanisms || []).some((x) => /ntlm/i.test(x));
    kv.add(_t("Auth mechanisms"), isArr(m.authMechanisms) ? [chips(m.authMechanisms),
      ntlm ? el("p", { class: "note", text: _t("NTLM is offered: prefer Kerberos and require signing so NTLM cannot be relayed.") }) : null] : null);
    kv.add(_t("Server GUID"), m.serverGuid, "mono");
    out.push(kv);
    if (m.netbiosComputer || m.netbiosDomain || m.dnsComputer || m.dnsDomain || m.osVersion) {
      const nk = kvList();
      nk.add(_t("NetBIOS computer"), m.netbiosComputer, "mono");
      nk.add(_t("NetBIOS domain"), m.netbiosDomain, "mono");
      nk.add(_t("DNS computer"), m.dnsComputer, "mono");
      nk.add(_t("DNS domain"), m.dnsDomain, "mono");
      nk.add(_t("OS version"), m.osVersion, "mono");
      out.push(sub(_t("NTLM information"), null,
        el("p", { class: "note", text: _t("Disclosed to anonymous clients in the NTLM challenge.") }), nk));
    }
    if (m.error) out.push(el("p", { class: "error", text: _t("SMB error: {err}", { err: m.error }) }));
    return sub("SMB", null, out);
  }

  // ------------------------------------------------------------ Kerberos
  // durSecs parses a Go duration string ("-6m2.5s", "312ms", "1h2m") to seconds.
  function durSecs(str) {
    const s = String(str || "").trim();
    if (!s) return null;
    const neg = s.startsWith("-");
    let t = 0, any = false;
    const re = /([\d.]+)(h|ms|µs|us|ns|m|s)/g;
    let m;
    while ((m = re.exec(s))) {
      any = true;
      const v = parseFloat(m[1]);
      t += m[2] === "h" ? v * 3600 : m[2] === "m" ? v * 60 : m[2] === "s" ? v : m[2] === "ms" ? v / 1e3 : v / 1e6;
    }
    return any ? (neg ? -t : t) : null;
  }
  const krbWeak = (k) => !!k && (k.etypes || []).some((e) => e.supported && (e.strength === "weak" || e.strength === "insecure"));
  const KRB_REFUSED = new Set();
  function refusedToggleTable(set, key, all, mkTable) {
    const box = el("div");
    const nRef = all.filter((x) => !x.supported).length;
    const paint = () => {
      clear(box);
      const showRef = set.has(key);
      const rows = showRef ? all : all.filter((x) => x.supported);
      box.appendChild(el("div", { class: "toolbar slim" },
        el("span", { class: "no", text: _t("{n} of {total} shown", { n: rows.length, total: all.length }) }),
        nRef ? el("button", {
          type: "button", class: "small-btn", text: showRef ? _t("Hide refused") : _t("Show refused ({n})", { n: nRef }), attrs: { "aria-pressed": String(showRef) },
          on: { click: () => { if (showRef) set.delete(key); else set.add(key); paint(); } },
        }) : null));
      box.appendChild(mkTable(rows));
    };
    paint();
    return box;
  }
  function krbBox(k, key) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Realm"), k.realm, "mono"));
    g.appendChild(textCell(_t("Principal"), k.principal, "mono"));
    g.appendChild(textCell(_t("Transport"), k.transport ? String(k.transport).toUpperCase() : ""));
    g.appendChild(kvCellNode(_t("Pre-authentication required"),
      k.preauthRequired === false ? el("span", { class: "v-bad", text: _t("no — AS-REP roastable") })
        : k.preauthRequired === true ? el("span", { class: "v-good", text: _t("yes") }) : el("span", { class: "v-unk", text: "—" }),
      _t("Without pre-authentication anyone can request an AS-REP encrypted with the user's key and crack the password offline (AS-REP roasting)")));
    const sk = durSecs(k.clockSkew);
    g.appendChild(textCell(_t("Clock skew"), k.clockSkew, sk === null ? "mono" : Math.abs(sk) > 300 ? "mono v-bad" : Math.abs(sk) > 60 ? "mono v-warn" : "mono v-good",
      _t("KDC time minus local time; more than 5 minutes breaks Kerberos authentication")));
    g.appendChild(textCell(_t("Server time"), k.serverTime ? (fmtDate(k.serverTime) || k.serverTime) : "", "mono"));
    const out = [g];
    const kv = kvList();
    kv.add(_t("Principal status"), k.principalStatus);
    kv.add(_t("Pre-auth encryption types"), isArr(k.preauthEtypes) ? chips(k.preauthEtypes) : null, null, _t("Keys the KDC holds for the principal (PA-ETYPE-INFO2)"));
    kv.add(_t("Salt"), k.salt, "mono");
    out.push(kv);
    if (isArr(k.etypes)) {
      out.push(subCollapsible(_t("Encryption types (etypes)"), k.etypes.length, true, refusedToggleTable(KRB_REFUSED, key, k.etypes, (rows) => dataTable({
        key: key + ":krb", rows,
        cols: [
          { h: "ID", type: "num", get: (x) => x.id },
          { h: _t("Name"), get: (x) => x.name },
          { h: _t("Accepted"), type: "bool", get: (x) => !!x.supported },
          { h: _t("Strength"), type: "str", get: (x) => x.strength },
          { h: _t("Quantum"), type: "q", get: (x) => x.quantum },
          { h: _t("Note"), get: (x) => x.note },
        ],
        row: (x) => {
          const bad = x.supported && (x.strength === "weak" || x.strength === "insecure");
          return el("tr", { class: bad ? "row-bad" : x.supported ? null : "row-dim" },
            td(String(x.id), "num mono"),
            td(x.name || "", "mono"),
            td(acceptPill(!!x.supported, bad), "nowrap"),
            td(strPill(x.strength)),
            td(qPill(x.quantum, "—")),
            td(x.note || "", "dim"));
        },
      }))));
    }
    if (k.error) out.push(el("p", { class: "error", text: _t("Kerberos error: {err}", { err: k.error }) }));
    return sub("Kerberos", null, out);
  }

  // ------------------------------------------------------------ SNMP
  const snmpOpen = (m) => !!m && (isArr(m.v1Communities) || isArr(m.v2cCommunities));
  function communityPills(list) {
    return el("span", { class: "pill-row" }, list.map((c) => el("span", { class: "vstat vs-bad mono", text: c, title: _t("Accepted community string (sent in clear text)") })));
  }
  function snmpBox(m) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell(_t("SNMPv3 available"), !!m.v3, { good: true, bad: "warn", tip: _t("Unauthenticated SNMPv3 engine discovery (RFC 3414) answered") }));
    g.appendChild(kvCellNode(_t("SNMPv1 communities"), isArr(m.v1Communities) ? communityPills(m.v1Communities) : el("span", { class: "v-good", text: _t("none accepted") })));
    g.appendChild(kvCellNode(_t("SNMPv2c communities"), isArr(m.v2cCommunities) ? communityPills(m.v2cCommunities) : el("span", { class: "v-good", text: _t("none accepted") })));
    const kv = kvList();
    kv.add(_t("Engine ID"), m.engineId, "mono");
    kv.add(_t("Enterprise (vendor)"), m.engineEnterprise);
    kv.add(_t("Engine ID format"), m.engineFormat ? [m.engineFormat, m.engineData ? el("span", { class: "mono", text: " · " + m.engineData }) : null] : (m.engineData || null),
      null, _t("The engine ID can disclose a MAC address, IP address or vendor"));
    if (m.engineBoots) kv.add(_t("Engine boots"), fmtNum(m.engineBoots));
    kv.add(_t("Engine uptime"), m.engineUptime);
    kv.add("sysDescr", m.sysDescr ? el("pre", { class: "sysdescr", text: m.sysDescr }) : null);
    return sub("SNMP", null, g, kv,
      isArr(m.v1Communities) || isArr(m.v2cCommunities) ? el("p", { class: "note v-bad", text: _t("SNMPv1/v2c community strings are passwords sent in clear text; these ones were accepted.") }) : null,
      el("p", { class: "note", text: _t("SNMPv3 auth/priv algorithms (MD5/DES vs SHA-2/AES) cannot be determined without a valid username.") }),
      m.error ? el("p", { class: "error", text: _t("SNMP error: {err}", { err: m.error }) }) : null);
  }

  // ------------------------------------------------------------ OpenVPN
  function ovpnBox(o) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Transport"), o.transport ? String(o.transport).toUpperCase() : ""));
    g.appendChild(kvCellNode(_t("Answers unauthenticated reset"), o.responded
      ? el("span", { class: "v-warn", text: _t("yes — control channel not HMAC-protected") })
      : el("span", { class: "v-good", text: _t("no — tls-auth / tls-crypt likely in use (or port filtered)") }),
      _t("Reaction to an unauthenticated P_CONTROL_HARD_RESET_CLIENT_V2 packet")));
    g.appendChild(boolCell(_t("TLS analysed through control channel"), !!o.tlsScanned, { good: null }));
    return sub("OpenVPN", null, g,
      el("p", { class: "note", text: _t("Data-channel ciphers (data-ciphers) are negotiated after authentication and are not visible.") }),
      o.error ? el("p", { class: "error", text: _t("OpenVPN error: {err}", { err: o.error }) }) : null);
  }

  // ------------------------------------------------------------ WireGuard
  // state: "open|filtered" (no client config; WireGuard is silent to
  // non-peers), "handshake ok", "bad response", "no response".
  const WG_STATE_CLS = { "handshake ok": "vs-ok", "bad response": "vs-bad", "no response": "vs-warn" };
  const WG_STATE_TIP = {
    "open|filtered": N_("No client configuration given: WireGuard does not answer unauthenticated packets, so an open port cannot be told apart from a filtered one"),
    "handshake ok": N_("The server answered the handshake initiation with a valid response"),
    "bad response": N_("The server answered, but the response did not verify (wrong server key or preshared key?)"),
    "no response": N_("No answer to an authenticated handshake initiation (wrong keys, peer not configured, or port filtered)"),
  };
  function wgStatePill(st) {
    return el("span", { class: "vstat " + (WG_STATE_CLS[st] || "vs-na"), text: _v("wgstate", st), title: WG_STATE_TIP[st] ? _t(WG_STATE_TIP[st]) : null });
  }
  function wgBox(w) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(kvCellNode(_t("State"), w.state ? wgStatePill(w.state) : el("span", { class: "v-unk", text: "—" })));
    g.appendChild(boolCell(_t("Authenticated probe"), !!w.authenticated, { good: null, tip: _t("A Noise_IKpsk2 handshake initiation built from the client configuration was sent") }));
    g.appendChild(kvCellNode(_t("Preshared key"), w.psk
      ? el("span", { class: "v-good", text: _t("yes — post-quantum mitigation") })
      : el("span", { class: w.authenticated ? "v-warn" : "v-unk", text: w.authenticated ? _t("no") : "—" }),
    _t("A preshared key is WireGuard's only protection against a future quantum computer")));
    g.appendChild(boolCell(_t("Cookie reply"), !!w.cookieReply, { good: null, tip: _t("The server answered with a cookie reply (under load / DoS protection)") }));
    const kv = kvList();
    kv.add(_t("Server public key"), w.peerKey, "mono wrap-any");
    return sub("WireGuard", null, g, kv,
      !w.authenticated ? el("p", { class: "note", text: _t("Without a client configuration only closed vs. open|filtered can be told apart; add a wg-quick config under “WireGuard (optional)” for a real handshake.") }) : null,
      w.error ? el("p", { class: "error", text: _t("WireGuard error: {err}", { err: w.error }) }) : null);
  }

  // ------------------------------------------------------------ QUIC
  function quicVerPill(v) {
    const s = String(v || "");
    const cls = /greas|reserved/i.test(s) ? "vs-na" : /draft|google|gquic|\bQ0\d\d/i.test(s) ? "vs-warn" : "vs-ok";
    return el("span", { class: "vstat " + cls, text: s, title: cls === "vs-warn" ? _t("Pre-standard QUIC version") : null });
  }
  function quicBox(q, key) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell(_t("Handshake"), !!q.handshake, { good: true, tip: _t("A QUIC v1 handshake with TLS 1.3 completed") }));
    g.appendChild(textCell("ALPN", q.alpn, "mono"));
    g.appendChild(boolCell("Retry", !!q.retry, { good: null, tip: _t("The server asked for address validation with a Retry packet") }));
    const kv = kvList();
    kv.add(_t("Versions"), isArr(q.versions) ? el("span", { class: "pill-row" }, q.versions.map(quicVerPill)) : null, null,
      _t("Versions listed in the server's Version Negotiation packet"));
    const out = [g, kv];
    const tp = q.transportParameters && typeof q.transportParameters === "object" ? Object.keys(q.transportParameters) : [];
    if (tp.length) {
      out.push(el("h5", { class: "mini-h", text: _t("Transport parameters") }));
      out.push(dataTable({
        key: key + ":quictp", rows: tp,
        cols: [{ h: _t("Parameter"), get: (k) => k }, { h: _t("Value"), get: (k) => String(q.transportParameters[k]) }],
        row: (k) => el("tr", null, td(k, "mono nowrap"), td(String(q.transportParameters[k]), "mono")),
      }));
    }
    if (q.error) out.push(el("p", { class: "error", text: _t("QUIC error: {err}", { err: q.error }) }));
    return sub("QUIC", null, out);
  }

  // ------------------------------------------------------------ NTS
  const NTS_MANDATORY = "AEAD_AES_SIV_CMAC_256"; // RFC 8915 §5.1
  function ntsBox(n) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Next protocols"), isArr(n.nextProtocols) ? n.nextProtocols.join(", ") : ""));
    const c = typeof n.cookies === "number" ? n.cookies : null;
    g.appendChild(textCell(_t("Cookies"), c === null ? "" : fmtNum(c), c === null ? "" : c === 0 ? "v-bad" : c < 8 ? "v-warn" : "v-good",
      _t("Cookies handed out by NTS-KE; RFC 8915 recommends 8 so a client can make 8 requests without a new handshake")));
    if (n.cookieSize) g.appendChild(textCell(_t("Cookie size"), _t("{n} bytes", { n: fmtNum(n.cookieSize) })));
    const kv = kvList();
    kv.add("AEAD", n.aead, "mono wrap-any");
    kv.add(_t("NTP server"), n.ntpServer ? n.ntpServer + (n.ntpPort ? ":" + n.ntpPort : "") : (n.ntpPort ? _t("same host, port {p}", { p: n.ntpPort }) : null), "mono wrap-any");
    const sup = n.aeadSupported || [];
    const noMand = isArr(sup) && !sup.includes(NTS_MANDATORY);
    kv.add(_t("AEAD algorithms supported"), isArr(sup) ? el("span", { class: "pill-row" }, sup.map((a) =>
      el("span", { class: "vstat mono " + (a === NTS_MANDATORY ? "vs-ok" : "vs-na"), text: a }))) : null);
    return sub("NTS", null, g, kv,
      noMand ? el("p", { class: "note v-warn", text: _t("The mandatory algorithm {a} is not supported.", { a: NTS_MANDATORY }) }) : null,
      n.warning ? el("p", { class: "note v-warn", text: n.warning }) : null,
      n.error ? el("p", { class: "error", text: _t("NTS error: {err}", { err: n.error }) }) : null);
  }

  // ------------------------------------------------------------ IPMI
  const IPMI_AUTH_CLS = { none: "vs-bad", password: "vs-bad", md2: "vs-warn", md5: "vs-warn" };
  const ipmiAnon = (m) => !!m && !!(m.anonymousLogin || m.nullUsers);
  function ipmiBox(m) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell("IPMI 1.5", !!m.ipmi15, { good: null }));
    g.appendChild(kvCellNode("IPMI 2.0", m.ipmi20
      ? el("span", { class: "v-warn", text: _t("yes"), title: _t("RAKP exposes password hashes, CVE-2013-4786 — advisory, not tested") })
      : el("span", { text: _t("no") }), _t("RAKP exposes password hashes, CVE-2013-4786 — advisory, not tested")));
    g.appendChild(boolCell(_t("Anonymous login"), !!m.anonymousLogin, { good: false, tip: _t("The BMC accepts a login with an empty user name and password") }));
    g.appendChild(boolCell(_t("Null user names"), !!m.nullUsers, { good: false, tip: _t("Users with an empty name are enabled") }));
    g.appendChild(boolCell(_t("Named users"), !!m.nonNullUsers, { good: null }));
    g.appendChild(boolCell(_t("Per-message authentication disabled"), !!m.perMessageAuthDisabled, { good: false, bad: "warn" }));
    g.appendChild(boolCell(_t("User-level authentication disabled"), !!m.userAuthDisabled, { good: false, bad: "warn" }));
    g.appendChild(boolCell(_t("KG (BMC key) set"), !!m.kgSet, { good: null, tip: _t("A non-default KG key is configured for IPMI 2.0 sessions") }));
    const kv = kvList();
    kv.add(_t("Authentication types"), isArr(m.authTypes) ? el("span", { class: "pill-row" }, m.authTypes.map((a) =>
      el("span", { class: "vstat " + (IPMI_AUTH_CLS[String(a).toLowerCase()] || "vs-na"), text: a }))) : null);
    if (m.channel !== undefined && m.channel !== null) kv.add(_t("Channel"), String(m.channel));
    kv.add(_t("Vendor"), m.vendor ? [m.vendor, m.oemId ? el("span", { class: "v-unk", text: " (OEM " + m.oemId + ")" }) : null] : (m.oemId ? "OEM " + m.oemId : null));
    return sub("IPMI", null, g, kv,
      m.ipmi20 ? el("p", { class: "note v-warn", text: _t("IPMI 2.0: RAKP exposes password hashes, CVE-2013-4786 — advisory, not tested.") }) : null,
      el("p", { class: "note", text: _t("Only the unauthenticated capabilities query is sent; no session is opened.") }),
      m.error ? el("p", { class: "error", text: _t("IPMI error: {err}", { err: m.error }) }) : null);
  }

  // ------------------------------------------------------------ VNC
  const VNC_RATING_CLS = { "no authentication": "vs-bad", "weak, unencrypted": "vs-bad", "anonymous TLS": "vs-orange", "proprietary encryption": "vs-warn", "certificate TLS": "vs-ok" };
  const VNC_RANK = { "no authentication": 5, "weak, unencrypted": 4, "anonymous TLS": 3, "proprietary encryption": 2, "certificate TLS": 1 };
  const vncRatingPill = (r) => el("span", { class: "vstat " + (VNC_RATING_CLS[r] || "vs-na"), text: _v("vncrating", r || "unknown") });
  const vncWeak = (v) => !!v && (v.security || []).some((x) => x.rating === "no authentication" || x.rating === "weak, unencrypted");
  function vncBox(v, key) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("RFB version"), v.version, "mono"));
    const out = [g];
    if (isArr(v.security)) {
      out.push(dataTable({
        key: key + ":vnc", rows: v.security,
        cols: [
          { h: _t("Security type"), get: (x) => x.name },
          { h: "ID", type: "num", get: (x) => x.id },
          { h: _t("Rating"), type: "num", first: "desc", get: (x) => VNC_RANK[x.rating] || 0 },
        ],
        row: (x) => el("tr", { class: VNC_RATING_CLS[x.rating] === "vs-bad" ? "row-bad" : null },
          td(x.name || "", "nowrap"), td(x.id !== undefined ? String(x.id) : "", "mono"), td(vncRatingPill(x.rating), "nowrap")),
      }));
    }
    out.push(el("p", { class: "note", text: _t("Read before authentication; the scanner never logs in.") }));
    if (v.error) out.push(el("p", { class: "error", text: _t("VNC error: {err}", { err: v.error }) }));
    return sub("VNC", null, out);
  }

  // ------------------------------------------------------------ LDAP
  // AD functional levels arrive as names ("Windows Server 2008 R2").
  function adLevelPill(name) {
    const n = String(name || "");
    const cls = /2000|2003/.test(n) ? "vs-bad" : /2008/.test(n) ? "vs-orange" : /2012/.test(n) ? "vs-warn" : /20\d\d/.test(n) ? "vs-ok" : "vs-na";
    return el("span", { class: "vstat " + cls, text: n, title: cls === "vs-bad" || cls === "vs-orange" ? _t("Unsupported Windows Server version") : null });
  }
  function ldapBox(l) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Vendor"), l.vendor));
    g.appendChild(boolCell("Active Directory", !!l.activeDirectory, { good: null }));
    g.appendChild(boolCell(_t("Queried over TLS (LDAPS)"), !!l.overTls, { good: null }));
    g.appendChild(boolCell(_t("StartTLS advertised"), !!l.startTls, l.overTls ? { good: null } : { good: true, tip: _t("Without StartTLS, binds and queries on this port travel in clear text") }));
    g.appendChild(boolCell(_t("rootDSE readable"), !!l.rootDse, { good: null }));
    const ab = l.anonymousBind;
    g.appendChild(kvCellNode(_t("Anonymous bind"), !ab ? el("span", { class: "v-unk", text: "—" })
      : ab === "accepted" ? el("span", { class: "v-warn", text: _t("accepted") })
        : el("span", { class: "v-good mono", text: _t("refused: {code}", { code: ab }) }),
    _t("Whether an anonymous simple bind is accepted (searches may still be restricted)")));
    const kv = kvList();
    kv.add(_t("Versions"), isArr(l.versions) ? el("span", { class: "pill-row" }, l.versions.map((x) =>
      el("span", { class: "vstat " + (/v2/i.test(x) ? "vs-warn" : "vs-ok"), text: x, title: /v2/i.test(x) ? _t("LDAPv2 is historic (RFC 3494)") : null }))) : null);
    kv.add(_t("SASL mechanisms"), isArr(l.saslMechanisms) ? el("span", { class: "pill-row" }, l.saslMechanisms.map((m) => {
      const u = String(m).toUpperCase();
      const weak = u === "DIGEST-MD5" || u === "CRAM-MD5";
      const clear = (u === "PLAIN" || u === "LOGIN") && !l.overTls;
      return el("span", { class: "vstat mono " + (weak || clear ? "vs-warn" : "vs-na"), text: m,
        title: weak ? _t("MD5-based mechanism (deprecated)") : clear ? _t("Sends the password in clear text unless StartTLS is used first") : null });
    })) : null);
    if (l.domainLevel || l.forestLevel || l.dcLevel) {
      kv.add(_t("Domain level"), l.domainLevel ? adLevelPill(l.domainLevel) : null);
      kv.add(_t("Forest level"), l.forestLevel ? adLevelPill(l.forestLevel) : null);
      kv.add(_t("Domain controller level"), l.dcLevel ? adLevelPill(l.dcLevel) : null);
    }
    kv.add(_t("Naming contexts"), isArr(l.namingContexts) ? chips(l.namingContexts) : null);
    kv.add(_t("DNS host name"), l.dnsHostName, "mono wrap-any");
    return sub("LDAP", null, g, kv,
      l.activeDirectory ? el("p", { class: "note", text: _t("LDAP signing and channel binding enforcement cannot be verified without credentials.") }) : null,
      l.error ? el("p", { class: "error", text: _t("LDAP error: {err}", { err: l.error }) }) : null);
  }

  // ------------------------------------------------------------ SQL Server
  // encryptionCode: 0 ENCRYPT_OFF (login only), 1 ON, 2 NOT_SUP, 3 REQ
  const MSSQL_ENC_CLS = { 0: "vs-orange", 1: "vs-ok", 2: "vs-bad", 3: "vs-ok" };
  const MSSQL_ENC_TXT = { 0: N_("login only"), 1: N_("on"), 2: N_("not supported"), 3: N_("required") };
  const mssqlWeak = (m) => !!m && (m.encryptionCode === 0 || m.encryptionCode === 2);
  function mssqlEncPill(m) {
    const c = m.encryptionCode;
    return el("span", { class: "vstat " + (MSSQL_ENC_CLS[c] || "vs-na"), text: MSSQL_ENC_TXT[c] ? _t(MSSQL_ENC_TXT[c]) : (m.encryption || "—"), title: m.encryption || null });
  }
  function mssqlLife(m) {
    if (!m.major) return null;
    if (m.major <= 13) return { cls: "vs-bad", text: _t("end of life") };
    if (m.major === 14) return { cls: "vs-warn", text: _t("nearing end of support") };
    return null;
  }
  function mssqlProductPill(m) {
    const l = mssqlLife(m);
    return el("span", { class: "vstat " + (l ? l.cls : "vs-na"), text: m.product || ("SQL Server " + (m.version || "")), title: l ? l.text : null });
  }
  function mssqlBox(m) {
    const g = el("div", { class: "kv-grid" });
    const l = mssqlLife(m);
    g.appendChild(kvCellNode(_t("Product"), m.product || m.major ? [m.product || String(m.major), l ? el("span", { class: "vstat " + l.cls, text: l.text }) : null] : el("span", { class: "v-unk", text: "—" })));
    g.appendChild(textCell(_t("Version"), m.version, "mono"));
    g.appendChild(kvCellNode(_t("Encryption"), mssqlEncPill(m), m.encryption || ""));
    g.appendChild(kvCellNode(_t("TDS 8.0 (strict)"), m.strictOnly ? el("span", { class: "v-good", text: _t("strict (TDS 8.0) only") })
      : el("span", { class: m.tds8 ? "v-good" : "", text: m.tds8 ? _t("accepted") : _t("no") }),
    _t("TDS 8.0 starts with TLS before any TDS packet (Encrypt=Strict)")));
    g.appendChild(boolCell("MARS", !!m.mars, { good: null, tip: _t("Multiple Active Result Sets") }));
    g.appendChild(boolCell(_t("TLS analysed"), !!m.tlsScanned, { good: null }));
    return sub("SQL Server", null, g,
      m.encryptionCode === 0 ? el("p", { class: "note v-warn", text: _t("Only the login is encrypted; queries and results travel in clear text unless the client forces encryption.") }) : null,
      m.encryptionCode === 2 ? el("p", { class: "note v-bad", text: _t("The server does not support encryption: logins and data travel in clear text.") }) : null,
      el("p", { class: "note", text: _t("Only the PRELOGIN exchange is performed; the scanner never logs in.") }),
      m.error ? el("p", { class: "error", text: _t("SQL Server error: {err}", { err: m.error }) }) : null);
  }

  // ------------------------------------------------------------ RadSec
  function radsecBox(r) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell(_t("Client certificate required"), !!r.clientCertRequested, { good: true, tip: _t("RFC 6614 requires mutual TLS") }));
    g.appendChild(kvCellNode("RADIUS/1.1", r.radius11 ? el("span", { class: "v-good", text: _t("yes") }) : el("span", { text: _t("no") }),
      _t("ALPN radius/1.1 (RFC 9765) removes the MD5-based authenticators")));
    const kv = kvList();
    kv.add(_t("Accepted client CAs"), isArr(r.acceptableCas) ? el("ul", { class: "plain-list mono" }, r.acceptableCas.map((x) => el("li", { text: x }))) : null);
    return sub("RadSec", null, g, kv,
      !r.radius11 ? el("p", { class: "note", text: _t("MD5 authenticators remain inside the tunnel.") }) : null,
      r.error ? el("p", { class: "error", text: _t("RadSec error: {err}", { err: r.error }) }) : null);
  }

  // ------------------------------------------------------- MongoDB / Redis
  // dbTransport: tls false → no TLS (red); tls + plaintext → TLS optional
  // (orange); tls only → TLS required (green).
  function dbTransport(x) {
    if (!x.tls) return { cls: "vs-bad", text: _t("no TLS") };
    if (x.plaintext) return { cls: "vs-orange", text: _t("TLS optional") };
    return { cls: "vs-ok", text: _t("TLS required") };
  }
  const dbPill = (o, tip) => el("span", { class: "vstat " + o.cls, text: o.text, title: tip || null });
  // dbAuth: null when unknown.
  function dbAuth(kind, x) {
    if (kind === "mongodb") {
      if (x.authRequired === false || x.plainAuthRequired === false) return { cls: "vs-bad", text: _t("no authentication") };
      if (x.authRequired === true) return { cls: "vs-ok", text: _t("authentication required") };
      return null;
    }
    if (x.authRequired === false) return { cls: x.clientCertRequested ? "vs-orange" : "vs-bad", text: _t("no authentication") };
    if (x.authRequired === true) return { cls: "vs-ok", text: _t("authentication required") };
    return null;
  }
  const dbNoAuth = (s) => (!!s.mongodb && (s.mongodb.authRequired === false || s.mongodb.plainAuthRequired === false)) ||
    (!!s.redis && s.redis.authRequired === false && !s.redis.clientCertRequested);
  const dbNoTls = (s) => [s.mongodb, s.redis].some((x) => !!x && (!x.tls || x.plaintext));
  function dbLife(kind, version) {
    const v = parseFloat(String(version || ""));
    if (isNaN(v)) return null;
    if (kind === "mongodb") {
      if (v < 6) return { cls: "vs-bad", text: _t("end of life") };
      if (v < 8) return { cls: "vs-orange", text: _t("nearing end of support") };
      return null;
    }
    return Math.floor(v) < 6 ? { cls: "vs-bad", text: _t("end of life") } : null;
  }
  function authCell(o) {
    return kvCellNode(_t("Authentication required"), o ? el("span", { class: "vstat " + o.cls, text: o.text }) : el("span", { class: "v-unk", text: "—" }));
  }
  function versionCell(kind, version) {
    const l = dbLife(kind, version);
    return kvCellNode(_t("Version"), version ? [el("span", { class: "mono", text: version + " " }), l ? dbPill(l) : null] : el("span", { class: "v-unk", text: "—" }));
  }
  function mongoBox(m) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(kvCellNode("TLS", dbPill(dbTransport(m))));
    g.appendChild(boolCell(_t("Unencrypted connections accepted"), !!m.plaintext, { good: false }));
    g.appendChild(boolCell(_t("Client certificate requested"), !!m.clientCertRequested, { good: null }));
    g.appendChild(authCell(dbAuth("mongodb", m)));
    if (m.plainAuthRequired === true || m.plainAuthRequired === false) g.appendChild(boolCell(_t("Authentication required (unencrypted)"), m.plainAuthRequired, { good: true }));
    g.appendChild(versionCell("mongodb", m.version));
    if (m.maxWireVersion) g.appendChild(textCell(_t("Wire version"), String(m.maxWireVersion), "mono"));
    if (m.mongos) g.appendChild(boolCell("mongos", true, { good: null, tip: _t("Sharded cluster router") }));
    if (m.databases) g.appendChild(textCell(_t("Databases visible without login"), fmtNum(m.databases), "v-bad"));
    const kv = kvList();
    kv.add(_t("Replica set"), m.replicaSet, "mono");
    kv.add(_t("Compression"), isArr(m.compression) ? chips(m.compression) : null);
    kv.add(_t("Authentication error"), m.authError, "mono wrap-any");
    return sub("MongoDB", null, g, kv,
      el("p", { class: "note", text: _t("Only the driver handshake and an anonymous listDatabases (outcome and count) are used; no data is read.") }),
      m.error ? el("p", { class: "error", text: _t("MongoDB error: {err}", { err: m.error }) }) : null);
  }
  function redisBox(r) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(kvCellNode("TLS", dbPill(dbTransport(r))));
    g.appendChild(boolCell(_t("Unencrypted connections accepted"), !!r.plaintext, { good: false }));
    g.appendChild(boolCell(_t("Client certificate requested"), !!r.clientCertRequested, { good: null }));
    g.appendChild(authCell(dbAuth("redis", r)));
    g.appendChild(boolCell(_t("Protected mode"), !!r.protectedMode, { good: null, tip: _t("Without a password, only loopback clients may run commands") }));
    g.appendChild(versionCell("redis", r.version));
    if (r.mode) g.appendChild(textCell(_t("Mode"), r.mode));
    const kv = kvList();
    kv.add(_t("Reply"), r.reply, "mono wrap-any");
    return sub(r.server || "Redis", null, g, kv,
      el("p", { class: "note", text: _t("Only PING (and INFO server when no password is set) are sent; no keys are read.") }),
      r.error ? el("p", { class: "error", text: _t("Redis error: {err}", { err: r.error }) }) : null);
  }

  // ------------------------------------------------- revocation / CT
  const isRevoked = (t) => !!t && !!t.revocation && ((!!t.revocation.ocsp && t.revocation.ocsp.status === "revoked") || (!!t.revocation.crl && !!t.revocation.crl.revoked));
  const revFailing = (t) => !!t && !!t.revocation && ((!!t.revocation.ocsp && !!t.revocation.ocsp.error) || (!!t.revocation.crl && !!t.revocation.crl.error));
  // ctState: "met" | "few" | "private" | null (no CT data)
  function ctState(t) {
    if (!t || !t.ct) return null;
    if (t.chainTrusted !== true) return "private";
    const c = t.ct;
    return (c.embedded || 0) >= (c.required || 0) || (c.tlsExtension || 0) >= 2 ? "met" : "few";
  }
  const OCSP_CLS = { good: "vs-ok", revoked: "vs-bad", unknown: "vs-orange" };
  const OCSP_TXT = { good: N_("good"), revoked: N_("revoked"), unknown: N_("unknown") };
  function nextUpdateNode(v) {
    const f = fmtDate(v);
    if (!f) return null;
    const past = Date.parse(v) < Date.now();
    return el("span", { class: past ? "v-bad" : "", text: f + (past ? " — " + _t("expired") : "") });
  }
  function sigNode(valid, err) {
    if (err) return el("span", { class: "v-bad", text: _t("invalid") + ": " + err });
    return valid ? el("span", { class: "v-good", text: _t("valid") }) : null;
  }
  function revocationBox(r) {
    const out = [];
    out.push(el("div", { class: "kv-grid" },
      boolCell(_t("OCSP stapled"), !!r.stapled, { good: r.mustStaple ? true : null }),
      boolCell("Must-Staple", !!r.mustStaple, { good: null, tip: _t("TLS Feature extension (status_request) in the certificate") })));
    if (r.mustStaple && !r.stapled) out.push(el("p", { class: "note v-bad", text: _t("The certificate requires OCSP stapling (Must-Staple) but the server did not staple a response: clients that enforce it will refuse the connection.") }));
    if (!r.issuerKnown) out.push(el("p", { class: "note dim-err", text: _t("Revocation not checked: issuer unavailable.") }));
    if (r.ocsp) {
      const o = r.ocsp, kv = kvList();
      kv.add(_t("Status"), o.status ? [el("span", { class: "vstat " + (OCSP_CLS[o.status] || "vs-na"), text: OCSP_TXT[o.status] ? _t(OCSP_TXT[o.status]) : o.status }),
        o.revokedAt ? el("span", { class: "v-bad", text: " " + _t("revoked {date}", { date: fmtDate(o.revokedAt) }) + (o.reason ? " (" + o.reason + ")" : "") }) : null] : null);
      kv.add(_t("Signed by"), o.signer ? _v("ocspsigner", o.signer) : null);
      kv.add(_t("Signature"), sigNode(o.signatureValid, o.signatureError));
      kv.add(_t("Produced"), fmtDate(o.producedAt) || null);
      kv.add(_t("Next update"), nextUpdateNode(o.nextUpdate));
      if (o.responseMs) kv.add(_t("Response time"), el("span", { class: o.responseMs > 2000 ? "v-warn" : "", text: fmtNum(o.responseMs) + " ms" }));
      kv.add("URL", o.url, "mono wrap-any");
      out.push(el("h5", { class: "mini-h", text: "OCSP" }), kv);
      if (o.error) out.push(el("p", { class: "error", text: _t("OCSP error: {err}", { err: o.error }) }));
    }
    if (r.crl) {
      const c = r.crl, kv = kvList();
      kv.add(_t("Status"), c.error && !c.entries && !c.size ? null : c.revoked
        ? [el("span", { class: "vstat vs-bad", text: _t("revoked") }), c.revokedAt ? el("span", { class: "v-bad", text: " " + _t("revoked {date}", { date: fmtDate(c.revokedAt) }) + (c.reason ? " (" + c.reason + ")" : "") }) : null]
        : el("span", { class: "vstat vs-ok", text: _t("not listed") }));
      if (c.entries || c.size) kv.add(_t("Entries"), fmtNum(c.entries || 0));
      if (c.size) kv.add(_t("Size"), fmtSize(c.size) + (c.fetchMs ? " · " + fmtNum(c.fetchMs) + " ms" : ""));
      kv.add(_t("Signature"), sigNode(c.signatureValid, c.signatureError));
      kv.add(_t("Next update"), nextUpdateNode(c.nextUpdate));
      kv.add("URL", c.url, "mono wrap-any");
      out.push(el("h5", { class: "mini-h", text: "CRL" }), kv);
      if (c.error) out.push(el("p", { class: "error", text: _t("CRL error: {err}", { err: c.error }) }));
    }
    return sub(_t("Revocation"), null, out);
  }
  function ctBox(t, key) {
    const c = t.ct;
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell(_t("Embedded SCTs"), fmtNum(c.embedded || 0)));
    g.appendChild(textCell(_t("SCTs in TLS handshake"), fmtNum(c.tlsExtension || 0)));
    g.appendChild(textCell(_t("Distinct logs"), fmtNum((c.logs || []).length)));
    if (c.required) g.appendChild(textCell(_t("Required"), _t("{n} for {d} days", { n: c.required, d: c.lifetimeDays || "?" }), "", _t("SCTs required by the Chrome / Apple CT policy for this certificate lifetime")));
    const st = ctState(t);
    const pill = st === "met" ? el("span", { class: "vstat vs-ok", text: _t("CT policy met") })
      : st === "few" ? el("span", { class: "vstat vs-orange", text: _t("too few SCTs") })
        : el("span", { class: "vstat vs-na", text: _t("private CA: CT not required") });
    const out = [el("p", { class: "pill-row" }, pill), g];
    const se = c.search;
    if (se) {
      out.push(el("h5", { class: "mini-h", text: _t("crt.sh: {domain}, last {n} days", { domain: se.domain || "", n: se.days || 0 }) + (se.total ? " · " + _n("{n} certificate", "{n} certificates", se.total) : "") }));
      if (isArr(se.issuers)) out.push(dataTable({
        key: key + ":crtsh", rows: se.issuers, cls: "crtsh-tbl",
        cols: [{ h: _t("Issuer"), get: (x) => x.issuer }, { h: _t("Certificates"), type: "num", first: "desc", get: (x) => x.count }],
        row: (x) => el("tr", null, td(x.issuer || "", "wrap-cell"), td(fmtNum(x.count || 0), "num nowrap")),
      }));
      if (se.error) out.push(el("p", { class: "note dim-err", text: _t("crt.sh search failed: {err}", { err: se.error }) }));
    }
    return sub(_t("Certificate Transparency"), null, out);
  }
  function pkiNodes(t, key) {
    const out = [];
    if (t.revocation) out.push(revocationBox(t.revocation));
    if (t.ct) out.push(ctBox(t, key));
    return out;
  }

  // ------------------------------------------------------------ CAA / DANE
  const errOnly = (o) => !!o && !!o.error && !o.found && !isArr(o.records);
  const daneMismatch = (d) => !!d && isArr(d.records) && !d.matched;
  const MAIL_PORTS = new Set([25, 465, 587]);
  function caaBox(c, key) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell(_t("CAA record found"), !!c.found, { good: true, bad: "warn" }));
    g.appendChild(textCell(_t("Found at"), c.foundAt, "mono"));
    g.appendChild(boolCell("DNSSEC", !!c.dnssec, { good: c.dnssec ? true : null, tip: _t("The resolver validated the answer (AD bit)") }));
    g.appendChild(kvCellNode(_t("Issuer allowed"), c.authorized === true ? el("span", { class: "v-good", text: _t("yes") })
      : c.authorized === false ? el("span", { class: "v-bad", text: _t("no") }) : el("span", { class: "v-unk", text: "—" }),
    _t("Whether the CAA set allows the CA that issued the served certificate")));
    const kv = kvList();
    kv.add(_t("Issuing CA domains"), isArr(c.issuerDomains) ? chips(c.issuerDomains) : null, null, _t("CAA identifiers of the CA that issued the served certificate"));
    const out = [g, kv];
    if (!c.found) out.push(el("p", { class: "note v-warn", text: _t("No CAA record — any CA may issue.") }));
    if (isArr(c.records)) {
      out.push(dataTable({
        key: key + ":caa", rows: c.records, cls: "caa-tbl",
        cols: [
          { h: _t("Tag"), get: (r) => r.tag },
          { h: _t("Value"), get: (r) => r.value },
          { h: _t("Critical"), type: "bool", get: (r) => !!r.critical },
        ],
        row: (r) => el("tr", null, td(r.tag || "", "mono nowrap"), td(r.value || "", "mono wrap-cell"),
          td(r.critical ? el("span", { class: "tag tag-active", text: _t("critical"), title: _t("Issuer critical flag: a CA that does not understand this tag must not issue") }) : "", "nowrap")),
      }));
    }
    if (c.error) out.push(el("p", { class: "error", text: _t("CAA error: {err}", { err: c.error }) }));
    return sub(["CAA ", c.name ? el("span", { class: "cnt mono", text: c.name }) : null], null, out);
  }
  const TLSA_USAGE = { 0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE" };
  const TLSA_SEL = { 0: N_("full certificate"), 1: "SPKI" };
  const TLSA_MATCH = { 0: N_("full data"), 1: "SHA-256", 2: "SHA-512" };
  function daneBox(d, key, port) {
    const recs = d.records || [];
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell("DNSSEC", !!d.dnssec, recs.length ? { good: true, tip: _t("TLSA records are only meaningful when DNSSEC-signed") } : { good: null }));
    if (recs.length) g.appendChild(boolCell(_t("Matches the served chain"), !!d.matched, { good: true }));
    const kv = kvList();
    kv.add(_t("Name"), d.name, "mono wrap-any");
    const out = [g, kv];
    if (!recs.length) out.push(el("p", { class: "note v-warn", text: _t("No TLSA records.") }));
    else {
      if (!d.dnssec) out.push(el("p", { class: "note v-bad", text: _t("The TLSA records are not DNSSEC-validated, so clients ignore them.") }));
      out.push(dataTable({
        key: key + ":tlsa", rows: recs, cls: "tlsa-tbl",
        cols: [
          { h: _t("Usage"), type: "num", get: (r) => r.usage },
          { h: _t("Selector"), type: "num", get: (r) => r.selector },
          { h: _t("Matching type"), type: "num", get: (r) => r.matchingType },
          { h: _t("Data") },
          { h: _t("Matches"), type: "bool", get: (r) => !!r.matches },
        ],
        row: (r) => {
          const data = String(r.data || "");
          // data-label feeds the stacked (card) layout on narrow screens
          const tdl = (label, content, cls, title) => el("td", { class: cls || null, title: title || null, attrs: { "data-label": label } }, content);
          return el("tr", { class: r.matches ? null : "row-bad" },
            tdl(_t("Usage"), r.usage + (TLSA_USAGE[r.usage] ? " " + TLSA_USAGE[r.usage] : ""), "nowrap"),
            tdl(_t("Selector"), r.selector + (TLSA_SEL[r.selector] ? " " + _t(TLSA_SEL[r.selector]) : ""), "nowrap"),
            tdl(_t("Matching type"), r.matchingType + (TLSA_MATCH[r.matchingType] ? " " + _t(TLSA_MATCH[r.matchingType]) : ""), "nowrap"),
            tdl(_t("Data"), data.length > 24 ? data.slice(0, 24) + "…" : data, "mono", data),
            tdl(_t("Matches"), el("span", { class: "vstat " + (r.matches ? "vs-ok" : "vs-bad"), text: r.matches ? _t("matches") : _t("no match") }), "nowrap"));
        },
      }));
    }
    if (d.error) out.push(el("p", { class: "error", text: _t("DANE error: {err}", { err: d.error }) }));
    return sub("DANE / TLSA", null, out);
  }
  function caaDaneNodes(s, key) {
    const out = [];
    if (s.caa) out.push(errOnly(s.caa) ? el("p", { class: "note dim-err", text: _t("CAA lookup failed: {err}", { err: s.caa.error }) }) : caaBox(s.caa, key));
    if (s.dane) {
      if (errOnly(s.dane)) out.push(el("p", { class: "note dim-err", text: _t("TLSA lookup failed: {err}", { err: s.dane.error }) }));
      else if (isArr(s.dane.records) || MAIL_PORTS.has(s.port)) out.push(daneBox(s.dane, key, s.port));
    }
    return out;
  }

  const IKE_REFUSED = new Set(); // service keys whose refused transforms are shown
  function ikeBox(k, key) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(kvCellNode(_t("Port"), [String(k.port || ""), k.natt ? el("span", { class: "tag tag-active", text: "NAT-T", title: _t("Probed with the RFC 3948 non-ESP marker") }) : null]));
    g.appendChild(boolCell("IKEv2", !!k.ikev2, { good: true, bad: "warn" }));
    g.appendChild(boolCell(_t("IKEv1 Main Mode"), !!k.ikev1MainMode, { good: false, tip: _t("IKEv1 is deprecated (RFC 9395)") }));
    g.appendChild(boolCell(_t("IKEv1 Aggressive"), !!k.ikev1Aggressive, { good: false, tip: _t("Aggressive mode exposes the identity and a crackable hash") }));
    g.appendChild(boolCell(_t("Aggressive + PSK"), !!k.ikev1AggressivePsk, { good: false, tip: _t("The response hash allows offline cracking of the pre-shared key") }));
    g.appendChild(textCell(_t("Preferred DH group"), k.preferredGroup, "mono"));
    g.appendChild(boolCell(_t("Cookie required"), !!k.cookieRequired, { good: null, tip: _t("DoS protection (anti-clogging cookie)") }));
    g.appendChild(boolCell(_t("Fragmentation"), !!k.fragmentation, { good: null, tip: _t("IKEv2 message fragmentation (RFC 7383)") }));
    g.appendChild(boolCell(_t("Intermediate exchange"), !!k.intermediateExchange, { good: null, tip: _t("RFC 9242 IKE_INTERMEDIATE (needed for large PQ key exchanges)") }));
    g.appendChild(textCell(_t("CERTREQ CAs"), String(k.certRequests || 0), null, _t("CA hashes the responder requests certificates for")));
    const out = [g];
    if (isArr(k.vendorIds)) out.push(el("div", { class: "algs-row" }, el("span", { class: "lbl", text: _t("Vendor IDs: ") }), chips(k.vendorIds)));
    if (isArr(k.transforms)) {
      const box = el("div");
      const nRef = k.transforms.filter((t) => !t.supported).length;
      const paint = () => {
        clear(box);
        const showRef = IKE_REFUSED.has(key);
        const rows = showRef ? k.transforms : k.transforms.filter((t) => t.supported);
        box.appendChild(el("div", { class: "toolbar slim" },
          el("span", { class: "no", text: _t("{n} of {total} transforms", { n: rows.length, total: k.transforms.length }) }),
          nRef ? el("button", {
            type: "button", class: "small-btn", text: showRef ? _t("Hide refused") : _t("Show refused ({n})", { n: nRef }), attrs: { "aria-pressed": String(showRef) },
            on: { click: () => { if (showRef) IKE_REFUSED.delete(key); else IKE_REFUSED.add(key); paint(); } },
          }) : null));
        box.appendChild(dataTable({
          key: key + ":ike", rows,
          cols: [
            { h: _t("Type"), get: (t) => t.type },
            { h: _t("Transform"), get: (t) => t.name },
            { h: _t("Key len"), type: "num", get: (t) => t.keyLength },
            { h: _t("Accepted"), type: "bool", get: (t) => !!t.supported },
            { h: _t("Strength"), type: "str", get: (t) => t.strength },
            { h: _t("Quantum"), type: "q", get: (t) => t.quantum },
            { h: _t("Note"), get: (t) => t.note },
          ],
          row: (t) => el("tr", { class: t.supported ? null : "row-dim" },
            td(_v("iketype", t.type) || "", "dim nowrap"),
            td(t.name || "", "mono", t.id !== undefined ? "ID " + t.id : null),
            td(t.keyLength ? String(t.keyLength) : "", "num"),
            td(acceptPill(!!t.supported, false), "nowrap"),
            td(strPill(t.strength)),
            td(qPill(t.quantum, "—")),
            td(t.note || "", "dim")),
        }));
      };
      paint();
      out.push(subCollapsible(_t("Transforms"), k.transforms.length, true, box));
    }
    if (k.error) out.push(el("p", { class: "error", text: _t("IKE error: {err}", { err: k.error }) }));
    return sub(_t("IKE / IPsec"), null, out);
  }

  function dnsServerBox(d) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(kvCellNode(_t("Transport"), el("span", { class: "pill-row" },
      el("span", { class: "proto " + (d.udp ? "proto-good" : "proto-off"), text: "UDP" }),
      el("span", { class: "proto " + (d.tcp ? "proto-good" : "proto-off"), text: "TCP" }))));
    g.appendChild(boolCell(_t("Recursive"), !!d.recursive, { good: null, tip: _t("Answers recursive queries") }));
    g.appendChild(boolCell(_t("Open resolver"), !!d.openResolver, { good: false, tip: _t("Recursion for anyone: usable for amplification DDoS") }));
    g.appendChild(boolCell(_t("Validates DNSSEC"), d.validatesDnssec === undefined ? null : d.validatesDnssec, { good: true, bad: "warn" }));
    g.appendChild(boolCell("EDNS", !!d.edns, { good: true, bad: "warn", tip: _t("EDNS(0) support") }));
    g.appendChild(textCell(_t("Version"), d.version, "mono", "version.bind answer (hide it to reduce information disclosure)"));
    return sub(_t("DNS server"), null, g, d.error && !d.zone ? el("p", { class: "error", text: _t("DNS error: {err}", { err: d.error }) }) : null);
  }

  const DNS_ALGS = { 1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448" };
  const dnsAlg = (n, name) => (name || DNS_ALGS[n] || "alg") + (n !== undefined ? " (" + n + ")" : "");
  function dnssecState(d) {
    if (d.secure) return { cls: "vs-ok", text: _t("secure"), tip: _t("DS → DNSKEY → RRSIG chain verified") };
    if (d.signed) return { cls: "vs-bad", text: _t("signed, not secure"), tip: _t("The zone is signed but the chain of trust does not validate") };
    return { cls: "vs-na", text: _t("unsigned"), tip: "No DNSSEC" };
  }
  function dnssecBox(d, key) {
    const st = dnssecState(d);
    const out = [];
    const kv = kvList();
    kv.add(_t("Zone"), d.zone, "mono");
    kv.add(_t("Resolver"), d.resolver || _t("system resolver"), d.resolver ? "mono" : null);
    kv.add(_t("Status"), el("span", { class: "pill-row" },
      el("span", { class: "vstat " + (d.signed ? "vs-ok" : "vs-na"), text: d.signed ? _t("signed") : _t("not signed") }),
      el("span", { class: "vstat " + st.cls, text: st.text, title: st.tip })));
    if (d.denial) {
      const den = String(d.denial).toUpperCase();
      if (den === "NSEC") {
        kv.add(_t("Denial of existence"), ["NSEC ", el("span", { class: "v-warn", text: _t("· zone walking possible"), title: _t("NSEC chains let anyone enumerate every name in the zone") })]);
      } else {
        const bad = (d.nsec3Iterations || 0) > 0 || !!d.nsec3Salt;
        kv.add(_t("Denial of existence"), [d.denial, el("span", { class: bad ? "v-warn" : "no", text: " · " + _t("iterations {n}", { n: d.nsec3Iterations || 0 }) + " · " + _t("salt {s}", { s: d.nsec3Salt ? d.nsec3Salt : _t("none") }), title: _t("RFC 9276: iterations should be 0 and the salt empty") }),
          d.nsec3OptOut ? el("span", { class: "no", text: _t(" · opt-out") }) : null]);
      }
    }
    out.push(kv);
    if (d.error) out.push(el("p", { class: "error", text: _t("DNSSEC error: {err}", { err: d.error }) }));
    if (isArr(d.keys)) {
      out.push(subCollapsible(_t("DNSKEY records"), d.keys.length, true, dataTable({
        key: key + ":dnskeys", rows: d.keys,
        cols: [
          { h: _t("Tag"), type: "num", get: (x) => x.keyTag },
          { h: _t("Role"), get: (x) => x.role },
          { h: _t("Algorithm"), get: (x) => dnsAlg(x.algorithm, x.algorithmName) },
          { h: _t("Bits"), type: "num", get: (x) => x.bits },
          { h: _t("Strength"), type: "str", get: (x) => x.strength },
          { h: _t("Quantum"), type: "q", get: (x) => x.quantum },
        ],
        row: (x) => el("tr", null,
          td(String(x.keyTag), "num mono", _t("flags {f}", { f: x.flags })),
          td(x.role || "", "nowrap"),
          td(dnsAlg(x.algorithm, x.algorithmName), "mono"),
          td(x.bits ? String(x.bits) : "", "num"),
          td(strPill(x.strength)),
          td(qPill(x.quantum, "—"))),
      })));
    }
    const algByTag = {};
    for (const x of d.keys || []) algByTag[x.algorithm] = x.algorithmName;
    if (isArr(d.ds)) {
      out.push(subCollapsible(_t("DS records (parent)"), d.ds.length, true, dataTable({
        key: key + ":ds", rows: d.ds,
        cols: [
          { h: _t("Tag"), type: "num", get: (x) => x.keyTag },
          { h: _t("Algorithm"), get: (x) => dnsAlg(x.algorithm, algByTag[x.algorithm]) },
          { h: _t("Digest"), get: (x) => x.digestName || String(x.digestType) },
          { h: _t("Matches DNSKEY"), type: "bool", get: (x) => !!x.matchesDnskey },
        ],
        row: (x) => el("tr", { class: x.matchesDnskey ? null : "row-bad" },
          td(String(x.keyTag), "num mono"),
          td(dnsAlg(x.algorithm, algByTag[x.algorithm]), "mono"),
          td([x.digestName || "", " ", el("span", { class: "no", text: "(" + x.digestType + ")" })], "nowrap"),
          td(tick(!!x.matchesDnskey, true, _t("DS matches a DNSKEY")))),
      })));
    }
    if (isArr(d.signatures)) {
      // DNSSEC signatures have their own (much shorter) limits:
      // --sig-expiry-warn / --sig-expiry-crit, default 3 and 1 days.
      const lim = { warn: 3, crit: 1 };
      const nBad = d.signatures.filter((x) => x.valid === false).length;
      out.push(subCollapsible(_t("Signatures (RRSIG)"), d.signatures.length + (nBad ? ", " + _t("{n} invalid", { n: nBad }) : ""), true, dataTable({
        key: key + ":rrsig", rows: d.signatures,
        cols: [
          { h: _t("Covers"), get: (x) => x.covers },
          { h: _t("Tag"), type: "num", get: (x) => x.keyTag },
          { h: _t("Algorithm"), get: (x) => dnsAlg(x.algorithm, algByTag[x.algorithm]) },
          { h: _t("Inception"), type: "date", get: (x) => x.inception },
          { h: _t("Expiration"), type: "date", get: (x) => x.expiration },
          { h: _t("Days left"), type: "num", get: (x) => x.daysLeft },
          { h: _t("Valid"), type: "bool", get: (x) => (x.valid === undefined || x.valid === null ? null : x.valid) },
          { h: _t("Error"), get: (x) => x.error },
        ],
        row: (x) => {
          const dl = x.daysLeft;
          const stt = typeof dl !== "number" ? "ok" : dl < 0 || dl < lim.crit ? "bad" : dl < lim.warn ? "warn" : "ok";
          return el("tr", { class: x.valid === false || x.error ? "row-bad" : null },
            td(x.covers || "", "mono nowrap"),
            td(String(x.keyTag), "num mono"),
            td(dnsAlg(x.algorithm, algByTag[x.algorithm]), "mono"),
            td(fmtDate(x.inception), "nowrap dim"),
            td(fmtDate(x.expiration), "nowrap"),
            td(daysShort(dl, stt), "num nowrap"),
            td(tick(x.valid === undefined || x.valid === null ? null : x.valid, true, _t("Signature verifies"))),
            td(x.error ? el("span", { class: "error", text: x.error }) : ""));
        },
      })));
    }
    if (isArr(d.nameservers)) {
      const cnt = {};
      for (const n of d.nameservers) if (n.serial) cnt[n.serial] = (cnt[n.serial] || 0) + 1;
      let major = null;
      for (const sr of Object.keys(cnt)) if (major === null || cnt[sr] > cnt[major]) major = sr;
      const differ = (n) => !!n.serial && major !== null && String(n.serial) !== major;
      const nDiff = d.nameservers.filter(differ).length;
      out.push(subCollapsible(_t("Nameservers"), d.nameservers.length + (nDiff ? ", " + _t("{n} out of sync", { n: nDiff }) : ""), true, dataTable({
        key: key + ":ns", rows: d.nameservers,
        cols: [
          { h: _t("Name"), get: (n) => n.name },
          { h: "IP", get: (n) => n.ip },
          { h: "UDP", type: "bool", get: (n) => !!n.udp },
          { h: "TCP", type: "bool", get: (n) => !!n.tcp },
          { h: _t("SOA serial"), type: "num", get: (n) => n.serial },
          { h: _t("Recursion"), type: "bool", title: _t("Answers recursive queries (should be off on authoritative servers)"), get: (n) => !!n.recursion },
          { h: _t("Error"), get: (n) => n.error },
        ],
        row: (n) => el("tr", { class: n.error ? "row-bad" : null },
          td(n.name || "", "mono"),
          td(n.ip || "", "mono dim"),
          td(tick(!!n.udp, true, "UDP")),
          td(tick(!!n.tcp, true, "TCP")),
          td(n.serial ? el("span", { class: differ(n) ? "serial-diff" : "", text: String(n.serial), title: differ(n) ? _t("Differs from the majority serial {s}", { s: major }) : "" }) : "", "num mono"),
          td(n.recursion ? el("span", { class: "no-bad", text: "✓ " + _t("open"), title: _t("Recursion enabled") }) : el("span", { class: "no", text: "✗" })),
          td(n.error ? el("span", { class: "error", text: n.error }) : "")),
      })));
    }
    return sub("DNSSEC", null, out);
  }

  // ---------------------------------------------------------------- service
  function protoLabel(s) {
    const p = s.protocol || "unknown";
    if (!PROTO_NAMES[p]) return _v("proto", p);
    if (p === "tls") return "TLS" + (s.tls && s.tls.starttls && s.tls.starttls !== "none" ? " (STARTTLS " + s.tls.starttls + ")" : "");
    return protoName(p);
  }
  function svcKey(s) { return (s.host || s.target || "") + ":" + s.port + "/" + (s.protocol || ""); }
  function certExpiryMeta(s) {
    if (typeof s.certDaysLeft !== "number") return null;
    const st = expiryState(s.certDaysLeft, s.findings);
    const d = s.certDaysLeft;
    const txt = d < 0 ? _n("cert expired {n} day ago", "cert expired {n} days ago", -d) : _n("cert {n} day left", "cert {n} days left", d);
    return el("span", { class: "days-" + st, text: "📅 " + txt, title: _t("Earliest-expiring certificate") + (s.certExpiry ? ": " + fmtDate(s.certExpiry) : "") });
  }
  function serviceCard(s, defaultOpen) {
    const w = worstOf(s.findings);
    const d = el("details", {
      class: "svc w-" + (w || "none"),
      dataset: { key: svcKey(s), filter: [s.target, s.host, s.ip, s.port, s.protocol, s.service, s.tlsVersion, s.grade].join(" ").toLowerCase() },
    });
    d.open = defaultOpen;
    const hostport = (s.host || s.target || "?") + ":" + s.port + (UDP_PROTOS.has(s.protocol) ? "/udp" : "");
    const meta = [];
    if (s.protocol === "tls" || (s.tls && PROTO_NAMES[s.protocol])) {
      if (s.protocol !== "tls") meta.push(protoPill(s.protocol));
      if (s.tlsVersion) meta.push(tlsPill(s.tlsVersion));
      else if (s.protocol === "tls") meta.push(el("span", { text: "TLS" }));
      if (s.tls && s.tls.starttls && s.tls.starttls !== "none" && !/starttls/i.test(s.service || "")) meta.push(el("span", { text: "STARTTLS " + s.tls.starttls }));
    } else if (s.protocol === "ssh") {
      meta.push(el("span", { class: "proto proto-ssh", text: "SSH" + (s.ssh && s.ssh.protoVersion ? " " + s.ssh.protoVersion : "") }));
    } else if (PROTO_NAMES[s.protocol]) {
      meta.push(protoPill(s.protocol));
      if (s.ike) {
        if (s.ike.natt) meta.push(el("span", { class: "tag tag-active", text: "NAT-T" }));
        if (s.ike.ikev1MainMode || s.ike.ikev1Aggressive) meta.push(el("span", { class: "vstat vs-bad", text: "IKEv1", title: _t("IKEv1 enabled (deprecated)") }));
      }
      if (s.dns && (s.dns.zone || s.protocol === "dnssec")) { const st = dnssecState(s.dns); meta.push(el("span", { class: "vstat " + st.cls, text: st.text, title: st.tip })); }
      if (s.dns && s.dns.openResolver) meta.push(el("span", { class: "vstat vs-bad", text: _t("open resolver") }));
      if (s.smb) {
        if (s.smb.maxDialect) meta.push(el("span", { class: "mono", text: s.smb.maxDialect }));
        if (s.smb.smb1) meta.push(el("span", { class: "vstat vs-bad", text: "SMBv1", title: _t("SMB 1 is the protocol attacked by EternalBlue / WannaCry") }));
        if (!s.smb.signingRequired) meta.push(el("span", { class: "vstat vs-warn", text: _t("signing not required") }));
      }
      if (s.kerberos) {
        if (s.kerberos.realm) meta.push(el("span", { class: "mono", text: s.kerberos.realm }));
        if (s.kerberos.preauthRequired === false) meta.push(el("span", { class: "vstat vs-bad", text: _t("AS-REP roastable") }));
        if (krbWeak(s.kerberos)) meta.push(el("span", { class: "vstat vs-bad", text: "RC4/DES" }));
      }
    } else {
      meta.push(el("span", { text: _v("proto", s.protocol || "unknown") }));
    }
    if (s.quic) {
      if (s.quic.alpn) meta.push(el("span", { class: "mono", text: s.quic.alpn, title: "ALPN" }));
      if ((s.quic.versions || []).some((v) => /draft|google|gquic/i.test(v))) meta.push(el("span", { class: "vstat vs-warn", text: _t("pre-standard QUIC"), title: _t("Pre-standard QUIC version") }));
      if (s.quic.retry) meta.push(el("span", { class: "tag tag-active", text: "Retry", title: _t("The server asked for address validation with a Retry packet") }));
    }
    if (s.wireguard) {
      if (s.wireguard.state) meta.push(wgStatePill(s.wireguard.state));
      if (s.wireguard.authenticated) meta.push(s.wireguard.psk
        ? el("span", { class: "vstat vs-ok", text: "PSK", title: _t("yes — post-quantum mitigation") })
        : el("span", { class: "vstat vs-warn", text: _t("no PSK"), title: _t("A preshared key is WireGuard's only protection against a future quantum computer") }));
    }
    if (isRevoked(s.tls)) meta.push(el("span", { class: "vstat vs-bad", text: _t("REVOKED"), title: _t("The certificate has been revoked by its CA") }));
    if (s.tls && s.tls.revocation && s.tls.revocation.ocsp && s.tls.revocation.ocsp.error) meta.push(el("span", { class: "vstat vs-orange", text: _t("OCSP down"), title: s.tls.revocation.ocsp.error }));
    if (ctState(s.tls) === "few") meta.push(el("span", { class: "vstat vs-orange", text: _t("too few SCTs") }));
    if (s.caa && s.caa.authorized === false) meta.push(el("span", { class: "vstat vs-bad", text: "CAA ✗", title: _t("The CAA records do not allow the CA that issued the certificate") }));
    if (s.dane && isArr(s.dane.records)) meta.push(s.dane.matched
      ? el("span", { class: "vstat vs-ok", text: "DANE", title: _t("A TLSA record matches the served chain") })
      : el("span", { class: "vstat vs-bad", text: _t("DANE mismatch"), title: _t("No TLSA record matches the served chain") }));
    for (const [kind, x] of [["mongodb", s.mongodb], ["redis", s.redis]]) {
      if (!x) continue;
      if (kind === "redis" && x.server && x.server !== "Redis") meta.push(el("span", { class: "mono", text: x.server }));
      const l = dbLife(kind, x.version);
      if (x.version) meta.push(el("span", { class: "vstat " + (l ? l.cls : "vs-na"), text: x.version, title: l ? l.text : null }));
      meta.push(dbPill(dbTransport(x)));
      const a = dbAuth(kind, x);
      if (a) meta.push(dbPill(a));
    }
    if (s.mssql) {
      if (s.mssql.product || s.mssql.major) meta.push(mssqlProductPill(s.mssql));
      meta.push(mssqlEncPill(s.mssql));
      if (s.mssql.strictOnly) meta.push(el("span", { class: "vstat vs-ok", text: _t("strict (TDS 8.0) only") }));
    }
    if (s.radsec && !s.radsec.clientCertRequested) meta.push(el("span", { class: "vstat vs-bad", text: _t("no client certificate") }));
    if (s.radsec && s.radsec.radius11) meta.push(el("span", { class: "tag tag-active", text: "RADIUS/1.1" }));
    if (s.ldap) {
      if (s.protocol !== "ldap") meta.push(protoPill("ldap"));
      if (s.protocol === "ldap" && !s.ldap.startTls) meta.push(el("span", { class: "vstat vs-bad", text: _t("no StartTLS") }));
      if (s.ldap.activeDirectory) meta.push(el("span", { class: "tag tag-active", text: "AD" }));
    }
    if (s.vnc) {
      const worst = (s.vnc.security || []).reduce((a, x) => ((VNC_RANK[x.rating] || 0) > (VNC_RANK[a] || 0) ? x.rating : a), "");
      if (s.vnc.version) meta.push(el("span", { class: "mono", text: "RFB " + s.vnc.version }));
      if (worst) meta.push(vncRatingPill(worst));
    }
    if (s.nts && typeof s.nts.cookies === "number" && s.nts.cookies < 8) meta.push(el("span", { class: "vstat " + (s.nts.cookies ? "vs-warn" : "vs-bad"), text: _n("{n} cookie", "{n} cookies", s.nts.cookies) }));
    if (s.ipmi) {
      if (s.ipmi.ipmi20) meta.push(el("span", { class: "vstat vs-warn", text: "IPMI 2.0", title: _t("RAKP exposes password hashes, CVE-2013-4786 — advisory, not tested") }));
      if (ipmiAnon(s.ipmi)) meta.push(el("span", { class: "vstat vs-bad", text: _t("anonymous login") }));
    }
    if (s.openvpn && s.openvpn.responded) meta.push(el("span", { class: "vstat vs-warn", text: _t("no tls-auth / tls-crypt"), title: _t("yes — control channel not HMAC-protected") }));
    if (s.snmp) {
      const comm = (s.snmp.v1Communities || []).concat(s.snmp.v2cCommunities || []);
      if (comm.length) meta.push(el("span", { class: "vstat vs-bad", text: _t("community: {c}", { c: comm.join(", ") }) }));
      if (s.snmp.v3) meta.push(el("span", { class: "tag tag-active", text: "SNMPv3" }));
    }
    meta.push(certExpiryMeta(s));
    // count pills cover low..critical; show a single pill when the worst is only info/ok
    if (w && sevRank(w) < 2) meta.push(el("span", { title: _t("Worst finding") }, sevPill(w)));
    meta.push(...sevCountPills(s.findings));
    const nv = vulnCount(s);
    if (nv) meta.push(el("span", { class: "vstat vs-bad", text: _n("{n} vulnerability", "{n} vulnerabilities", nv), title: _t("Confirmed vulnerabilities") }));
    const nch = changedCount(s);
    if (nch) {
      const serious = svcCerts(s).some((c) => changeSerious(c.change));
      meta.push(el("span", { class: "badge chg " + (serious ? "ch-bad" : "ch-warn"), text: _n("{n} cert changed", "{n} certs changed", nch), title: _t("Certificates / host keys that differ from the previous check") }));
    }
    if (s.quantum && s.quantum.keyExchange) meta.push(el("span", { title: _t("Key exchange quantum readiness") }, qPill(s.quantum.keyExchange)));
    if (s.ip && s.ip !== s.host) meta.push(el("span", { class: "mono", text: s.ip, title: _t("IP address") }));
    if (s.duration) meta.push(el("span", { text: "⏱ " + s.duration, title: _t("Scan duration") }));
    if (s.error) meta.push(el("span", { class: "error", text: s.error }));
    d.appendChild(el("summary", null,
      gradeBlock(s.grade, s.gradeIfTrusted),
      el("div", { class: "svc-title" },
        el("div", { class: "svc-name" }, hostport, s.service ? el("span", { class: "svc-service", text: " · " + s.service }) : " · " + protoLabel(s)),
        s.target && s.target !== hostport && s.target !== s.host ? el("div", { class: "svc-meta", text: _t("target: {t}", { t: s.target }) }) : null,
        el("div", { class: "svc-meta" }, meta),
        isArr(s.gradeCaps) ? el("div", { class: "caps" }, el("span", { class: "caps-l", text: _t("Grade limited by:") }),
          el("ul", null, s.gradeCaps.map((x) => el("li", { text: x })))) : null)));
    // body is built lazily on first open to keep large scans fast
    let built = false;
    const key = svcKey(s);
    const build = () => {
      if (built) return;
      built = true;
      const body = el("div", { class: "svc-body" });
      if (s.error) body.appendChild(el("p", { class: "error", text: _t("Error: {err}", { err: s.error }) }));
      body.appendChild(quantumBox(s.quantum) || document.createTextNode(""));
      if (isArr(s.findings)) body.appendChild(subCollapsible(_t("Findings"), s.findings.length, true, findingsTable(s.findings, key)));
      if (s.rdp) body.appendChild(rdpBox(s.rdp, key));
      if (s.ike) body.appendChild(ikeBox(s.ike, key));
      if (s.dns && (s.protocol === "dns" || !s.dns.zone)) body.appendChild(dnsServerBox(s.dns));
      if (s.dns && (s.dns.zone || s.protocol === "dnssec")) body.appendChild(dnssecBox(s.dns, key));
      if (s.smb) body.appendChild(smbBox(s.smb, key));
      if (s.kerberos) body.appendChild(krbBox(s.kerberos, key));
      if (s.snmp) body.appendChild(snmpBox(s.snmp));
      if (s.openvpn) body.appendChild(ovpnBox(s.openvpn));
      if (s.wireguard) body.appendChild(wgBox(s.wireguard));
      if (s.quic) body.appendChild(quicBox(s.quic, key));
      if (s.nts) body.appendChild(ntsBox(s.nts));
      if (s.ldap) body.appendChild(ldapBox(s.ldap));
      if (s.mssql) body.appendChild(mssqlBox(s.mssql));
      if (s.mongodb) body.appendChild(mongoBox(s.mongodb));
      if (s.redis) body.appendChild(redisBox(s.redis));
      if (s.radsec) body.appendChild(radsecBox(s.radsec));
      if (s.vnc) body.appendChild(vncBox(s.vnc, key));
      if (s.ipmi) body.appendChild(ipmiBox(s.ipmi));
      if (s.tls && isArr(s.tls.vulnerabilities)) {
        const vs = s.tls.vulnerabilities;
        const nInc = vs.filter((v) => v.status === "inconclusive").length;
        body.appendChild(subCollapsible(
          [_t("Vulnerabilities") + " ", nv ? el("span", { class: "vstat vs-bad", text: _n("{n} vulnerability", "{n} vulnerabilities", nv) }) : el("span", { class: "vstat vs-ok", text: _t("none vulnerable") })],
          vs.length + (nInc ? ", " + _t("{n} inconclusive", { n: nInc }) : ""), true, vulnTable(vs, key)));
      }
      if (s.tls) appendKids(body, tlsSection(s.tls, key));
      if (s.ssh) appendKids(body, sshSection(s.ssh, key));
      if (s.tls) appendKids(body, pkiNodes(s.tls, key));
      appendKids(body, caaDaneNodes(s, key));
      d.appendChild(body);
    };
    if (d.open) build();
    d.addEventListener("toggle", () => { if (d.open) build(); });
    return d;
  }

  // ------------------------------------------------------------------ files
  function fileCard(f, defaultOpen) {
    const items = f.items || [];
    const all = [];
    for (const it of items) for (const x of it.findings || []) all.push(x);
    const w = worstOf(all);
    const d = el("details", { class: "svc w-" + (isArr(f.errors) && !items.length ? "high" : (w || "none")), dataset: { key: "file:" + f.name, filter: [f.name, f.format].join(" ").toLowerCase() } });
    d.open = defaultOpen;
    const meta = [];
    if (f.format) meta.push(el("span", { text: f.format }));
    meta.push(el("span", { text: fmtSize(f.size) }));
    meta.push(el("span", { text: _n("{n} item", "{n} items", items.length) }));
    if (w && sevRank(w) < 2) meta.push(sevPill(w));
    meta.push(...sevCountPills(all));
    if (isArr(f.errors)) meta.push(el("span", { class: "error", text: _n("{n} error", "{n} errors", f.errors.length) }));
    d.appendChild(el("summary", null,
      el("span", { class: "grade grade-none", text: "📄", attrs: { "aria-hidden": "true" } }),
      el("div", { class: "svc-title" }, el("div", { class: "svc-name", text: f.name || _t("(unnamed)") }), el("div", { class: "svc-meta" }, meta))));
    const body = el("div", { class: "svc-body" });
    if (isArr(f.errors)) body.appendChild(el("ul", { class: "plain" }, f.errors.map((e) => el("li", { class: "error", text: e }))));
    if (!items.length && !isArr(f.errors)) body.appendChild(el("p", { class: "empty", text: _t("No certificates or keys recognised.") }));
    items.forEach((it, i) => body.appendChild(certCard(it, { key: "file:" + f.name + "#" + i })));
    d.appendChild(body);
    return d;
  }

  // ------------------------------------------------------------------- mail
  const MODE_CLS = { enforce: "mode-good", testing: "mode-warn", none: "mode-bad" };
  function mtaModePill(mode) {
    const m = mode || "";
    return el("span", {
      class: "badge " + (MODE_CLS[m] || "mode-bad"), text: m ? "MTA-STS " + _v("mtamode", m) : _t("no MTA-STS"),
      title: m === "enforce" ? _t("Senders must use verified TLS") : m === "testing" ? _t("Policy published but only reported, not enforced") : _t("No enforced MTA-STS policy: STARTTLS can be stripped"),
    });
  }
  function mailCard(m, defaultOpen) {
    const w = worstOf(m.findings);
    const d = el("details", { class: "svc w-" + (m.error && !w ? "high" : (w || "none")), dataset: { key: "mail:" + m.domain, filter: ["mail", m.domain].concat(m.mx || []).join(" ").toLowerCase() } });
    d.open = defaultOpen;
    const meta = [mtaModePill(m.mtaStsMode),
      el("span", { class: "badge " + (m.tlsRpt ? "mode-good" : "mode-warn"), text: m.tlsRpt ? "TLS-RPT" : _t("no TLS-RPT"), title: _t("SMTP TLS reporting (RFC 8460)") }),
      el("span", { text: (m.mx || []).length + " MX" })];
    if (w && sevRank(w) < 2) meta.push(sevPill(w));
    meta.push(...sevCountPills(m.findings));
    if (m.error) meta.push(el("span", { class: "error", text: m.error }));
    d.appendChild(el("summary", null,
      el("span", { class: "grade grade-none", text: "✉", attrs: { "aria-hidden": "true" } }),
      el("div", { class: "svc-title" }, el("div", { class: "svc-name" }, m.domain || "?", el("span", { class: "svc-service", text: " · " + _t("mail policy") })), el("div", { class: "svc-meta" }, meta))));
    const body = el("div", { class: "svc-body" });
    if (m.error) body.appendChild(el("p", { class: "error", text: _t("Error: {err}", { err: m.error }) }));
    const kv = kvList();
    kv.add(_t("MX hosts"), isArr(m.mx) ? chips(m.mx) : el("span", { class: "no", text: _t("none found") }));
    kv.add(_t("MTA-STS mode"), mtaModePill(m.mtaStsMode));
    kv.add(_t("MTA-STS record"), m.mtaStsTxt, "mono", "_mta-sts TXT record");
    kv.add(_t("Policy MX"), isArr(m.mtaStsMx) ? chips(m.mtaStsMx) : null, null, "mx: patterns in the MTA-STS policy file");
    if (m.mtaStsMaxAge) kv.add(_t("Policy max-age"), fmtNum(m.mtaStsMaxAge) + " s (" + _n("{n} day", "{n} days", Math.floor(m.mtaStsMaxAge / 86400)) + ")");
    kv.add("TLS-RPT", m.tlsRpt || el("span", { class: "v-warn", text: _t("not published") }), m.tlsRpt ? "mono" : null, "_smtp._tls TXT record");
    body.appendChild(kv);
    if (isArr(m.findings)) body.appendChild(subCollapsible(_t("Findings"), m.findings.length, true, findingsTable(m.findings, "mail:" + m.domain)));
    d.appendChild(body);
    return d;
  }

  // ----------------------------------------------------------------- stats
  // computeStats mirrors model.ScanResult.Finalize for partial results.
  function computeStats(r) {
    const st = { services: 0, byProtocol: {}, byTlsVersion: {}, byBestTls: {}, byGrade: {}, bySeverity: {}, pqKeyExchange: 0, vulnerable: {}, expired: 0, expiringSoon: 0 };
    const inc = (m, k) => { m[k] = (m[k] || 0) + 1; };
    const all = [];
    for (const s of r.services || []) {
      st.services++;
      inc(st.byProtocol, s.protocol || "unknown");
      if (s.grade) inc(st.byGrade, s.grade);
      if (s.tlsVersion) inc(st.byBestTls, s.tlsVersion);
      if (s.tls) {
        for (const p of s.tls.protocols || []) if (p.supported) inc(st.byTlsVersion, p.name);
        for (const v of s.tls.vulnerabilities || []) if (v.status === "vulnerable") inc(st.vulnerable, v.name);
      }
      if (s.quantum && s.quantum.keyExchange && s.quantum.keyExchange !== "quantum-vulnerable") st.pqKeyExchange++;
      if (typeof s.certDaysLeft === "number" && s.certDaysLeft < 0) st.expired++;
      all.push(...(s.findings || []));
    }
    for (const m of r.mail || []) all.push(...(m.findings || []));
    for (const f of r.files || []) for (const it of f.items || []) {
      all.push(...(it.findings || []));
      if (typeof it.daysLeft === "number" && it.daysLeft < 0) st.expired++;
    }
    for (const f of all) {
      inc(st.bySeverity, f.severity || "info");
      if (f.category === "expiry" && !["critical", "ok", "info"].includes(f.severity)) st.expiringSoon++;
    }
    return st;
  }

  // ---------------------------------------------------------- whole result
  // Summary tiles double as filters: each tile definition carries predicates
  // for services (svc), file items (item) and mail domains (mail). A kind
  // without a predicate is hidden while that tile filter is active.
  const PQ_OK = (q) => q === "pq-hybrid" || q === "post-quantum";
  // missingInt: the server omits intermediates (AIA-fetched copies are
  // reported, or a "chain" finding says so; titles may come back translated).
  const missingInt = (s) => (!!s.tls && isArr(s.tls.missingIntermediates)) ||
    (s.findings || []).some((f) => f.category === "chain" && /^(missing intermediate|incomplete|saknat? mellancertifikat|ofullständig)/i.test(f.title || ""));
  const hasSev = (findings, sev) => (findings || []).some((f) => (f.severity || "info") === sev);
  const expirySoon = (findings) => (findings || []).some((f) => f.category === "expiry" && (f.severity === "medium" || f.severity === "high"));
  const PROTO_TILE = { quic: "QUIC / HTTP/3" };
  function tileDefs(r) {
    const svcs = r.services || [], files = r.files || [], mail = r.mail || [];
    const S = r.stats || computeStats(r);
    const defs = [];
    const add = (d) => { defs.push(d); return d; };
    if (svcs.length) {
      add({ id: "svc", n: svcs.length, label: N_("services"), svc: () => true });
      const byP = S.byProtocol || {};
      let known = 0;
      for (const p of Object.keys(PROTO_NAMES)) {
        const n = byP[p] || 0;
        known += n;
        if (n && p !== "ipmi" && p !== "ldap") add({ id: "proto:" + p, n, label: PROTO_TILE[p] || PROTO_NAMES[p], raw: true, tip: () => _n("{n} service detected as {p}", "{n} services detected as {p}", n, { p: PROTO_NAMES[p] }), svc: (s) => s.protocol === p });
      }
      const other = svcs.length - known;
      if (other) add({ id: "proto:other", n: other, label: N_("closed / other"), tip: N_("Closed or disabled ports, errors or unknown protocols"), svc: (s) => !PROTO_NAMES[s.protocol] });
      const tls = svcs.filter((s) => s.tls).length;
      const ikes = svcs.filter((s) => s.ike);
      if (ikes.length) {
        const pr = (s) => !!s.ike && !!(s.ike.ikev1MainMode || s.ike.ikev1Aggressive);
        const n = svcs.filter(pr).length;
        add({ id: "ikev1", n, label: N_("IKEv1 enabled"), tip: N_("IKE responders still answering IKEv1 (deprecated by RFC 9395)"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.smb)) {
        const v1 = (s) => !!s.smb && !!s.smb.smb1, ns = (s) => !!s.smb && !s.smb.signingRequired;
        const n1 = svcs.filter(v1).length, n2 = svcs.filter(ns).length;
        add({ id: "smbv1", n: n1, label: N_("SMBv1 enabled"), tip: N_("SMB servers still accepting SMB 1 (EternalBlue / WannaCry class)"), cls: n1 ? "stat-bad" : "stat-good", svc: v1 });
        add({ id: "smb-nosign", n: n2, label: N_("SMB signing not required"), tip: N_("SMB servers that do not require signing (NTLM relay possible)"), cls: n2 ? "stat-warn" : "stat-good", svc: ns });
      }
      if (svcs.some((s) => s.snmp)) {
        const pr = (s) => snmpOpen(s.snmp);
        const n = svcs.filter(pr).length;
        add({ id: "snmp-open", n, label: N_("SNMP v1/v2c open"), tip: N_("SNMP agents accepting a v1/v2c community string (clear-text password)"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.openvpn)) {
        const pr = (s) => !!s.openvpn && !!s.openvpn.responded;
        const n = svcs.filter(pr).length;
        add({ id: "ovpn-noauth", n, label: N_("OpenVPN without tls-auth/tls-crypt"), tip: N_("OpenVPN servers answering unauthenticated control-channel packets"), cls: n ? "stat-warn" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.tls && s.tls.revocation)) {
        const rv = (s) => isRevoked(s.tls), rf = (s) => revFailing(s.tls);
        const n1 = svcs.filter(rv).length, n2 = svcs.filter(rf).length;
        add({ id: "revoked", n: n1, label: N_("Revoked certificates"), tip: N_("Services serving a certificate that OCSP or the CRL reports as revoked"), cls: n1 ? "stat-bad" : "stat-good", svc: rv });
        add({ id: "rev-failing", n: n2, label: N_("Revocation endpoints failing"), tip: N_("OCSP responders or CRL distribution points that could not be queried"), cls: n2 ? "stat-warn" : "stat-good", svc: rf });
      }
      if (svcs.some((s) => s.tls && s.tls.ct)) {
        const pr = (s) => ctState(s.tls) === "few";
        const n = svcs.filter(pr).length;
        add({ id: "ct-few", n, label: N_("Too few SCTs"), tip: N_("Publicly trusted certificates without enough Signed Certificate Timestamps for the browser CT policies"), cls: n ? "stat-warn" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.caa)) {
        const na = (s) => !!s.caa && s.caa.authorized === false, nc = (s) => !!s.caa && s.caa.found === false && !s.caa.error;
        const n1 = svcs.filter(na).length, n2 = svcs.filter(nc).length;
        add({ id: "caa-unauth", n: n1, label: N_("CAA not authorizing issuer"), tip: N_("Services whose certificate was issued by a CA the domain's CAA records do not allow"), cls: n1 ? "stat-bad" : "stat-good", svc: na });
        add({ id: "caa-none", n: n2, label: N_("No CAA"), tip: N_("Host names without CAA records: any CA may issue certificates for them"), cls: n2 ? "stat-warn" : "stat-good", svc: nc });
      }
      if (svcs.some((s) => s.dane && isArr(s.dane.records))) {
        const pr = (s) => daneMismatch(s.dane);
        const n = svcs.filter(pr).length;
        add({ id: "dane-mismatch", n, label: N_("DANE mismatch"), tip: N_("Services whose TLSA records do not match the served certificate chain"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.mongodb || s.redis)) {
        const n1 = svcs.filter(dbNoAuth).length, n2 = svcs.filter(dbNoTls).length;
        const hard = svcs.some((s) => [s.mongodb, s.redis].some((x) => !!x && !x.tls));
        add({ id: "db-noauth", n: n1, label: N_("Databases without authentication"), tip: N_("MongoDB / Redis servers that answer without credentials"), cls: n1 ? "stat-bad" : "stat-good", svc: dbNoAuth });
        add({ id: "db-notls", n: n2, label: N_("Databases without required TLS"), tip: N_("MongoDB / Redis servers that accept unencrypted connections"), cls: n2 ? (hard ? "stat-bad" : "stat-warn") : "stat-good", svc: dbNoTls });
      }
      if (svcs.some((s) => s.mssql)) {
        const pr = (s) => mssqlWeak(s.mssql);
        const n = svcs.filter(pr).length;
        add({ id: "mssql-noenc", n, label: N_("SQL Server without forced encryption"), tip: N_("SQL Server instances that only encrypt the login or do not support encryption"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.radsec)) {
        const pr = (s) => !!s.radsec && !s.radsec.clientCertRequested;
        const n = svcs.filter(pr).length;
        add({ id: "radsec-nocert", n, label: N_("RadSec without client cert"), tip: N_("RadSec servers that do not request a client certificate (RFC 6614 requires mutual TLS)"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.vnc)) {
        const pr = (s) => vncWeak(s.vnc);
        const n = svcs.filter(pr).length;
        add({ id: "vnc-weak", n, label: N_("VNC without auth / unencrypted"), tip: N_("VNC servers offering no authentication or only the weak, unencrypted VNC password scheme"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.ldap)) {
        const pr = (s) => s.protocol === "ldap";
        const n = svcs.filter(pr).length;
        add({ id: "ldap-plain", n, label: N_("LDAP without StartTLS"), tip: N_("LDAP servers that do not offer StartTLS (binds travel in clear text)"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      if (byP.ipmi) {
        const pr = (s) => s.protocol === "ipmi";
        add({ id: "ipmi", n: byP.ipmi, label: N_("IPMI exposed"), tip: N_("IPMI (BMC) interfaces reachable on UDP 623"), cls: "stat-bad", svc: pr });
        const an = (s) => ipmiAnon(s.ipmi);
        const n = svcs.filter(an).length;
        add({ id: "ipmi-anon", n, label: N_("IPMI anonymous login"), tip: N_("BMCs allowing anonymous login or null user names"), cls: n ? "stat-bad" : "stat-good", svc: an });
      }
      if (svcs.some((s) => s.wireguard && s.wireguard.authenticated)) {
        const pr = (s) => !!s.wireguard && !!s.wireguard.authenticated && !s.wireguard.psk;
        const n = svcs.filter(pr).length;
        add({ id: "wg-nopsk", n, label: N_("WireGuard without PSK"), tip: N_("WireGuard peers verified without a preshared key (no post-quantum protection)"), cls: n ? "stat-warn" : "stat-good", svc: pr });
      }
      if (svcs.some((s) => s.kerberos)) {
        const wk = (s) => krbWeak(s.kerberos), ar = (s) => !!s.kerberos && s.kerberos.preauthRequired === false;
        const n1 = svcs.filter(wk).length, n2 = svcs.filter(ar).length;
        add({ id: "krb-weak", n: n1, label: N_("Kerberos RC4/DES"), tip: N_("KDCs accepting RC4-HMAC or DES encryption types"), cls: n1 ? "stat-bad" : "stat-good", svc: wk });
        add({ id: "asrep", n: n2, label: N_("AS-REP roastable"), tip: N_("Principals without Kerberos pre-authentication (offline password cracking)"), cls: n2 ? "stat-bad" : "stat-good", svc: ar });
      }
      const isZone = (s) => !!s.dns && !!(s.dns.zone || s.protocol === "dnssec");
      if (svcs.some(isZone)) {
        const pr = (s) => isZone(s) && !(s.dns.signed && s.dns.secure);
        const n = svcs.filter(pr).length;
        add({ id: "dnssec-insecure", n, label: N_("DNSSEC insecure"), tip: N_("Zones that are unsigned or whose chain of trust does not validate"), cls: n ? "stat-bad" : "stat-good", svc: pr });
      }
      const by = S.byTlsVersion || {}, best = S.byBestTls || {};
      for (const v of TLS_VERSIONS) {
        const n = by[v] || 0;
        const legacy = tlsRank(v) <= 3;
        if (!n && (legacy || !tls)) continue;
        add({
          id: "tlsv:" + v, n, label: v, raw: true,
          tip: () => _n("{n} service accepts {v}", "{n} services accept {v}", n, { v }) + "; " + _n("{n} has it as its newest version", "{n} have it as their newest version", best[v] || 0),
          cls: n ? (tlsRank(v) <= 1 ? "stat-bad" : legacy ? "stat-warn" : "stat-good") : "",
          svc: (s) => !!s.tls && (s.tls.protocols || []).some((p) => p.supported && p.name === v),
        });
      }
      if (tls) {
        const n = svcs.filter(missingInt).length;
        add({ id: "missing-int", n, label: N_("missing intermediates"), tip: N_("TLS services that do not send their intermediate certificate(s)"), cls: n ? "stat-warn" : "stat-good", svc: missingInt });
      }
      const pq = typeof S.pqKeyExchange === "number" ? S.pqKeyExchange : 0;
      const kexSvcs = svcs.filter((s) => !!s.quantum && !!s.quantum.keyExchange).length;
      if (kexSvcs) add({ id: "pq", n: pq, shown: () => fmtNum(pq) + "/" + fmtNum(kexSvcs), label: N_("PQ key exchange"), tip: N_("Services (TLS, SSH, IKE, QUIC, WireGuard) offering a hybrid or post-quantum key exchange"), cls: pq ? "stat-good" : "stat-warn", svc: (s) => !!s.quantum && PQ_OK(s.quantum.keyExchange) });
      if (tls) {
        const vs = svcs.filter((s) => vulnCount(s) > 0).length;
        const names = Object.keys(S.vulnerable || {}).map((k) => k + ": " + S.vulnerable[k]).join(", ");
        add({ id: "vuln", n: vs, label: N_("vulnerable"), tip: () => _t("Services with at least one confirmed vulnerability") + (names ? " — " + names : ""), cls: vs ? "stat-bad" : "stat-good", svc: (s) => vulnCount(s) > 0 });
      }
    }
    if (svcs.length || files.length) {
      add({ id: "expired", n: S.expired || 0, label: N_("expired certs"), tip: N_("Expired certificates"), cls: S.expired ? "stat-bad" : "", svc: (s) => typeof s.certDaysLeft === "number" && s.certDaysLeft < 0, item: (it) => typeof it.daysLeft === "number" && it.daysLeft < 0 });
      add({ id: "expiring", n: S.expiringSoon || 0, label: N_("expiring soon"), tip: N_("Certificates within the expiry warning / critical limits"), cls: S.expiringSoon ? "stat-warn" : "", svc: (s) => expirySoon(s.findings), item: (it) => expirySoon(it.findings) });
      const certs = [];
      for (const s of svcs) certs.push(...svcCerts(s));
      for (const f of files) certs.push(...(f.items || []));
      if (certs.some((c) => c.change)) {
        const chg = (st) => (c) => !!c.change && c.change.status === st;
        const nChanged = certs.filter(chg("changed")).length, nNew = certs.filter(chg("new")).length;
        add({ id: "changed", n: nChanged, label: N_("changed certs"), tip: N_("Certificates / host keys that differ from the previous check"), cls: nChanged ? "stat-bad" : "stat-good", svc: (s) => svcCerts(s).some(chg("changed")), item: chg("changed") });
        add({ id: "new", n: nNew, label: N_("new certs"), tip: N_("Certificates / host keys seen for the first time"), cls: nNew ? "stat-new" : "", svc: (s) => svcCerts(s).some(chg("new")), item: chg("new") });
      }
    }
    if (mail.length) add({ id: "mail", n: mail.length, label: N_("mail domains"), mail: () => true });
    if (files.length) {
      add({ id: "files", n: files.length, label: N_("files"), item: () => true, fileAll: true });
      add({ id: "items", n: files.reduce((a, f) => a + (f.items ? f.items.length : 0), 0), label: N_("items"), item: () => true });
    }
    const c = S.bySeverity || {};
    for (const sv of ["critical", "high", "medium"]) {
      if (!c[sv]) continue;
      add({
        id: "sev:" + sv, n: c[sv], label: () => _v("sev", sv), tip: () => _n("{n} {sev} finding", "{n} {sev} findings", c[sv], { sev: _v("sev", sv) }), cls: "stat-" + sv,
        svc: (s) => hasSev(s.findings, sv), item: (it) => hasSev(it.findings, sv), mail: (m) => hasSev(m.findings, sv),
      });
    }
    for (const g of GRADE_LIST) {
      const n = (S.byGrade || {})[g];
      if (n) add({ id: "grade:" + g, n, grade: g, label: () => _t("grade {g}", { g }), tip: () => _n("{n} service graded {g}", "{n} services graded {g}", n, { g }), svc: (s) => s.grade === g });
    }
    return defs;
  }
  const tileLabel = (d) => (typeof d.label === "function" ? d.label() : d.raw ? d.label : _t(d.label));
  const tileTip = (d) => (!d.tip ? "" : typeof d.tip === "function" ? d.tip() : _t(d.tip));
  // tileMatch: does a card (service / file / mail) pass the active tile?
  function tileMatch(def, kind, obj) {
    if (!def) return true;
    if (kind === "svc") return !!def.svc && def.svc(obj);
    if (kind === "mail") return !!def.mail && def.mail(obj);
    if (kind === "file") return !!def.item && (def.fileAll || (obj.items || []).some(def.item));
    return true;
  }
  function summaryStats(defs, active, onTile) {
    const tiles = [], grades = [];
    for (const d of defs) {
      const on = active === d.id;
      const label = tileLabel(d);
      const btn = el("button", {
        type: "button", class: "stat" + (d.grade ? " stat-grade" : "") + (d.cls ? " " + d.cls : "") + (on ? " active" : ""),
        title: [tileTip(d), d.n ? (on ? _t("Click to clear the filter") : _t("Click to show only these")) : ""].filter(Boolean).join(" · "),
        disabled: !d.n,
        dataset: { tile: d.id },
        attrs: { "aria-pressed": on ? "true" : "false" },
        on: { click: () => onTile(on ? null : d.id, d.id) },
      },
      d.grade ? gradeBadge(d.grade, null, true) : null,
      el("span", { class: "n", text: d.shown ? d.shown() : fmtNum(d.n) }),
      d.grade ? el("span", { class: "sr-only", text: label }) : el("span", { class: "l", text: label }));
      (d.grade ? grades : tiles).push(btn);
    }
    return el("div", { class: "summary-wrap" }, el("div", { class: "summary", attrs: { role: "group", "aria-label": _t("Summary filters") } }, tiles),
      grades.length ? el("div", { class: "summary grades", attrs: { role: "group", "aria-label": _t("Grades") } }, grades) : null);
  }

  // servicesOverview: one sortable row per service; activating a row opens
  // and scrolls to its card.
  function servicesOverview(svcs, key, pick) {
    return dataTable({
      key, cls: "overview", rows: svcs,
      cols: [
        { h: _t("Host"), get: (s) => s.host || s.target },
        { h: _t("Port"), type: "num", title: _t("Port · service"), get: (s) => s.port },
        { h: _t("Proto"), title: _t("Protocol"), get: (s) => s.protocol },
        { h: "TLS", type: "tls", title: _t("Newest accepted protocol version"), get: (s) => s.tlsVersion },
        { h: _t("Grade"), type: "grade", get: (s) => s.grade },
        { h: "PQ KEX", type: "q", title: _t("Post-quantum key exchange"), get: (s) => (s.quantum ? s.quantum.keyExchange : null) },
        { h: _t("Cert days"), type: "num", title: _t("Days until the earliest certificate expires"), get: (s) => s.certDaysLeft },
        { h: _t("Worst"), type: "sev", title: _t("Worst finding"), get: (s) => worstOf(s.findings) },
        { h: _t("Vulns"), type: "num", first: "desc", title: _t("Confirmed vulnerabilities"), get: (s) => (s.tls && s.tls.vulnerabilities ? vulnCount(s) : null) },
        { h: _t("Changed"), type: "num", first: "desc", title: _t("Certificates / host keys changed since the previous check"), get: (s) => (svcCerts(s).some((c) => c.change) ? changedCount(s) : null) },
      ],
      row: (s) => {
        const w = worstOf(s.findings);
        const wf = (s.findings || []).find((f) => f.severity === w);
        const nv = vulnCount(s);
        return el("tr", { class: "clickable", on: { click: () => pick(svcKey(s)) } },
          td(el("button", { type: "button", class: "row-link", text: s.host || s.target || "?", title: _t("Show details of {what}", { what: (s.host || s.target) + ":" + s.port }) })),
          td([String(s.port), s.service ? el("span", { class: "no", text: " · " + s.service }) : null], "nowrap"),
          td(PROTO_NAMES[s.protocol] ? protoPill(s.protocol) : (_v("proto", s.protocol) || ""), "nowrap" + (PROTO_NAMES[s.protocol] ? "" : " dim")),
          td(tlsPill(s.tlsVersion), "nowrap"),
          td(gradeBlock(s.grade, s.gradeIfTrusted, true), "nowrap"),
          td(s.quantum && s.quantum.keyExchange ? qPill(s.quantum.keyExchange) : "", "nowrap"),
          td(daysShort(s.certDaysLeft, expiryState(s.certDaysLeft, s.findings)), "num nowrap", s.certExpiry ? fmtDate(s.certExpiry) : null),
          td(w ? [sevPill(w), wf && sevRank(w) >= 2 ? el("span", { class: "worst-t", text: " " + wf.title }) : null] : (s.error ? el("span", { class: "error", text: _t("error") }) : ""), "worst", wf ? wf.title : (s.error || null)),
          td(s.tls && s.tls.vulnerabilities ? el("span", { class: nv ? "vcount bad" : "vcount", text: String(nv) }) : "", "num"),
          td(svcCerts(s).some((c) => c.change) ? el("span", { class: changedCount(s) ? "vcount warn" : "vcount", text: String(changedCount(s)) }) : "", "num"));
      },
    });
  }
  // filesOverview: one sortable row per certificate / key across all files.
  function filesOverview(files, key, pick) {
    const rows = [];
    for (const f of files) (f.items || []).forEach((it, i) => rows.push({ f, it, i }));
    return dataTable({
      key, cls: "overview", rows,
      cols: [
        { h: _t("File"), get: (x) => x.f.name },
        { h: _t("Kind"), get: (x) => x.it.kind },
        { h: _t("Name"), get: (x) => certTitle(x.it) },
        { h: _t("Key"), get: (x) => [x.it.keyAlgorithm, x.it.keyBits ? _t("{n} bits", { n: x.it.keyBits }) : "", x.it.curve].filter(Boolean).join(" ") },
        { h: _t("Quantum"), type: "q", title: _t("Key quantum readiness"), get: (x) => x.it.keyQuantum },
        { h: _t("Expires"), type: "date", get: (x) => x.it.notAfter },
        { h: _t("Days left"), type: "num", get: (x) => x.it.daysLeft },
        { h: _t("Worst"), type: "sev", title: _t("Worst finding"), get: (x) => worstOf(x.it.findings) },
        { h: _t("Cache"), title: _t("Change since the previous check"), get: (x) => (x.it.change ? x.it.change.status : null) },
      ],
      row: (x) => {
        const it = x.it, w = worstOf(it.findings);
        return el("tr", { class: "clickable", on: { click: () => pick("file:" + x.f.name) } },
          td(el("button", { type: "button", class: "row-link", text: x.f.name + ((x.f.items || []).length > 1 ? " #" + (x.i + 1) : ""), title: _t("Show details of {what}", { what: x.f.name }) })),
          td(kindLabel(it.kind) || "", "nowrap dim"),
          td(certTitle(it)),
          td([it.keyAlgorithm, it.keyBits ? _t("{n} bits", { n: it.keyBits }) : "", it.curve].filter(Boolean).join(" "), "nowrap"),
          td(qPill(it.keyQuantum), "nowrap"),
          td(fmtDate(it.notAfter), "nowrap dim"),
          td(daysShort(it.daysLeft, expiryState(it.daysLeft, it.findings)), "num nowrap"),
          td(w ? sevPill(w) : "", "nowrap"),
          td(changePill(it.change), "nowrap"));
      },
    });
  }

  // renderResult replaces container's content with the rendered result while
  // preserving per-container UI state (filter text, tile filter, open cards).
  function renderResult(container, r) {
    const st = container._state || (container._state = { filter: "", tile: null, open: new Map() });
    container._result = r;
    for (const d of container.querySelectorAll("details.svc[data-key]")) st.open.set(d.dataset.key, d.open);
    clear(container);
    if (!r || (!isArr(r.services) && !isArr(r.files) && !isArr(r.mail))) {
      container.appendChild(el("p", { class: "empty", text: _t("No results (yet).") }));
      return;
    }
    const defs = tileDefs(r);
    const tile = defs.find((d) => d.id === st.tile && d.n) || null;
    if (!tile) st.tile = null;
    // setTile re-renders with the new tile filter and keeps keyboard focus on
    // the tile the user acted on.
    const setTile = (id, focusOn) => {
      st.tile = id;
      renderResult(container, r);
      const b = Array.from(container.querySelectorAll("[data-tile]")).find((x) => x.dataset.tile === focusOn);
      if (b) b.focus();
    };
    container.appendChild(summaryStats(defs, st.tile, setTile));
    if (tile) {
      container.appendChild(el("div", { class: "tile-filter", attrs: { role: "status" } },
        el("span", { class: "no", text: _t("Filtered by:") }),
        el("button", { type: "button", class: "chip-btn", title: _t("Clear filter"), on: { click: () => setTile(null, tile.id) } },
          tileLabel(tile), el("span", { class: "x", text: " ×", attrs: { "aria-hidden": "true" } }), el("span", { class: "sr-only", text: " " + _t("Clear filter") }))));
    }
    const svcs = r.services || [];
    const files = r.files || [];
    const mail = r.mail || [];
    const pass = new Set();
    for (const s of svcs) if (tileMatch(tile, "svc", s)) pass.add(svcKey(s));
    for (const f of files) if (tileMatch(tile, "file", f)) pass.add("file:" + f.name);
    for (const m of mail) if (tileMatch(tile, "mail", m)) pass.add("mail:" + m.domain);
    const n = svcs.length + files.length + mail.length;
    const list = el("div", { class: "cards" });
    let search = null;
    const applyFilter = () => {
      const q = st.filter.trim().toLowerCase();
      for (const d of list.querySelectorAll("details.svc")) show(d, pass.has(d.dataset.key) && (!q || (d.dataset.filter || "").includes(q)));
    };
    const pick = (key) => {
      const d = Array.from(list.querySelectorAll("details.svc")).find((x) => x.dataset.key === key);
      if (!d) return;
      if (d.classList.contains("hidden")) { st.filter = ""; if (search) search.value = ""; applyFilter(); }
      d.open = true;
      st.open.set(key, true);
      d.scrollIntoView({ behavior: "smooth", block: "start" });
      const sm = d.querySelector("summary");
      if (sm) { sm.tabIndex = -1; sm.focus({ preventScroll: true }); sm.removeAttribute("tabindex"); }
    };
    const cid = container.id || "results";
    const vSvcs = svcs.filter((s) => pass.has(svcKey(s)));
    if (svcs.length > 1 && (vSvcs.length || !tile)) {
      container.appendChild(el("h3", { class: "section-title", text: _t("Overview") }));
      container.appendChild(servicesOverview(vSvcs, cid + ":overview", pick));
    }
    const vFiles = tile ? files.map((f) => Object.assign({}, f, { items: (f.items || []).filter((it) => !tile.item || tile.item(it)) })).filter((f) => pass.has("file:" + f.name)) : files;
    const nItems = vFiles.reduce((a, f) => a + (f.items ? f.items.length : 0), 0);
    if (nItems > 1 || (tile && nItems)) {
      container.appendChild(el("h3", { class: "section-title", text: _t("Certificates & keys") }));
      container.appendChild(filesOverview(vFiles, cid + ":items", pick));
    }
    if (n > 1) {
      search = el("input", {
        type: "search", value: st.filter, placeholder: _t("Filter by host, IP, port, service, file name…"),
        attrs: { "aria-label": _t("Filter results") },
        on: { input: (e) => { st.filter = e.target.value; applyFilter(); } },
      });
      const setAll = (open) => { for (const d of list.querySelectorAll("details.svc")) if (!d.classList.contains("hidden")) { d.open = open; st.open.set(d.dataset.key, open); } };
      container.appendChild(el("div", { class: "toolbar" }, search,
        el("button", { type: "button", class: "small-btn", text: _t("Expand all"), on: { click: () => setAll(true) } }),
        el("button", { type: "button", class: "small-btn", text: _t("Collapse all"), on: { click: () => setAll(false) } })));
    }
    const defOpen = n <= 3;
    const isOpen = (key) => (st.open.has(key) ? st.open.get(key) : defOpen);
    const sections = [svcs.length, mail.length, files.length].filter(Boolean).length;
    const head = (txt, count) => { if (sections > 1 && count) list.appendChild(el("h3", { class: "section-title", text: txt })); };
    if (mail.length) {
      head(_t("Mail domains"), mail.filter((m) => pass.has("mail:" + m.domain)).length);
      for (const m of mail) list.appendChild(mailCard(m, isOpen("mail:" + m.domain)));
    }
    if (svcs.length) {
      head(_t("Services"), vSvcs.length);
      for (const s of svcs) list.appendChild(serviceCard(s, isOpen(svcKey(s))));
    }
    if (files.length) {
      head(_t("Files"), files.filter((f) => pass.has("file:" + f.name)).length);
      for (const f of files) list.appendChild(fileCard(f, isOpen("file:" + f.name)));
    }
    if (tile && !pass.size) list.appendChild(el("p", { class: "empty", text: _t("Nothing matches this filter.") }));
    container.appendChild(list);
    applyFilter();
  }

  const FORMATS = [["json", "JSON"], ["html", "HTML"], ["pdf", "PDF"], ["csv", "CSV"], ["md", "Markdown"], ["txt", N_("Text")]];
  function renderDownloads(container, id) {
    container._dlId = id;
    clear(container);
    if (!id) { show(container, false); return; }
    container.appendChild(el("span", { text: _t("Download:") }));
    for (const [f, label] of FORMATS) {
      container.appendChild(el("a", {
        href: "api/download?id=" + encodeURIComponent(id) + "&format=" + f + "&lang=" + encodeURIComponent(LANG),
        text: _t(label), title: _t("Download the report as {fmt}", { fmt: _t(label) }), attrs: { download: "" },
      }));
    }
    show(container, true);
  }

  // ------------------------------------------------------------ job polling
  // JobView ties a job id to a progress area, result container, downloads
  // bar and error box, and polls /api/jobs/{id} until the job finishes.
  function JobView(o) {
    this.o = o;
    this.id = null;
    this.timer = null;
    this.lastSig = "";
  }
  JobView.prototype.stop = function () { if (this.timer) clearTimeout(this.timer); this.timer = null; };
  // error(id, params): translated message (re-translated on language change);
  // a server-provided error string is passed via the "{err}" id.
  JobView.prototype.error = function (id, params) {
    const e = this.o.error;
    if (!e) return;
    say(e, id || null, params);
    show(e, !!id);
  };
  JobView.prototype.start = function (id) {
    this.stop();
    this.id = id;
    this.lastSig = "";
    this.error(null);
    renderDownloads(this.o.downloads, null);
    if (this.o.results) this.o.results._state = null;
    this.poll();
  };
  JobView.prototype.poll = async function () {
    this.timer = null;
    const id = this.id;
    let job;
    this.busy = true;
    const reqLang = LANG;
    try {
      job = await api("api/jobs/" + encodeURIComponent(id) + "?lang=" + encodeURIComponent(reqLang));
    } catch (e) {
      this.busy = false;
      if (id !== this.id) return;
      this.error("Could not fetch job {id}: {err}", { id, err: e.message });
      if (this.o.onEnd) this.o.onEnd(null);
      return;
    }
    this.busy = false;
    if (id !== this.id) return;
    job._lang = reqLang;
    this.update(job);
    if (job.status !== "running" && reqLang !== LANG) { this.lastSig = ""; this.poll(); return; } // language changed mid-request
    if (job.status === "running") {
      this.timer = setTimeout(() => this.poll(), 700);
    } else if (this.o.onEnd) {
      this.o.onEnd(job);
    }
  };
  // refresh re-fetches the current job (e.g. after a language switch: the
  // server translates finding titles per request) and re-renders it.
  JobView.prototype.refresh = function () {
    if (!this.id) return;
    this.lastSig = "";
    if (!this.timer && !this.busy) this.poll();
  };
  JobView.prototype.update = function (job) {
    const o = this.o;
    const running = job.status === "running";
    if (o.progress) {
      const total = job.total || 0, done = job.done || 0;
      const pct = total ? Math.min(100, Math.round((done / total) * 100)) : (running ? 5 : 100);
      show(o.progress, true);
      const fill = o.progress.querySelector(".progress-fill");
      fill.style.width = pct + "%";
      o.progress.querySelector(".progress-bar").setAttribute("aria-valuenow", String(pct));
      say(o.progress.querySelector(".progress-text"), () =>
        (running ? _t("Scanning…") + " " : _v("job", job.status) + " · ") + _t("{done} / {total} services", { done: fmtNum(done), total: total ? fmtNum(total) : "?" }) + (total ? " (" + pct + "%)" : ""));
      const log = o.progress.querySelector(".progress-log");
      const lines = job.log || [];
      if (log.childNodes.length !== lines.length) {
        const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 4;
        clear(log);
        for (const l of lines) log.appendChild(el("div", { class: "log-line", text: l }));
        if (atBottom) log.scrollTop = log.scrollHeight;
      }
    }
    if (job.error) this.error("{err}", { err: job.error });
    else if (job.status === "cancelled") this.error("Scan cancelled — showing the results collected so far.");
    this.lastJob = job;
    const r = job.result;
    const sig = (job._lang || "") + "|" + job.status + "|" + (r ? ((r.services || []).length + "/" + (r.files || []).length + "/" + (r.mail || []).length + "/" + (r.stats ? 1 : 0)) : "none");
    if (sig !== this.lastSig) {
      this.lastSig = sig;
      if (r) renderResult(o.results, r);
      else if (!running) renderResult(o.results, null);
    }
    if (!running && (r || job.status !== "error")) renderDownloads(o.downloads, job.id || this.id);
    if (o.onUpdate) o.onUpdate(job);
  };

  // ------------------------------------------------------------------- tabs
  const tabs = Array.from(document.querySelectorAll(".tab"));
  function showView(name) {
    for (const t of tabs) {
      const on = t.dataset.view === name;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
    }
    for (const v of document.querySelectorAll("main > .view")) show(v, v.id === "view-" + name);
    store("view", name);
    if (name === "history") loadHistory();
    if (name === "cache") loadCache();
  }
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => showView(t.dataset.view));
    t.addEventListener("keydown", (e) => {
      let j = null;
      if (e.key === "ArrowRight") j = (i + 1) % tabs.length;
      else if (e.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
      if (j !== null) { e.preventDefault(); tabs[j].focus(); showView(tabs[j].dataset.view); }
    });
  });

  // ------------------------------------------------------------------ theme
  // "system" (no data-theme attribute) follows prefers-color-scheme; every
  // other value selects a :root[data-theme="…"] block in style.css.
  const THEMES = [["system", N_("System")], ["light", N_("Light")], ["dark", N_("Dark")], ["spring", N_("Spring")], ["autumn", N_("Autumn")],
    ["sky", N_("Sky")], ["desert", N_("Desert")], ["green", N_("Green console")], ["amber", N_("Amber console")], ["contrast", N_("High contrast")]];
  let THEME = "system";
  function applyTheme(t) {
    if (!THEMES.some((x) => x[0] === t)) t = "system";
    THEME = t;
    if (t === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", t);
    $("theme-select").value = t;
    return t;
  }
  function fillSelect(sel, opts) {
    const cur = sel.value;
    clear(sel);
    for (const [v, label] of opts) sel.appendChild(el("option", { value: v, text: label }));
    if (cur) sel.value = cur;
  }
  $("theme-select").addEventListener("change", (e) => store("theme", applyTheme(e.target.value)));

  // --------------------------------------------------------- static strings
  // The static markup in index.html is English. collectStatic records every
  // text node and translatable attribute once (keyed by its English text);
  // applyStatic re-translates them for the current language. Subtrees marked
  // data-i18n-skip (dynamic result areas, user data) are left alone.
  const STATIC = [];
  const ATTRS = ["title", "placeholder", "aria-label"];
  function collectStatic(root) {
    const walk = (n) => {
      if (n.nodeType === 3) {
        const raw = n.nodeValue, id = raw.replace(/\s+/g, " ").trim();
        if (/[A-Za-z]{2}/.test(id)) STATIC.push({ node: n, id, lead: /^\s/.test(raw) ? " " : "", trail: /\s$/.test(raw) ? " " : "" });
        return;
      }
      if (n.nodeType !== 1) return;
      if (n.hasAttribute("data-i18n-skip") || /^(SCRIPT|STYLE|CODE|PRE)$/.test(n.tagName)) return;
      const skipA = (n.getAttribute("data-i18n-skip-attrs") || "").split(/\s+/);
      for (const a of ATTRS) {
        if (skipA.includes(a)) continue;
        const v = n.getAttribute(a);
        if (v && /[A-Za-z]{2}/.test(v)) STATIC.push({ el: n, attr: a, id: v.replace(/\s+/g, " ").trim() });
      }
      for (const c of Array.from(n.childNodes)) walk(c);
    };
    walk(root);
  }
  function applyStatic() {
    for (const r of STATIC) {
      if (r.node) r.node.nodeValue = r.lead + _t(r.id) + r.trail;
      else r.el.setAttribute(r.attr, _t(r.id));
    }
  }

  // ------------------------------------------------------------- reference
  // The Reference tab is built from the catalog's "ref.*" entries: trusted,
  // static markup restricted to the tags / attributes below (parsed with
  // DOMParser into an inert document and copied node by node).
  const SAFE_TAGS = new Set(["H2", "H3", "H4", "P", "UL", "OL", "LI", "TABLE", "TBODY", "TR", "TD", "CODE", "STRONG", "EM", "SPAN", "A", "BR"]);
  function richNodes(html) {
    const doc = new DOMParser().parseFromString("<body>" + html + "</body>", "text/html");
    const copy = (src, dst) => {
      for (const c of Array.from(src.childNodes)) {
        if (c.nodeType === 3) { dst.appendChild(document.createTextNode(c.nodeValue)); continue; }
        if (c.nodeType !== 1) continue;
        if (!SAFE_TAGS.has(c.tagName)) { copy(c, dst); continue; }
        const n = document.createElement(c.tagName.toLowerCase());
        const cls = c.getAttribute("class");
        if (cls) n.className = cls;
        if (c.tagName === "A") {
          const href = c.getAttribute("href") || "";
          if (/^https:\/\//.test(href)) { n.href = href; n.target = "_blank"; n.rel = "noopener noreferrer"; }
        }
        copy(c, n);
        dst.appendChild(n);
      }
    };
    const frag = document.createDocumentFragment();
    copy(doc.body, frag);
    return frag;
  }
  const REF_SECTIONS = ["ref.grades", "ref.vulns", "ref.rdpikedns", "ref.smbkrb", "ref.snmpovpn", "ref.wgquic", "ref.ntsipmi", "ref.vncldap", "ref.mssqlradsec", "ref.mongoredis", "ref.caadane", "ref.revct", "ref.intermediates", "ref.cache", "ref.severities", "ref.quantum", "ref.protocols", "ref.appearance"];
  function renderReference() {
    const g = $("ref-grid");
    clear(g);
    for (const k of REF_SECTIONS) g.appendChild(el("section", { class: "panel" }, richNodes(_t(k))));
  }

  // -------------------------------------------------------------- language
  function pickLang() {
    const saved = load("lang");
    if (saved && CATALOGS[saved]) return saved;
    const nav = (navigator.languages && navigator.languages[0]) || navigator.language || "en";
    const base = String(nav).toLowerCase().split("-")[0];
    return CATALOGS[base] ? base : "en";
  }
  const relang = []; // callbacks that re-render dynamic parts on a language change
  function setLang(code, initial) {
    LANG = CATALOGS[code] ? code : "en";
    document.documentElement.lang = LANG;
    $("lang-select").value = LANG;
    applyStatic();
    fillSelect($("theme-select"), THEMES.map(([v, l]) => [v, _t(l)]));
    $("theme-select").value = THEME;
    renderReference();
    if (!initial) { sayAll(); for (const f of relang) f(); }
  }
  fillSelect($("lang-select"), Object.keys(CATALOGS).map((k) => [k, CATALOGS[k].name || k]));
  $("lang-select").addEventListener("change", (e) => { store("lang", e.target.value); setLang(e.target.value); });
  collectStatic(document.body);
  applyTheme(load("theme") || "system");
  setLang(pickLang(), true);

  // ---------------------------------------------------------------- version
  api("api/version").then((v) => { if (v && v.version) $("version").textContent = v.version; }).catch(() => {});

  // ------------------------------------------------------------------- scan
  const FIELDS = ["targets", "ports", "protocol", "starttls", "sni", "mode", "timeout", "concurrency", "expiry-warn", "expiry-crit", "safe",
    "files-expiry-warn", "files-expiry-crit", "no-cache", "files-no-cache",
    "check-tls", "check-ssh", "check-rdp", "check-ike", "check-dns", "check-mail", "check-smb", "check-kerberos",
    "check-snmp", "check-openvpn", "check-wireguard", "check-quic", "check-nts", "check-ipmi", "check-vnc", "check-ldap", "check-mssql", "check-radsec", "check-mongodb", "check-redis", "check-caa", "check-dane", "check-ocsp", "check-crl", "check-ct", "crtsh-days", "quic-443", "krb-realm", "krb-user", "aia", "snmp-communities"];
  const CHECKS = ["tls", "ssh", "rdp", "ike", "dns", "mail", "smb", "kerberos", "snmp", "openvpn", "wireguard", "quic", "nts", "ipmi", "vnc", "ldap", "mssql", "radsec", "mongodb", "redis", "caa", "dane", "ocsp", "crl", "ct"];
  const fieldVal = (n) => (n.type === "checkbox" ? (n.checked ? "1" : "0") : n.value);
  function saveField(f) { const n = $(f); if (n) store("form." + f, fieldVal(n)); }
  for (const f of FIELDS) {
    const v = load("form." + f);
    const n = $(f);
    if (!n) continue;
    if (v !== null) {
      if (n.type === "checkbox") n.checked = v === "1";
      else if (n.tagName !== "SELECT" || Array.from(n.options).some((o) => o.value === v)) n.value = v;
    }
    n.addEventListener("change", () => saveField(f));
  }

  // readExpiry validates a warning / critical days pair (crit ≤ warn).
  function readExpiry(wId, cId) {
    const wv = $(wId).value.trim(), cv = $(cId).value.trim();
    const warn = wv === "" ? 30 : Number(wv), crit = cv === "" ? 7 : Number(cv);
    if (!Number.isInteger(warn) || warn < 0 || warn > 3650) return { err: _t("The expiry warning limit must be a whole number of days between 0 and 3650."), field: wId };
    if (!Number.isInteger(crit) || crit < 0 || crit > 3650) return { err: _t("The critical expiry limit must be a whole number of days between 0 and 3650."), field: cId };
    if (crit > warn) return { err: _t("The critical limit ({crit} days) must not be larger than the warning limit ({warn} days).", { crit, warn }), field: cId };
    return { warn, crit };
  }
  // wireExpiry keeps the inline message and native validity in sync.
  function wireExpiry(wId, cId, msgId) {
    const check = () => {
      const r = readExpiry(wId, cId);
      for (const id of [wId, cId]) {
        const bad = !!r.err && r.field === id;
        $(id).setCustomValidity(bad ? r.err : "");
        $(id).setAttribute("aria-invalid", bad ? "true" : "false");
      }
      $(msgId).textContent = r.err || "";
      show($(msgId), !!r.err);
      return r;
    };
    $(wId).addEventListener("input", check);
    $(cId).addEventListener("input", check);
    check();
    return check;
  }
  const checkScanExpiry = wireExpiry("expiry-warn", "expiry-crit", "expiry-msg");
  const checkFilesExpiry = wireExpiry("files-expiry-warn", "files-expiry-crit", "files-expiry-msg");

  const scanBtn = $("scan-btn"), cancelBtn = $("cancel-btn"), scanStatus = $("scan-status");
  const scanJob = new JobView({
    progress: $("scan-progress"), results: $("scan-results"), downloads: $("scan-downloads"), error: $("scan-error"),
    onEnd: (job) => {
      scanBtn.disabled = false;
      show(cancelBtn, false);
      say(scanStatus, job ? () => _t("Scan {status}.", { status: _v("job", job.status) }) : null);
    },
  });
  $("scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    for (const f of FIELDS) saveField(f);
    const targets = $("targets").value.trim();
    if (!targets) { say(scanStatus, "Enter at least one target."); return; }
    const exp = checkScanExpiry();
    if (exp.err) { say(scanStatus, () => checkScanExpiry().err || ""); $(exp.field).focus(); return; }
    const disable = CHECKS.filter((c) => !$("check-" + c).checked);
    if (disable.length === CHECKS.length) { say(scanStatus, "Enable at least one check."); $("check-tls").focus(); return; }
    const conc = parseInt($("concurrency").value, 10);
    const body = {
      targets,
      ports: $("ports").value.trim(),
      protocol: $("protocol").value,
      starttls: $("starttls").value,
      sni: $("sni").value.trim(),
      mode: $("mode").value,
      timeoutSec: Math.max(1, parseInt($("timeout").value, 10) || 8),
      concurrency: Math.min(256, Math.max(1, isNaN(conc) ? 8 : conc)),
      expiryWarnDays: exp.warn,
      expiryCritDays: exp.crit,
      safe: $("safe").checked,
      noCache: $("no-cache").checked,
      disable,
      lang: LANG,
    };
    const krbRealm = $("krb-realm").value.trim(), krbUser = $("krb-user").value.trim();
    if (krbRealm) body.krbRealm = krbRealm;
    if (krbUser) body.krbUser = krbUser;
    if (!$("aia").checked) body.noAia = true;
    const comms = $("snmp-communities").value.split(",").map((x) => x.trim()).filter(Boolean);
    if (comms.length) body.snmpCommunities = comms;
    const crtsh = parseInt($("crtsh-days").value, 10);
    if (crtsh > 0) body.crtshDays = Math.min(3650, crtsh);
    if ($("quic-443").checked) body.quic = true;
    // the WireGuard client config holds a private key: sent for this scan
    // only and deliberately not kept in localStorage (not in FIELDS)
    const wg = $("wg-config").value.trim();
    if (wg) body.wgConfig = wg;
    scanBtn.disabled = true;
    say(scanStatus, "Starting…");
    scanJob.error(null);
    try {
      const res = await api("api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (!res || !res.id) throw new Error(_t("server returned no job id"));
      say(scanStatus, "Job {id} running.", { id: res.id });
      show(cancelBtn, true);
      cancelBtn.disabled = false;
      const log = $("scan-progress").querySelector(".progress-log");
      clear(log);
      clear($("scan-results"));
      scanJob.start(res.id);
    } catch (err) {
      scanBtn.disabled = false;
      say(scanStatus, null);
      scanJob.error("Could not start scan: {err}", { err: err.message });
    }
  });
  cancelBtn.addEventListener("click", async () => {
    if (!scanJob.id) return;
    cancelBtn.disabled = true;
    say(scanStatus, "Cancelling…");
    try {
      await api("api/jobs/" + encodeURIComponent(scanJob.id) + "/cancel", { method: "POST" });
    } catch (err) {
      scanJob.error("Cancel failed: {err}", { err: err.message });
      cancelBtn.disabled = false;
    }
  });

  // ------------------------------------------------------------------ files
  let pickedFiles = [];
  const fileInput = $("file-input"), dz = $("dropzone"), fileList = $("file-list"), fileClear = $("file-clear");
  function renderFileList() {
    clear(fileList);
    for (let i = 0; i < pickedFiles.length; i++) {
      const f = pickedFiles[i];
      fileList.appendChild(el("li", null,
        el("span", { class: "fname", text: f.name, title: f.name }),
        el("span", { class: "fsize" }, fmtSize(f.size), " ",
          el("button", { type: "button", class: "link-btn", text: _t("remove"), attrs: { "aria-label": _t("Remove {name}", { name: f.name }) },
            on: { click: () => { pickedFiles.splice(i, 1); renderFileList(); } } }))));
    }
    show(fileClear, pickedFiles.length > 0);
  }
  function addFiles(list) {
    for (const f of list) {
      if (!pickedFiles.some((p) => p.name === f.name && p.size === f.size && p.lastModified === f.lastModified)) pickedFiles.push(f);
    }
    renderFileList();
  }
  dz.addEventListener("click", () => fileInput.click());
  dz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });
  fileInput.addEventListener("change", () => { addFiles(fileInput.files); fileInput.value = ""; });
  ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("drag"); }));
  ["dragleave", "dragend"].forEach((ev) => dz.addEventListener(ev, () => dz.classList.remove("drag")));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("drag");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) addFiles(e.dataTransfer.files);
    else if (e.dataTransfer) {
      const t = e.dataTransfer.getData("text/plain");
      if (t) $("pem").value += ($("pem").value ? "\n" : "") + t;
    }
  });
  // Dropping a file elsewhere on the files view should not navigate away.
  $("view-files").addEventListener("dragover", (e) => e.preventDefault());
  $("view-files").addEventListener("drop", (e) => { if (e.target !== dz && !dz.contains(e.target) && e.target.id !== "pem") { e.preventDefault(); if (e.dataTransfer && e.dataTransfer.files.length) addFiles(e.dataTransfer.files); } });
  fileClear.addEventListener("click", () => { pickedFiles = []; renderFileList(); });

  let filesJobId = null;
  const filesBtn = $("files-btn"), filesStatus = $("files-status"), filesErr = $("files-error");
  $("files-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pem = $("pem").value;
    if (!pickedFiles.length && !pem.trim()) { say(filesStatus, "Add at least one file or paste some text."); return; }
    const exp = checkFilesExpiry();
    if (exp.err) { say(filesStatus, () => checkFilesExpiry().err || ""); $(exp.field).focus(); return; }
    saveField("files-expiry-warn"); saveField("files-expiry-crit"); saveField("files-no-cache");
    const fd = new FormData();
    fd.append("expiryWarnDays", String(exp.warn));
    fd.append("expiryCritDays", String(exp.crit));
    if ($("files-no-cache").checked) fd.append("noCache", "true");
    fd.append("lang", LANG);
    for (const f of pickedFiles) fd.append("files", f, f.name);
    if (pem.trim()) fd.append("pem", pem);
    filesBtn.disabled = true;
    say(filesStatus, "Analysing…");
    say(filesErr, null); show(filesErr, false);
    try {
      const res = await api("api/files", { method: "POST", body: fd });
      const r = (res && res.result) || null;
      const container = $("files-results");
      container._state = null;
      renderResult(container, r);
      renderDownloads($("files-downloads"), res && res.id);
      filesJobId = (res && res.id) || null;
      const n = r && r.files ? r.files.reduce((a, f) => a + (f.items ? f.items.length : 0), 0) : 0;
      say(filesStatus, () => _n("Done: {n} item found.", "Done: {n} items found.", n));
    } catch (err) {
      say(filesStatus, null);
      say(filesErr, "Analysis failed: {err}", { err: err.message });
      show(filesErr, true);
    } finally {
      filesBtn.disabled = false;
    }
  });

  // ---------------------------------------------------------------- history
  const histList = $("history-list");
  let histActive = null, histItems = null;
  const histJob = new JobView({
    progress: null, results: $("history-results"), downloads: $("history-downloads"), error: $("history-error"),
    onEnd: () => { },
  });
  async function loadHistory() {
    let items;
    try {
      items = await api("api/history");
    } catch (err) {
      clear(histList);
      histList.appendChild(el("p", { class: "error", text: _t("Could not load history: {err}", { err: err.message }) }));
      return;
    }
    histItems = items;
    renderHistory(items);
  }
  function renderHistory(items) {
    clear(histList);
    if (!Array.isArray(items) || !items.length) {
      histList.appendChild(el("p", { class: "empty", text: _t("No scans or file checks yet.") }));
      return;
    }
    histList.appendChild(dataTable({
      key: "history", cls: "hist-tbl", rows: items,
      cols: [
        { h: _t("When"), type: "date", get: (h) => h.at },
        { h: "ID", get: (h) => h.id },
        { h: _t("Kind"), get: (h) => (h.kind === "files" ? "files" : "scan") },
        { h: _t("Status"), get: (h) => h.status },
        { h: _t("Summary"), get: (h) => h.summary },
      ],
      row: (h) => el("tr", { class: "clickable" + (h.id === histActive ? " active" : ""), dataset: { id: h.id }, on: { click: () => openHistory(h) } },
        td(fmtLocal(h.at), "nowrap dim"),
        td(el("button", { type: "button", class: "row-link mono", text: h.id, title: _t("Show result of {id}", { id: h.id }) }), "nowrap"),
        td(el("span", { class: "badge b-kind", text: _v("kind", h.kind === "files" ? "files" : "scan") })),
        td(h.status ? el("span", { class: "st st-" + h.status, text: _v("job", h.status) }) : ""),
        td(h.summary || "", "dim")),
    }));
  }
  function openHistory(h) {
    histActive = h.id;
    for (const tr of histList.querySelectorAll("tr[data-id]")) tr.classList.toggle("active", tr.dataset.id === h.id);
    say($("history-title"), h.kind === "files" ? "File check {id}" : "Scan {id}", { id: h.id });
    clear($("history-results"));
    $("history-results").appendChild(el("p", { class: "empty", text: _t("Loading…") }));
    histJob.start(h.id);
    if (window.matchMedia && window.matchMedia("(max-width: 900px)").matches) $("history-results").scrollIntoView({ behavior: "smooth", block: "start" });
  }
  $("history-refresh").addEventListener("click", loadHistory);

  // ------------------------------------------------------------------ cache
  const cacheState = { data: null, filter: "", expanded: new Set() };
  function cacheMsg(text, bad) {
    for (const id of ["cache-status", "cache-status2"]) {
      const n = $(id);
      n.textContent = text || "";
      n.classList.toggle("error", !!bad);
    }
  }
  async function loadCache() {
    let d;
    try {
      d = await api("api/cache");
    } catch (e) {
      cacheState.data = null;
      renderCache();
      cacheMsg(_t("Could not load the certificate cache: {err}", { err: e.message }), true);
      return;
    }
    cacheState.data = d || {};
    renderCache();
  }
  async function cachePost(path, body, okText) {
    try {
      const r = await api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
      cacheMsg(typeof okText === "function" ? okText(r || {}) : okText);
    } catch (e) {
      cacheMsg(_t("Failed: {err}", { err: e.message }), true);
    }
    await loadCache();
  }
  const droppedText = (r) => (typeof r.dropped === "number" ? _n("{n} entry dropped.", "{n} entries dropped.", r.dropped) : _t("Done."));
  const cnOf = (subj) => { const m = /(?:^|,\s*)CN=([^,]+)/i.exec(subj || ""); return m ? m[1] : (subj || ""); };
  function daysUntil(t) {
    const x = Date.parse(t || "");
    return isNaN(x) ? null : Math.floor((x - Date.now()) / 86400000);
  }
  function cacheDetail(e) {
    const kv = kvList();
    kv.add(_t("Cache key"), e.key, "mono");
    kv.add(_t("Subject"), e.subject);
    kv.add(_t("Issuer"), e.issuer);
    kv.add("SANs", listOrCollapsible(e.sans, 12));
    kv.add(_t("SSH principals"), isArr(e.sshPrincipals) ? chips(e.sshPrincipals) : null);
    kv.add(_t("Serial"), e.serial, "mono");
    kv.add(_t("Validity"), e.notBefore || e.notAfter ? (fmtDate(e.notBefore) || "?") + " → " + (fmtDate(e.notAfter) || "?") : null);
    kv.add(_t("Signature"), e.signatureAlgorithm);
    kv.add("SHA-256", fpRow(e.fingerprintSha256, _t("SHA-256 fingerprint")));
    kv.add("SPKI SHA-256", fpRow(e.spkiSha256, _t("SPKI SHA-256 pin")));
    kv.add(_t("Chain"), isArr(e.chain) ? el("ol", { class: "plain" }, e.chain.map((x) => el("li", { text: x }))) : null);
    const out = [kv];
    if (isArr(e.history)) {
      out.push(el("h4", { class: "mini-h", text: _t("Previous versions ({n})", { n: e.history.length }) }));
      out.push(dataTable({
        key: "cache:hist:" + e.key, rows: e.history,
        cols: [
          { h: _t("Replaced"), type: "date", get: (h) => h.replacedAt },
          { h: _t("Fingerprint"), get: (h) => h.fingerprintSha256 },
          { h: _t("Subject"), get: (h) => h.subject },
          { h: _t("Issuer"), get: (h) => h.issuer },
          { h: _t("Expired"), type: "date", title: _t("notAfter of the old certificate"), get: (h) => h.notAfter },
          { h: _t("First seen"), type: "date", get: (h) => h.firstSeen },
          { h: _t("Changes"), get: (h) => (h.changes || []).join("; ") },
        ],
        row: (h) => el("tr", null,
          td(fmtDate(h.replacedAt), "nowrap"),
          td(h.fingerprintSha256 || "", "mono fp-cell"),
          td(h.subject || ""),
          td(h.issuer || "", "dim"),
          td(fmtDate(h.notAfter), "nowrap dim"),
          td(fmtDate(h.firstSeen), "nowrap dim"),
          td(isArr(h.changes) ? el("ul", { class: "plain changes" }, h.changes.map((x) => el("li", { text: x }))) : "")),
      }));
    }
    return out;
  }
  function cacheMatches(e, q) {
    if (!q) return true;
    const hay = [e.key, e.location, e.kind, e.subject, e.issuer, e.fingerprintSha256, e.keyAlgorithm].concat(e.sans || [], e.sshPrincipals || []).join(" ").toLowerCase();
    return hay.includes(q);
  }
  function renderCacheEntries() {
    const box = $("cache-entries");
    clear(box);
    const d = cacheState.data;
    if (!d) { box.appendChild(el("p", { class: "empty", text: _t("Cache not loaded.") })); return; }
    const all = d.entries || [];
    const q = cacheState.filter.trim().toLowerCase();
    const list = all.filter((e) => cacheMatches(e, q));
    $("cache-count").textContent = q ? _t("{n} of {total} entries", { n: fmtNum(list.length), total: fmtNum(all.length) }) : _n("{n} entry", "{n} entries", all.length);
    if (!list.length) {
      box.appendChild(el("p", { class: "empty", text: all.length ? _t("No entries match the filter.") : _t("The cache is empty.") }));
      return;
    }
    const N = 12;
    box.appendChild(dataTable({
      key: "cache", cls: "cache-tbl", rows: list,
      cols: [
        { h: "", title: _t("Details") },
        { h: _t("Key"), get: (e) => e.key },
        { h: _t("Location"), get: (e) => e.location },
        { h: _t("Kind"), get: (e) => e.kind },
        { h: _t("Subject / CN"), get: (e) => cnOf(e.subject) },
        { h: _t("Issuer"), get: (e) => cnOf(e.issuer) },
        { h: _t("Key alg"), get: (e) => [e.keyAlgorithm, e.keyBits ? _t("{n} bits", { n: e.keyBits }) : ""].filter(Boolean).join(" ") },
        { h: _t("Expires"), type: "date", get: (e) => e.notAfter },
        { h: _t("First seen"), type: "date", get: (e) => e.firstSeen },
        { h: _t("Last seen"), type: "date", get: (e) => e.lastSeen },
        { h: _t("History"), type: "num", first: "desc", title: _t("Previous versions recorded"), get: (e) => (e.history || []).length },
        { h: _t("Actions") },
      ],
      row: (e) => {
        const open = cacheState.expanded.has(e.key);
        const det = el("tr", { class: "detail-row" + (open ? "" : " hidden") }, el("td", { attrs: { colspan: N } }, open ? cacheDetail(e) : null));
        const tog = el("button", {
          type: "button", class: "exp-btn", text: open ? "▾" : "▸", title: _t("Show details and history"),
          attrs: { "aria-expanded": String(open), "aria-label": _t("Details of {key}", { key: e.key }) },
          on: {
            click: () => {
              const o = !cacheState.expanded.has(e.key);
              if (o) cacheState.expanded.add(e.key); else cacheState.expanded.delete(e.key);
              const cell = det.firstChild;
              clear(cell);
              if (o) appendKids(cell, cacheDetail(e));
              show(det, o);
              tog.textContent = o ? "▾" : "▸";
              tog.setAttribute("aria-expanded", String(o));
            },
          },
        });
        const dl = daysUntil(e.notAfter);
        const hist = (e.history || []).length;
        const tr = el("tr", null,
          td(tog),
          td(e.key || "", "mono"),
          td(e.location || "", "mono nowrap"),
          td(kindLabel(e.kind) || "", "nowrap dim"),
          td(cnOf(e.subject), null, e.subject || null),
          td(cnOf(e.issuer), "dim", e.issuer || null),
          td([e.keyAlgorithm, e.keyBits ? _t("{n} bits", { n: e.keyBits }) : ""].filter(Boolean).join(" "), "nowrap"),
          td(e.notAfter ? [fmtDate(e.notAfter, true), " ", daysShort(dl, dl === null ? "ok" : dl < 0 ? "bad" : dl < 30 ? "warn" : "ok")] : "", "nowrap"),
          td(fmtDate(e.firstSeen), "nowrap dim"),
          td(fmtDate(e.lastSeen), "nowrap dim"),
          td(hist ? el("span", { class: "vcount warn", text: String(hist) }) : "0", "num"),
          td(el("span", { class: "row-actions" },
            el("button", { type: "button", class: "small-btn", text: _t("Drop"), title: _t("Remove this entry from the cache (it is re-recorded at the next check)"),
              on: { click: () => cachePost("api/cache/drop", { pattern: e.key }, (r) => _t("Dropped {key}", { key: e.key }) + " (" + droppedText(r) + ")") } }),
            el("button", { type: "button", class: "small-btn", text: _t("Exclude"), title: _t("Never record this key again (also drops it)"),
              on: { click: () => cachePost("api/cache/exclude", { pattern: e.key }, (r) => _t("Excluded {key}", { key: e.key }) + (typeof r.dropped === "number" ? "; " + droppedText(r) : "")) } }),
            e.hasPem ? el("a", { class: "small-btn", href: "api/cache/pem?key=" + encodeURIComponent(e.key), text: "PEM", title: _t("Download the cached certificate as PEM"), attrs: { download: "" } }) : null), "nowrap"));
        const frag = document.createDocumentFragment();
        frag.appendChild(tr);
        frag.appendChild(det);
        return frag;
      },
    }));
  }
  function renderCache() {
    const d = cacheState.data;
    const info = $("cache-info");
    clear(info);
    const enabled = !!(d && d.enabled);
    if (!d) info.appendChild(el("p", { class: "empty", text: _t("Cache status unknown.") }));
    else if (!enabled) info.appendChild(el("p", { class: "scan-error", text: _t("The certificate cache is disabled (the server was started with --no-cache). Changes between checks are not tracked.") }));
    else info.appendChild(el("dl", { class: "kv" }, el("dt", { text: _t("Cache file") }), el("dd", { class: "mono" }, el("code", { text: d.path || _t("(in memory)") }))));
    for (const id of ["cache-exclude-input", "cache-exclude-btn", "cache-drop-input", "cache-drop-btn", "cache-clear-btn", "cache-filter"]) $(id).disabled = !enabled;
    const ex = $("cache-excludes");
    clear(ex);
    const pats = (d && d.excludes) || [];
    if (!pats.length) ex.appendChild(el("li", { class: "empty", text: _t("No exclusions.") }));
    for (const pat of pats) {
      ex.appendChild(el("li", null, el("code", { text: pat }),
        el("button", { type: "button", class: "small-btn", text: _t("Remove"), attrs: { "aria-label": _t("Remove exclusion {p}", { p: pat }) },
          on: { click: () => cachePost("api/cache/unexclude", { pattern: pat }, () => _t("Removed exclusion {p}.", { p: pat })) } })));
    }
    renderCacheEntries();
  }
  $("cache-filter").addEventListener("input", (e) => { cacheState.filter = e.target.value; renderCacheEntries(); });
  $("cache-refresh").addEventListener("click", () => { cacheMsg(""); loadCache(); });
  $("cache-exclude-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const pat = $("cache-exclude-input").value.trim();
    if (!pat) { cacheMsg(_t("Enter a pattern to exclude."), true); return; }
    cachePost("api/cache/exclude", { pattern: pat }, (r) => { $("cache-exclude-input").value = ""; return _t("Added exclusion {p}", { p: pat }) + (typeof r.dropped === "number" ? "; " + droppedText(r) : "."); });
  });
  $("cache-drop-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const pat = $("cache-drop-input").value.trim();
    if (!pat) { cacheMsg(_t("Enter a pattern to drop."), true); return; }
    if (!window.confirm(_t("Drop every cache entry matching “{p}”?", { p: pat }))) return;
    cachePost("api/cache/drop", { pattern: pat }, droppedText);
  });
  $("cache-clear-btn").addEventListener("click", () => {
    if (!window.confirm(_t("Clear the whole certificate cache? All recorded certificates and their history are deleted."))) return;
    cachePost("api/cache/clear", {}, (r) => _t("Cache cleared") + (typeof r.dropped === "number" ? " (" + droppedText(r).replace(/\.$/, "") + ")." : "."));
  });

  // ------------------------------------------------------------------- init
  // re-render everything dynamic on a language switch
  relang.push(() => {
    for (const c of [$("scan-results"), $("files-results"), $("history-results")]) if (c._result !== undefined) renderResult(c, c._result);
    for (const c of [$("scan-downloads"), $("files-downloads"), $("history-downloads")]) if (c._dlId) renderDownloads(c, c._dlId);
    scanJob.refresh();
    histJob.refresh();
    if (filesJobId) {
      api("api/jobs/" + encodeURIComponent(filesJobId) + "?lang=" + encodeURIComponent(LANG))
        .then((job) => { if (job && job.result) renderResult($("files-results"), job.result); }).catch(() => {});
    }
    if (histItems) renderHistory(histItems);
    if (cacheState.data) renderCache();
    renderFileList();
    checkScanExpiry(); checkFilesExpiry();
  });
  const initial = load("view");
  showView(["scan", "files", "history", "cache", "reference"].includes(initial) ? initial : "scan");

  // Exposed for debugging / tests only.
  window.qcc = { renderResult, certCard, dataTable, computeStats, missing: () => Array.from(MISSING).sort(), setLang };
})();
