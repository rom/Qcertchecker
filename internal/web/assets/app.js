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
  const isArr = (a) => Array.isArray(a) && a.length > 0;
  const has = (v) => v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0);

  function store(key, val) { try { localStorage.setItem("qcc." + key, val); } catch (e) { /* ignore */ } }
  function load(key) { try { return localStorage.getItem("qcc." + key); } catch (e) { return null; } }

  async function api(path, opts) {
    let res;
    try {
      res = await fetch(path, opts);
    } catch (e) {
      throw new Error("network error: " + e.message);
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
  function fmtDate(s) {
    if (!s) return "";
    const d = new Date(s);
    if (isNaN(d.getTime()) || d.getFullYear() < 1971) return "";
    return d.toISOString().replace("T", " ").replace(/:\d\d(\.\d+)?Z$/, " UTC");
  }
  function fmtLocal(s) {
    const d = new Date(s);
    if (isNaN(d.getTime())) return String(s || "");
    return d.toLocaleString();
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
      btn.textContent = ok ? "copied" : "failed";
      btn.classList.toggle("done", ok);
      setTimeout(() => { btn.textContent = old; btn.classList.remove("done"); }, 1200);
    }
  }
  function copyBtn(text, label) {
    return el("button", {
      type: "button", class: "copy-btn", text: "copy", title: "Copy " + (label || "") + " to clipboard",
      attrs: { "aria-label": "Copy " + (label || "value") },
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
    return el("span", { class: "sev sev-" + v, text: s || "info" });
  }
  function strPill(s) {
    const v = ["strong", "acceptable", "weak", "insecure"].includes(s) ? s : "unknown";
    const tips = {
      strong: "Modern and recommended", acceptable: "Safe but not best practice",
      weak: "Deprecated, disable when possible", insecure: "Broken, disable now", unknown: "Not rated",
    };
    return el("span", { class: "str str-" + v, text: s || "unknown", title: tips[v] });
  }
  const Q_TIPS = {
    "post-quantum": "Pure post-quantum algorithm (ML-KEM, ML-DSA, SLH-DSA …)",
    "pq-hybrid": "Classical + post-quantum combination; safe if either part holds",
    "quantum-vulnerable": "Classical public-key crypto, broken by Shor's algorithm",
  };
  function qPill(q, emptyText) {
    if (!q) return emptyText === undefined ? null : el("span", { class: "qpill q-na", text: emptyText, title: "Not applicable / unknown" });
    const cls = Q_TIPS[q] ? "q-" + q : "q-na";
    return el("span", { class: "qpill " + cls, text: q, title: Q_TIPS[q] || "" });
  }
  const GRADE_TIPS = { T: "Certificate chain is not trusted", M: "Certificate name does not match the host" };
  function gradeBadge(g, ifTrusted, small) {
    const sz = small ? " grade-sm" : "";
    if (!g) return el("span", { class: "grade grade-none" + sz, text: "–", title: "No grade" });
    const key = g.replace("+", "plus").replace("-", "minus").replace(/[^A-Za-z]/g, "");
    let tip = "Grade " + g + (GRADE_TIPS[g] ? " — " + GRADE_TIPS[g] : "");
    if (ifTrusted) tip += "; would be " + ifTrusted + (g === "M" ? " if the name matched" : " if trusted");
    return el("span", { class: "grade grade-" + key + sz, text: g, title: tip, attrs: { "aria-label": tip } });
  }
  // gradeBlock: badge plus the "A if trusted" hint for T / M grades.
  function gradeBlock(g, ifTrusted, small) {
    if (!ifTrusted) return gradeBadge(g, null, small);
    return el("span", { class: "grade-wrap" + (small ? " gw-sm" : "") }, gradeBadge(g, ifTrusted, small),
      el("span", { class: "grade-if", text: ifTrusted + " if " + (g === "M" ? "name ok" : "trusted"), attrs: { "aria-hidden": "true" } }));
  }
  function tlsPill(v) {
    if (!v) return null;
    const r = tlsRank(v);
    const cls = r === null ? "proto-unknown" : r <= 1 ? "proto-bad" : r <= 3 ? "proto-warn" : "proto-good";
    return el("span", { class: "proto " + cls, text: v, title: "Newest accepted protocol version: " + v });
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
    const txt = days < 0 ? "expired " + (-days) + " d ago" : days + " d";
    return el("span", { class: "days-" + (state || "ok"), text: txt });
  }
  function boolCell(label, v, opts) {
    // opts.good: which value is good (true/false); null = neutral
    opts = opts || {};
    let txt = "—", cls = "v-unk";
    if (v === true || v === false) {
      txt = v ? "yes" : "no";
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
        type: "button", class: "sort-btn", title: (c.title ? c.title + " · " : "") + "Sort by " + c.h,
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
        { h: "Severity", type: "sev", get: (f) => f.severity || "info" },
        { h: "Category", get: (f) => f.category },
        { h: "Finding", get: (f) => f.title },
        { h: "Detail", get: (f) => f.detail },
      ],
      row: (f) => el("tr", null,
        td(sevPill(f.severity), "nowrap"),
        td(f.category || "", "dim nowrap"),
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
    for (const s of ["critical", "high", "medium", "low"]) if (c[s]) out.push(el("span", { class: "sev sev-" + s, text: c[s] + " " + s, title: c[s] + " " + s + " finding(s)" }));
    return out;
  }

  // ---------------------------------------------------------------- quantum
  function quantumBox(q) {
    if (!q) return null;
    const goodKex = q.keyExchange === "post-quantum" || q.keyExchange === "pq-hybrid";
    return el("div", { class: "qbox " + (goodKex ? "q-good" : "q-bad") },
      el("h4", null, "⚛ Quantum readiness"),
      el("div", { class: "qbox-row" },
        el("span", null, el("span", { class: "lbl", text: "Key exchange", title: "Protection of session keys against harvest-now-decrypt-later" }), qPill(q.keyExchange, "unknown")),
        el("span", null, el("span", { class: "lbl", text: "Authentication", title: "Certificates / host keys" }), qPill(q.authentication, "unknown"))),
      q.verdict ? el("p", { class: "verdict", text: q.verdict }) : null,
      isArr(q.pqAlgorithms) ? el("div", { class: "algs" }, el("span", { class: "lbl", text: "PQ algorithms: " }), chips(q.pqAlgorithms)) : null);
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
      const state = p.error && !p.supported ? "unknown: " + p.error : p.supported ? "supported" : "not supported";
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
          proto, " ", el("span", { class: "ord", text: list.length + " suite" + (list.length === 1 ? "" : "s") }),
          o === true ? el("span", { class: "ord", text: "· server order enforced", title: "The server picks the suite from its own preference list (# = server preference)" }) :
          o === false ? el("span", { class: "ord", text: "· client order", title: "The server follows the client's preference" }) : null));
      },
      cols: [
        { h: "#", title: "Position in server preference order", type: "num", get: (c) => (so(c) === true ? pos.get(c) : null) },
        { h: "Cipher suite", get: (c) => c.name },
        { h: "Kex", get: (c) => c.keyExchange },
        { h: "Auth", get: (c) => c.auth },
        { h: "Cipher", get: (c) => c.cipher },
        { h: "Bits", type: "num", get: (c) => c.bits },
        { h: "MAC", get: (c) => c.mac || (c.aead ? "AEAD" : "") },
        { h: "PFS", type: "bool", title: "Forward secrecy", get: (c) => !!c.pfs },
        { h: "Strength", type: "str", get: (c) => c.strength },
        { h: "Note / kex detail", get: (c) => [c.note, c.kexDetail].filter(Boolean).join(" · ") },
      ],
      row: (c) => el("tr", null,
        td(so(c) === true ? String(pos.get(c)) : "", "num dim"),
        td(c.name, "mono", c.id !== undefined ? "0x" + Number(c.id).toString(16).padStart(4, "0") : null),
        td(c.keyExchange || ""),
        td(c.auth || ""),
        td(c.cipher || ""),
        td(c.bits ? String(c.bits) : "", "num"),
        td(c.mac || (c.aead ? "AEAD" : ""), "nowrap"),
        td(c.pfs ? el("span", { class: "yes", text: "✓", title: "Forward secrecy" }) : el("span", { class: "no", text: "✗", title: "No forward secrecy" })),
        td(strPill(c.strength)),
        td([c.note || "", c.note && c.kexDetail ? " · " : "", c.kexDetail ? el("span", { class: "mono", text: c.kexDetail }) : null], "dim")),
    });
  }
  function groupsTable(groups, negotiated, key) {
    return dataTable({
      key: key + ":groups", rows: groups || [],
      cols: [
        { h: "Group", get: (g) => g.name },
        { h: "Protocol", type: "tls", get: (g) => g.protocol },
        { h: "Quantum", type: "q", get: (g) => g.quantum },
        { h: "Bits", type: "num", get: (g) => g.bits },
        { h: "Strength", type: "str", get: (g) => g.strength },
      ],
      row: (g) => el("tr", null,
        td([el("span", { class: "mono", text: g.name }), g.name && g.name === negotiated ? el("span", { class: "ord", text: "· negotiated", title: "Chosen for a modern client" }) : null]),
        td(g.protocol || "", "dim nowrap"),
        td(qPill(g.quantum, "—")),
        td(g.bits ? String(g.bits) : "", "num"),
        td(strPill(g.strength))),
    });
  }

  // -------------------------------------------------------- vulnerabilities
  const VULN_CLS = { vulnerable: "vs-bad", "not vulnerable": "vs-ok", inconclusive: "vs-warn", "not tested": "vs-na" };
  const VULN_TIPS = {
    vulnerable: "The server is affected", "not vulnerable": "Checked: not affected",
    inconclusive: "The check could not reach a verdict", "not tested": "Not checked (e.g. intrusive probes skipped)",
  };
  function vulnPill(st) {
    return el("span", { class: "vstat " + (VULN_CLS[st] || "vs-na"), text: st || "unknown", title: VULN_TIPS[st] || "" });
  }
  const vulnCount = (s) => (s.tls && s.tls.vulnerabilities ? s.tls.vulnerabilities.filter((v) => v.status === "vulnerable").length : 0);
  function vulnTable(vulns, key) {
    const list = (vulns || []).slice().sort((a, b) =>
      (VULN_RANK[b.status] || 0) - (VULN_RANK[a.status] || 0) || sevRank(b.severity) - sevRank(a.severity));
    return dataTable({
      key: key + ":vulns", rows: list,
      cols: [
        { h: "Vulnerability", get: (v) => v.name || v.id },
        { h: "CVE", get: (v) => v.cve },
        { h: "Status", type: "vuln", get: (v) => v.status },
        { h: "Severity", type: "sev", title: "Severity if vulnerable", get: (v) => v.severity },
        { h: "Check", title: "active = probed on the wire; derived = concluded from the scan data", get: (v) => (v.active ? "active" : "derived") },
        { h: "Detail", get: (v) => v.detail },
      ],
      row: (v) => el("tr", { class: v.status === "vulnerable" ? "row-bad" : null },
        td(v.name || v.id || "", "nowrap", v.id || null),
        td(v.cve || "", "mono nowrap"),
        td(vulnPill(v.status), "nowrap"),
        td(el("span", { class: v.status === "vulnerable" ? null : "muted" }, sevPill(v.severity)), "nowrap"),
        td(el("span", {
          class: "tag " + (v.active ? "tag-active" : "tag-derived"), text: v.active ? "active" : "derived",
          title: v.active ? "Actively probed on the wire" : "Derived from the protocol / cipher scan data",
        })),
        td(v.detail || "", "dim")),
    });
  }

  // ----------------------------------------------------- client simulation
  function simTable(sims, key) {
    return dataTable({
      key: key + ":sims", rows: sims || [],
      cols: [
        { h: "Client", get: (x) => x.client },
        { h: "Protocol", type: "tls", get: (x) => x.protocol },
        { h: "Cipher", get: (x) => x.cipher },
        { h: "Group", get: (x) => x.group },
        { h: "PQ", type: "q", title: "Quantum readiness of the negotiated key exchange", get: (x) => x.quantum },
        { h: "Error", get: (x) => x.error },
      ],
      row: (x) => {
        const pq = x.quantum === "pq-hybrid" || x.quantum === "post-quantum";
        return el("tr", { class: x.error ? "row-bad" : null },
          td(x.client || "", "nowrap"),
          td(x.protocol ? el("span", { class: "proto " + protoClass({ name: x.protocol, supported: true }), text: x.protocol }) : "", "nowrap"),
          td(x.cipher || "", "mono"),
          td(x.group ? el("span", { class: "mono", text: x.group }) : "", "nowrap"),
          td(pq ? el("span", { class: "qpill q-" + x.quantum, text: "PQ", title: Q_TIPS[x.quantum] }) : (x.quantum ? el("span", { class: "no", text: "—", title: x.quantum }) : ""), "nowrap"),
          td(x.error ? el("span", { class: "error", text: x.error }) : ""));
      },
    });
  }

  // ------------------------------------------------------------ HTTP headers
  function httpBox(h) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell("Status", h.status ? String(h.status) : "", null, "HTTP status of GET /"));
    g.appendChild(textCell("Server", h.server, "mono", "Server response header"));
    const days = h.hstsMaxAge ? Math.floor(h.hstsMaxAge / 86400) : 0;
    if (h.hsts) {
      g.appendChild(textCell("HSTS max-age", days + " day" + (days === 1 ? "" : "s"), days >= 180 ? "v-good" : "v-warn",
        "Strict-Transport-Security max-age (" + (h.hstsMaxAge || 0) + " s); ≥ 180 days recommended"));
    } else {
      g.appendChild(textCell("HSTS", "missing", "v-bad", "No Strict-Transport-Security header: first visits can be downgraded to HTTP"));
    }
    g.appendChild(boolCell("includeSubDomains", h.hsts ? !!h.hstsIncludeSubdomains : null, { good: true, bad: "warn", tip: "HSTS also covers all subdomains" }));
    g.appendChild(boolCell("preload", h.hsts ? !!h.hstsPreload : null, { good: true, bad: "warn", tip: "HSTS preload directive (browser preload list)" }));
    g.appendChild(textCell("Content-Encoding", h.contentEncoding || "none", h.contentEncoding ? "v-warn" : "v-good",
      "HTTP compression of responses (BREACH surface)"));
    g.appendChild(boolCell("HPKP", !!h.hpkp, { good: false, bad: "warn", tip: "HTTP Public Key Pinning is deprecated and can lock out users" }));
    return [g,
      h.hsts ? el("p", { class: "note mono", text: "Strict-Transport-Security: " + h.hsts }) : null,
      h.contentEncoding ? el("p", { class: "note", text: "Responses are compressed (" + h.contentEncoding + "). If a page reflects user input next to secrets such as CSRF tokens, BREACH can recover them; disable compression for such pages or mask the secrets." }) : null,
      h.hpkp ? el("p", { class: "note", text: "HPKP (Public-Key-Pins) is deprecated and ignored by browsers; remove the header." }) : null,
      h.error ? el("p", { class: "error", text: "HTTP error: " + h.error }) : null];
  }
  function tlsMisc(t) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(textCell("Negotiated group", t.negotiatedGroup, "mono", "Key-exchange group a modern client ends up with"));
    if (t.sni) g.appendChild(textCell("SNI", t.sni));
    if (t.starttls) g.appendChild(textCell("STARTTLS", t.starttls));
    g.appendChild(textCell("ALPN", isArr(t.alpn) ? t.alpn.join(", ") : ""));
    g.appendChild(boolCell("Chain trusted", t.chainTrusted, { good: true, tip: "Chain validates against the system trust store" }));
    g.appendChild(boolCell("Hostname match", t.hostnameMatch, { good: true, tip: "Leaf certificate covers the scanned host name" }));
    g.appendChild(boolCell("OCSP stapled", !!t.ocspStapled, { good: true, bad: "warn", tip: "OCSP response stapled in the handshake" }));
    g.appendChild(boolCell("Secure renegotiation", t.secureRenegotiation, { good: true, tip: "RFC 5746" }));
    g.appendChild(boolCell("Compression", t.compression, { good: false, tip: "TLS compression enables CRIME" }));
    g.appendChild(boolCell("Session tickets", t.sessionTicket, { good: null }));
    g.appendChild(boolCell("Extended master secret", t.extendedMasterSecret, { good: true, bad: "warn", tip: "RFC 7627" }));
    g.appendChild(boolCell("Fallback SCSV", t.fallbackScsv, { good: true, bad: "warn", tip: "RFC 7507 downgrade protection" }));
    g.appendChild(boolCell("Heartbeat", t.heartbeat, { good: false, bad: "warn", tip: "Heartbeat extension (Heartbleed surface)" }));
    return g;
  }
  function tlsSection(t, key) {
    const out = [];
    out.push(sub("Protocols", null, protocolRow(t.protocols)));
    out.push(sub("Connection properties", null, tlsMisc(t),
      t.chainError ? el("p", { class: "error", text: "Chain error: " + t.chainError }) : null));
    if (t.http) out.push(sub("HTTP headers", null, httpBox(t.http)));
    if (isArr(t.cipherSuites)) {
      out.push(subCollapsible("Cipher suites", t.cipherSuites.length, false, cipherTable(t.cipherSuites, t.serverCipherOrder, key)));
    }
    if (isArr(t.groups)) out.push(subCollapsible("Key-exchange groups", t.groups.length, true, groupsTable(t.groups, t.negotiatedGroup, key)));
    if (isArr(t.simulations)) {
      const nPQ = t.simulations.filter((x) => x.quantum === "pq-hybrid" || x.quantum === "post-quantum").length;
      const nErr = t.simulations.filter((x) => x.error).length;
      const d = subCollapsible("Client simulations", t.simulations.length, false,
        el("p", { class: "note", text: "What common clients would negotiate with this server: " + nPQ + " with a post-quantum key exchange" + (nErr ? ", " + nErr + " failing" : "") + "." }),
        simTable(t.simulations, key));
      out.push(d);
    }
    if (isArr(t.signatureSchemes)) out.push(subCollapsible("Signature schemes", t.signatureSchemes.length, false, chips(t.signatureSchemes)));
    if (isArr(t.chains)) {
      const chainsEl = t.chains.map((chain, i) => el("div", { class: "chain" },
        t.chains.length > 1 ? el("p", { class: "chain-head", text: "Chain " + (i + 1) + " of " + t.chains.length + " (" + chain.length + " certificate" + (chain.length === 1 ? "" : "s") + ")" }) : null,
        (chain || []).map((c, j) => certCard(c, { chainPos: j, chainLen: chain.length, key: key + ":chain" + i + "." + j }))));
      out.push(subCollapsible("Certificate chain" + (t.chains.length > 1 ? "s" : ""), t.chains.reduce((a, c) => a + (c ? c.length : 0), 0), true, chainsEl));
    }
    return out;
  }

  // -------------------------------------------------------------------- SSH
  function algTable(algs, key) {
    return dataTable({
      key, rows: algs || [],
      cols: [
        { h: "Algorithm", get: (a) => a.name },
        { h: "Strength", type: "str", get: (a) => a.strength },
        { h: "Quantum", type: "q", get: (a) => a.quantum },
        { h: "Note", get: (a) => a.note },
      ],
      row: (a) => el("tr", null,
        td(a.name, "mono"), td(strPill(a.strength)), td(qPill(a.quantum, "—")), td(a.note || "", "dim")),
    });
  }
  function sshSection(s, key) {
    const out = [];
    const kv = kvList();
    kv.add("Banner", s.banner, "mono");
    kv.add("Protocol", s.protoVersion);
    kv.add("Software", s.software, "mono");
    kv.add("Comments", s.comments);
    out.push(sub("Server", null, kv));
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell("Strict KEX", s.strictKex === undefined ? null : !!s.strictKex, { good: true, tip: "kex-strict-s-v00@openssh.com — Terrapin (CVE-2023-48795) mitigation" }));
    g.appendChild(boolCell("ext-info", s.extInfo === undefined ? false : !!s.extInfo, { good: null, tip: "RFC 8308 extension negotiation" }));
    g.appendChild(boolCell("First KEX follows", s.firstKexFollows === undefined ? false : !!s.firstKexFollows, { good: null }));
    g.appendChild(textCell("Compression", isArr(s.compression) ? s.compression.join(", ") : "", "mono"));
    out.push(g);
    const tables = [["Key exchange", s.kexAlgorithms, true], ["Host-key algorithms", s.hostKeyAlgorithms, true], ["Ciphers", s.ciphers, false], ["MACs", s.macs, false]];
    for (const [title, algs, open] of tables) if (isArr(algs)) out.push(subCollapsible(title, algs.length, open, algTable(algs, key + ":ssh:" + title)));
    if (isArr(s.hostKeys)) out.push(subCollapsible("Host keys", s.hostKeys.length, true, s.hostKeys.map((c, i) => certCard(c, { key: key + ":hostkey" + i }))));
    if (isArr(s.hostKeyErrors)) out.push(sub("Host-key errors", s.hostKeyErrors.length, el("ul", { class: "plain" }, s.hostKeyErrors.map((e) => el("li", { class: "error", text: e })))));
    return out;
  }

  // ------------------------------------------------------- change tracking
  // A change touching identity (not a plain renewal) is shown as serious.
  const SERIOUS_CHANGE = /^(subject:|issuer:|names removed|public key:|SSH principals)/i;
  const CHANGE_TIPS = {
    new: "First time this certificate / key was seen",
    unchanged: "Same as at the previous check",
    changed: "Differs from the previous check",
    excluded: "Excluded from the certificate cache",
  };
  function changeSerious(ch) {
    return !!ch && ch.status === "changed" && !ch.renewal && (ch.changes || []).some((x) => SERIOUS_CHANGE.test(String(x)));
  }
  function changePill(ch) {
    if (!ch || !ch.status) return null;
    const st = ch.status;
    const cls = st === "changed" ? (changeSerious(ch) ? "ch-bad" : "ch-warn") : st === "new" ? "ch-new" : st === "unchanged" ? "ch-ok" : "ch-na";
    const txt = st === "changed" && ch.renewal ? "renewed" : st;
    let tip = CHANGE_TIPS[st] || st;
    if (st === "changed") tip += (ch.renewal ? " (renewal: same identity, new validity)" : "") + (isArr(ch.changes) ? ": " + ch.changes.join("; ") : "");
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
    "x509-certificate": "X.509 certificate", "x509-csr": "CSR", "x509-crl": "CRL",
    "public-key": "public key", "private-key": "private key", "ssh-public-key": "SSH public key",
    "ssh-certificate": "SSH certificate", "ssh-private-key": "SSH private key", "pkcs12": "PKCS#12",
  };
  function daysText(d) {
    if (typeof d !== "number") return null;
    if (d < 0) return el("span", { class: "days-bad", text: "expired " + (-d) + " day" + (d === -1 ? "" : "s") + " ago" });
    const cls = d < 30 ? "days-warn" : "days-ok";
    return el("span", { class: cls, text: d + " day" + (d === 1 ? "" : "s") + " left" });
  }
  function listOrCollapsible(list, threshold) {
    if (!isArr(list)) return null;
    if (list.length <= threshold) return chips(list);
    const d = el("details", { class: "inline" },
      el("summary", { text: "+" + (list.length - threshold) + " more (" + list.length + " total)" }), chips(list.slice(threshold)));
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
    if (c.keyAlgorithm) return c.keyAlgorithm + " key";
    return KIND_LABEL[c.kind] || c.kind || "item";
  }
  function certCard(c, opts) {
    opts = opts || {};
    const card = el("div", { class: "cert" });
    // ---- header
    const badges = [];
    if (opts.chainPos !== undefined) {
      const pos = opts.chainPos === 0 ? "leaf" : c.selfSigned ? "root" : "intermediate";
      badges.push(el("span", { class: "cert-idx", text: "#" + opts.chainPos + " " + pos }));
    }
    badges.push(el("span", { class: "badge b-kind", text: KIND_LABEL[c.kind] || c.kind || "unknown" }));
    if (c.isCA) badges.push(el("span", { class: "badge b-ca", text: "CA", title: "basicConstraints CA:TRUE" }));
    if (c.selfSigned) badges.push(el("span", { class: "badge b-self", text: "self-signed" }));
    if (c.trusted === true) badges.push(el("span", { class: "badge b-ok", text: "trusted" }));
    if (c.trusted === false) badges.push(el("span", { class: "badge b-bad", text: "untrusted" }));
    if (c.encrypted === true) badges.push(el("span", { class: "badge b-ok", text: "encrypted", title: "Private key is passphrase-protected" }));
    if (c.encrypted === false) badges.push(el("span", { class: "badge b-self", text: "unencrypted", title: "Private key is stored without a passphrase" }));
    if (c.mustStaple) badges.push(el("span", { class: "badge", text: "must-staple" }));
    if (c.change) badges.push(changePill(c.change));
    if (typeof c.daysLeft === "number" && c.daysLeft < 0) badges.push(el("span", { class: "badge b-bad", text: "expired" }));
    const w = worstOf(c.findings);
    if (w && sevRank(w) >= 2) badges.push(sevPill(w));
    card.appendChild(el("div", { class: "cert-head" }, el("span", { class: "cert-title", text: certTitle(c) }), badges));

    // ---- body
    const kv = kvList();
    if (c.subject && c.subject !== certTitle(c)) kv.add("Subject", c.subject);
    kv.add("Issuer", c.issuer);
    kv.add("SANs", listOrCollapsible(c.sans, 8), null);
    if (c.notBefore || c.notAfter) {
      kv.add("Validity", [fmtDate(c.notBefore) || "?", " → ", fmtDate(c.notAfter) || "?",
        typeof c.daysLeft === "number" ? " · " : "", daysText(c.daysLeft),
        c.validityDays ? el("span", { class: "no", text: " · " + c.validityDays + "-day lifetime" }) : null]);
    } else if (typeof c.daysLeft === "number") {
      kv.add("Validity", daysText(c.daysLeft));
    }
    const keyBits = [];
    if (c.keyAlgorithm) keyBits.push(c.keyAlgorithm);
    if (c.keyBits) keyBits.push(c.keyBits + " bits");
    if (c.curve) keyBits.push(c.curve);
    if (c.keyFamily && c.keyFamily !== c.keyAlgorithm) keyBits.push("family " + c.keyFamily);
    if (c.securityBits) keyBits.push("≈" + c.securityBits + "-bit security");
    if (c.rsaExponent) keyBits.push("e=" + c.rsaExponent);
    kv.add("Key", keyBits.join(" · "), null, c.keyOid ? "OID " + c.keyOid : null);
    if (c.keyQuantum || c.sigQuantum) {
      kv.add("Quantum", el("span", { class: "pill-row" },
        c.keyQuantum ? el("span", null, el("span", { class: "no", text: "key " }), qPill(c.keyQuantum)) : null,
        c.sigQuantum ? el("span", null, el("span", { class: "no", text: "signature " }), qPill(c.sigQuantum)) : null));
    }
    kv.add("Signature", c.signatureAlgorithm ? c.signatureAlgorithm + (c.signatureHash ? " (" + c.signatureHash + ")" : "") : "", null, c.signatureOid ? "OID " + c.signatureOid : null);
    kv.add("Serial", c.serial, "mono");
    if (c.version) kv.add("Version", "v" + c.version);
    if (c.pathLen !== undefined && c.pathLen !== null) kv.add("Path length", String(c.pathLen));
    kv.add("Key usage", isArr(c.keyUsage) ? chips(c.keyUsage) : null);
    kv.add("Ext. key usage", isArr(c.extKeyUsage) ? chips(c.extKeyUsage) : null);
    kv.add("Policies", isArr(c.policies) ? chips(c.policies) : null);
    kv.add("OCSP", isArr(c.ocspServers) ? c.ocspServers.join("\n") : null, "mono");
    kv.add("CRL", isArr(c.crlPoints) ? c.crlPoints.join("\n") : null, "mono");
    kv.add("CA issuers (AIA)", isArr(c.issuerUrls) ? c.issuerUrls.join("\n") : null, "mono");
    if (c.sctCount) kv.add("SCTs", String(c.sctCount), null, "Embedded Certificate Transparency timestamps");
    kv.add("Extensions", listOrCollapsible(c.extensions, 6));
    // SSH
    kv.add("SSH key type", c.sshKeyType, "mono");
    kv.add("SSH cert type", c.sshCertType);
    kv.add("Key ID", c.sshKeyId, "mono");
    kv.add("Principals", isArr(c.sshPrincipals) ? chips(c.sshPrincipals) : null);
    kv.add("Signing CA", c.sshCaKey, "mono");
    kv.add("Critical options", isArr(c.sshCriticalOptions) ? chips(c.sshCriticalOptions) : null);
    kv.add("SSH extensions", isArr(c.sshExtensions) ? chips(c.sshExtensions) : null);
    kv.add("Comment", c.comment);
    kv.add("Source", c.source, "mono");
    if (c.change) {
      const ch = c.change;
      if (ch.status === "changed" && isArr(ch.changes)) {
        kv.add(ch.renewal ? "Renewal" : "Changes", el("ul", { class: "plain changes" + (changeSerious(ch) ? " serious" : "") },
          ch.changes.map((x) => el("li", { text: x }))));
      }
      kv.add("Previous SHA-256", ch.status === "changed" ? fpRow(ch.previousFingerprint, "previous SHA-256 fingerprint") : null, null, "Fingerprint seen at the previous check");
      kv.add("First seen", fmtDate(ch.firstSeen), null, "First time the certificate cache recorded this key");
      kv.add("Last checked", fmtDate(ch.lastSeen), null, "Previous check that saw it");
      kv.add("Cache key", ch.cacheKey, "mono");
    }
    kv.add("SHA-256", fpRow(c.fingerprintSha256, "SHA-256 fingerprint"));
    kv.add("SHA-1", fpRow(c.fingerprintSha1, "SHA-1 fingerprint"));
    kv.add("SPKI SHA-256", fpRow(c.spkiSha256, "SPKI SHA-256 pin"), null, "Base64 SHA-256 of the SubjectPublicKeyInfo (pinning)");
    // make multi-line URL lists render one per line
    for (const dd of kv.querySelectorAll("dd.mono")) dd.style.whiteSpace = "pre-line";
    card.appendChild(kv);

    if (isArr(c.findings)) {
      const open = sevRank(worstOf(c.findings)) >= 3;
      const d = el("details", { class: "inline" }, el("summary", { text: "Findings (" + c.findings.length + ")" }),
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
  const PROTO_NAMES = { tls: "TLS", ssh: "SSH", rdp: "RDP", ike: "IKE", dns: "DNS", dnssec: "DNSSEC" };
  const protoName = (p) => PROTO_NAMES[p] || p || "unknown";
  function protoPill(p) {
    return el("span", { class: "proto proto-svc proto-" + (PROTO_NAMES[p] ? p : "other"), text: protoName(p) });
  }
  // tick: ✓ / ✗ / — with colour; good = which value is good (null = neutral).
  function tick(v, good, title) {
    if (v !== true && v !== false) return el("span", { class: "no", text: "—", title: title || "unknown" });
    const ok = good === null || good === undefined ? null : v === good;
    return el("span", { class: ok === null ? "" : ok ? "yes" : "no-bad", text: v ? "✓" : "✗", title: (title ? title + ": " : "") + (v ? "yes" : "no") });
  }
  function acceptPill(supported, bad) {
    return el("span", { class: "vstat " + (supported ? (bad ? "vs-bad" : "vs-ok") : "vs-na"), text: supported ? "accepted" : "refused" });
  }
  function kvCellNode(label, node, tip) {
    return el("div", { class: "kv-cell", title: tip || "" }, el("span", { class: "k", text: label }), el("span", { class: "v" }, node));
  }

  function rdpBox(r, key) {
    const out = [];
    const g = el("div", { class: "kv-grid" });
    g.appendChild(boolCell("NLA required", !!r.nlaRequired, { good: true, bad: "warn", tip: "The server only accepts CredSSP (Network Level Authentication)" }));
    g.appendChild(boolCell("Standard RDP security", !!r.standardSecurity, { good: false, tip: "Legacy RDP encryption: RC4, no server authentication" }));
    out.push(g);
    if (isArr(r.protocols)) {
      out.push(dataTable({
        key: key + ":rdp", rows: r.protocols,
        cols: [
          { h: "Security protocol", get: (x) => x.name },
          { h: "Accepted", type: "bool", get: (x) => !!x.supported },
          { h: "Detail", get: (x) => x.detail },
        ],
        row: (x) => {
          const legacy = /standard/i.test(x.name || "");
          return el("tr", { class: x.supported && legacy ? "row-bad" : null },
            td(x.name || "", "nowrap", x.flag !== undefined ? "flag 0x" + Number(x.flag).toString(16) : null),
            td(acceptPill(!!x.supported, legacy), "nowrap"),
            td(x.detail || "", "dim"));
        },
      }));
    }
    if (r.error) out.push(el("p", { class: "error", text: "RDP error: " + r.error }));
    return sub("RDP security", null, out);
  }

  const IKE_REFUSED = new Set(); // service keys whose refused transforms are shown
  function ikeBox(k, key) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(kvCellNode("Port", [String(k.port || ""), k.natt ? el("span", { class: "tag tag-active", text: "NAT-T", title: "Probed with the RFC 3948 non-ESP marker" }) : null]));
    g.appendChild(boolCell("IKEv2", !!k.ikev2, { good: true, bad: "warn" }));
    g.appendChild(boolCell("IKEv1 Main Mode", !!k.ikev1MainMode, { good: false, tip: "IKEv1 is deprecated (RFC 9395)" }));
    g.appendChild(boolCell("IKEv1 Aggressive", !!k.ikev1Aggressive, { good: false, tip: "Aggressive mode exposes the identity and a crackable hash" }));
    g.appendChild(boolCell("Aggressive + PSK", !!k.ikev1AggressivePsk, { good: false, tip: "The response hash allows offline cracking of the pre-shared key" }));
    g.appendChild(textCell("Preferred DH group", k.preferredGroup, "mono"));
    g.appendChild(boolCell("Cookie required", !!k.cookieRequired, { good: null, tip: "DoS protection (anti-clogging cookie)" }));
    g.appendChild(boolCell("Fragmentation", !!k.fragmentation, { good: null, tip: "IKEv2 message fragmentation (RFC 7383)" }));
    g.appendChild(boolCell("Intermediate exchange", !!k.intermediateExchange, { good: null, tip: "RFC 9242 IKE_INTERMEDIATE (needed for large PQ key exchanges)" }));
    g.appendChild(textCell("CERTREQ CAs", String(k.certRequests || 0), null, "CA hashes the responder requests certificates for"));
    const out = [g];
    if (isArr(k.vendorIds)) out.push(el("div", { class: "algs-row" }, el("span", { class: "lbl", text: "Vendor IDs: " }), chips(k.vendorIds)));
    if (isArr(k.transforms)) {
      const box = el("div");
      const nRef = k.transforms.filter((t) => !t.supported).length;
      const paint = () => {
        clear(box);
        const showRef = IKE_REFUSED.has(key);
        const rows = showRef ? k.transforms : k.transforms.filter((t) => t.supported);
        box.appendChild(el("div", { class: "toolbar slim" },
          el("span", { class: "no", text: rows.length + " of " + k.transforms.length + " transforms" }),
          nRef ? el("button", {
            type: "button", class: "small-btn", text: showRef ? "Hide refused" : "Show refused (" + nRef + ")", attrs: { "aria-pressed": String(showRef) },
            on: { click: () => { if (showRef) IKE_REFUSED.delete(key); else IKE_REFUSED.add(key); paint(); } },
          }) : null));
        box.appendChild(dataTable({
          key: key + ":ike", rows,
          cols: [
            { h: "Type", get: (t) => t.type },
            { h: "Transform", get: (t) => t.name },
            { h: "Key len", type: "num", get: (t) => t.keyLength },
            { h: "Accepted", type: "bool", get: (t) => !!t.supported },
            { h: "Strength", type: "str", get: (t) => t.strength },
            { h: "Quantum", type: "q", get: (t) => t.quantum },
            { h: "Note", get: (t) => t.note },
          ],
          row: (t) => el("tr", { class: t.supported ? null : "row-dim" },
            td(t.type || "", "dim nowrap"),
            td(t.name || "", "mono", t.id !== undefined ? "ID " + t.id : null),
            td(t.keyLength ? String(t.keyLength) : "", "num"),
            td(acceptPill(!!t.supported, false), "nowrap"),
            td(strPill(t.strength)),
            td(qPill(t.quantum, "—")),
            td(t.note || "", "dim")),
        }));
      };
      paint();
      out.push(subCollapsible("Transforms", k.transforms.length, true, box));
    }
    if (k.error) out.push(el("p", { class: "error", text: "IKE error: " + k.error }));
    return sub("IKE / IPsec", null, out);
  }

  function dnsServerBox(d) {
    const g = el("div", { class: "kv-grid" });
    g.appendChild(kvCellNode("Transport", el("span", { class: "pill-row" },
      el("span", { class: "proto " + (d.udp ? "proto-good" : "proto-off"), text: "UDP" }),
      el("span", { class: "proto " + (d.tcp ? "proto-good" : "proto-off"), text: "TCP" }))));
    g.appendChild(boolCell("Recursive", !!d.recursive, { good: null, tip: "Answers recursive queries" }));
    g.appendChild(boolCell("Open resolver", !!d.openResolver, { good: false, tip: "Recursion for anyone: usable for amplification DDoS" }));
    g.appendChild(boolCell("Validates DNSSEC", d.validatesDnssec === undefined ? null : d.validatesDnssec, { good: true, bad: "warn" }));
    g.appendChild(boolCell("EDNS", !!d.edns, { good: true, bad: "warn", tip: "EDNS(0) support" }));
    g.appendChild(textCell("Version", d.version, "mono", "version.bind answer (hide it to reduce information disclosure)"));
    return sub("DNS server", null, g, d.error && !d.zone ? el("p", { class: "error", text: "DNS error: " + d.error }) : null);
  }

  const DNS_ALGS = { 1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448" };
  const dnsAlg = (n, name) => (name || DNS_ALGS[n] || "alg") + (n !== undefined ? " (" + n + ")" : "");
  function dnssecState(d) {
    if (d.secure) return { cls: "vs-ok", text: "secure", tip: "DS → DNSKEY → RRSIG chain verified" };
    if (d.signed) return { cls: "vs-bad", text: "signed, not secure", tip: "The zone is signed but the chain of trust does not validate" };
    return { cls: "vs-na", text: "unsigned", tip: "No DNSSEC" };
  }
  function expiryLimits() {
    const w = parseInt(($("expiry-warn") || {}).value, 10), c = parseInt(($("expiry-crit") || {}).value, 10);
    return { warn: isNaN(w) ? 30 : w, crit: isNaN(c) ? 7 : c };
  }
  function dnssecBox(d, key) {
    const st = dnssecState(d);
    const out = [];
    const kv = kvList();
    kv.add("Zone", d.zone, "mono");
    kv.add("Resolver", d.resolver || "system resolver", d.resolver ? "mono" : null);
    kv.add("Status", el("span", { class: "pill-row" },
      el("span", { class: "vstat " + (d.signed ? "vs-ok" : "vs-na"), text: d.signed ? "signed" : "not signed" }),
      el("span", { class: "vstat " + st.cls, text: st.text, title: st.tip })));
    if (d.denial) {
      const den = String(d.denial).toUpperCase();
      if (den === "NSEC") {
        kv.add("Denial of existence", ["NSEC ", el("span", { class: "v-warn", text: "· zone walking possible", title: "NSEC chains let anyone enumerate every name in the zone" })]);
      } else {
        const bad = (d.nsec3Iterations || 0) > 0 || !!d.nsec3Salt;
        kv.add("Denial of existence", [d.denial, el("span", { class: bad ? "v-warn" : "no", text: " · iterations " + (d.nsec3Iterations || 0) + " · salt " + (d.nsec3Salt ? d.nsec3Salt : "none"), title: "RFC 9276: iterations should be 0 and the salt empty" }),
          d.nsec3OptOut ? el("span", { class: "no", text: " · opt-out" }) : null]);
      }
    }
    out.push(kv);
    if (d.error) out.push(el("p", { class: "error", text: "DNSSEC error: " + d.error }));
    if (isArr(d.keys)) {
      out.push(subCollapsible("DNSKEY records", d.keys.length, true, dataTable({
        key: key + ":dnskeys", rows: d.keys,
        cols: [
          { h: "Tag", type: "num", get: (x) => x.keyTag },
          { h: "Role", get: (x) => x.role },
          { h: "Algorithm", get: (x) => dnsAlg(x.algorithm, x.algorithmName) },
          { h: "Bits", type: "num", get: (x) => x.bits },
          { h: "Strength", type: "str", get: (x) => x.strength },
          { h: "Quantum", type: "q", get: (x) => x.quantum },
        ],
        row: (x) => el("tr", null,
          td(String(x.keyTag), "num mono", "flags " + x.flags),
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
      out.push(subCollapsible("DS records (parent)", d.ds.length, true, dataTable({
        key: key + ":ds", rows: d.ds,
        cols: [
          { h: "Tag", type: "num", get: (x) => x.keyTag },
          { h: "Algorithm", get: (x) => dnsAlg(x.algorithm, algByTag[x.algorithm]) },
          { h: "Digest", get: (x) => x.digestName || String(x.digestType) },
          { h: "Matches DNSKEY", type: "bool", get: (x) => !!x.matchesDnskey },
        ],
        row: (x) => el("tr", { class: x.matchesDnskey ? null : "row-bad" },
          td(String(x.keyTag), "num mono"),
          td(dnsAlg(x.algorithm, algByTag[x.algorithm]), "mono"),
          td([x.digestName || "", " ", el("span", { class: "no", text: "(" + x.digestType + ")" })], "nowrap"),
          td(tick(!!x.matchesDnskey, true, "DS matches a DNSKEY"))),
      })));
    }
    if (isArr(d.signatures)) {
      const lim = expiryLimits();
      const nBad = d.signatures.filter((x) => x.valid === false).length;
      out.push(subCollapsible("Signatures (RRSIG)", d.signatures.length + (nBad ? ", " + nBad + " invalid" : ""), true, dataTable({
        key: key + ":rrsig", rows: d.signatures,
        cols: [
          { h: "Covers", get: (x) => x.covers },
          { h: "Tag", type: "num", get: (x) => x.keyTag },
          { h: "Algorithm", get: (x) => dnsAlg(x.algorithm, algByTag[x.algorithm]) },
          { h: "Inception", type: "date", get: (x) => x.inception },
          { h: "Expiration", type: "date", get: (x) => x.expiration },
          { h: "Days left", type: "num", get: (x) => x.daysLeft },
          { h: "Valid", type: "bool", get: (x) => (x.valid === undefined || x.valid === null ? null : x.valid) },
          { h: "Error", get: (x) => x.error },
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
            td(tick(x.valid === undefined || x.valid === null ? null : x.valid, true, "Signature verifies")),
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
      out.push(subCollapsible("Nameservers", d.nameservers.length + (nDiff ? ", " + nDiff + " out of sync" : ""), true, dataTable({
        key: key + ":ns", rows: d.nameservers,
        cols: [
          { h: "Name", get: (n) => n.name },
          { h: "IP", get: (n) => n.ip },
          { h: "UDP", type: "bool", get: (n) => !!n.udp },
          { h: "TCP", type: "bool", get: (n) => !!n.tcp },
          { h: "SOA serial", type: "num", get: (n) => n.serial },
          { h: "Recursion", type: "bool", title: "Answers recursive queries (should be off on authoritative servers)", get: (n) => !!n.recursion },
          { h: "Error", get: (n) => n.error },
        ],
        row: (n) => el("tr", { class: n.error ? "row-bad" : null },
          td(n.name || "", "mono"),
          td(n.ip || "", "mono dim"),
          td(tick(!!n.udp, true, "UDP")),
          td(tick(!!n.tcp, true, "TCP")),
          td(n.serial ? el("span", { class: differ(n) ? "serial-diff" : "", text: String(n.serial), title: differ(n) ? "Differs from the majority serial " + major : "" }) : "", "num mono"),
          td(n.recursion ? el("span", { class: "no-bad", text: "✓ open", title: "Recursion enabled" }) : el("span", { class: "no", text: "✗" })),
          td(n.error ? el("span", { class: "error", text: n.error }) : "")),
      })));
    }
    return sub("DNSSEC", null, out);
  }

  // ---------------------------------------------------------------- service
  function protoLabel(s) {
    const p = s.protocol || "unknown";
    if (p === "tls") return "TLS" + (s.tls && s.tls.starttls && s.tls.starttls !== "none" ? " (STARTTLS " + s.tls.starttls + ")" : "");
    return protoName(p);
  }
  function svcKey(s) { return (s.host || s.target || "") + ":" + s.port + "/" + (s.protocol || ""); }
  function certExpiryMeta(s) {
    if (typeof s.certDaysLeft !== "number") return null;
    const st = expiryState(s.certDaysLeft, s.findings);
    const d = s.certDaysLeft;
    const txt = d < 0 ? "cert expired " + (-d) + " day" + (d === -1 ? "" : "s") + " ago" : "cert " + d + " day" + (d === 1 ? "" : "s") + " left";
    return el("span", { class: "days-" + st, text: "📅 " + txt, title: "Earliest-expiring certificate" + (s.certExpiry ? ": " + fmtDate(s.certExpiry) : "") });
  }
  function serviceCard(s, defaultOpen) {
    const w = worstOf(s.findings);
    const d = el("details", {
      class: "svc w-" + (w || "none"),
      dataset: { key: svcKey(s), filter: [s.target, s.host, s.ip, s.port, s.protocol, s.service, s.tlsVersion, s.grade].join(" ").toLowerCase() },
    });
    d.open = defaultOpen;
    const hostport = (s.host || s.target || "?") + ":" + s.port;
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
        if (s.ike.ikev1MainMode || s.ike.ikev1Aggressive) meta.push(el("span", { class: "vstat vs-bad", text: "IKEv1", title: "IKEv1 enabled (deprecated)" }));
      }
      if (s.dns && (s.dns.zone || s.protocol === "dnssec")) { const st = dnssecState(s.dns); meta.push(el("span", { class: "vstat " + st.cls, text: st.text, title: st.tip })); }
      if (s.dns && s.dns.openResolver) meta.push(el("span", { class: "vstat vs-bad", text: "open resolver" }));
    } else {
      meta.push(el("span", { text: s.protocol || "unknown" }));
    }
    meta.push(certExpiryMeta(s));
    // count pills cover low..critical; show a single pill when the worst is only info/ok
    if (w && sevRank(w) < 2) meta.push(el("span", { title: "Worst finding" }, sevPill(w)));
    meta.push(...sevCountPills(s.findings));
    const nv = vulnCount(s);
    if (nv) meta.push(el("span", { class: "vstat vs-bad", text: nv + " vulnerable", title: "Confirmed vulnerabilities" }));
    const nch = changedCount(s);
    if (nch) {
      const serious = svcCerts(s).some((c) => changeSerious(c.change));
      meta.push(el("span", { class: "badge chg " + (serious ? "ch-bad" : "ch-warn"), text: nch + " cert" + (nch === 1 ? "" : "s") + " changed", title: "Certificates / host keys that differ from the previous check" }));
    }
    if (s.quantum && s.quantum.keyExchange) meta.push(el("span", { title: "Key exchange quantum readiness" }, qPill(s.quantum.keyExchange)));
    if (s.ip && s.ip !== s.host) meta.push(el("span", { class: "mono", text: s.ip, title: "IP address" }));
    if (s.duration) meta.push(el("span", { text: "⏱ " + s.duration, title: "Scan duration" }));
    if (s.error) meta.push(el("span", { class: "error", text: s.error }));
    d.appendChild(el("summary", null,
      gradeBlock(s.grade, s.gradeIfTrusted),
      el("div", { class: "svc-title" },
        el("div", { class: "svc-name" }, hostport, s.service ? el("span", { class: "svc-service", text: " · " + s.service }) : " · " + protoLabel(s)),
        s.target && s.target !== hostport && s.target !== s.host ? el("div", { class: "svc-meta", text: "target: " + s.target }) : null,
        el("div", { class: "svc-meta" }, meta),
        isArr(s.gradeCaps) ? el("div", { class: "caps" }, el("span", { class: "caps-l", text: "Grade limited by:" }),
          el("ul", null, s.gradeCaps.map((x) => el("li", { text: x })))) : null)));
    // body is built lazily on first open to keep large scans fast
    let built = false;
    const key = svcKey(s);
    const build = () => {
      if (built) return;
      built = true;
      const body = el("div", { class: "svc-body" });
      if (s.error) body.appendChild(el("p", { class: "error", text: "Error: " + s.error }));
      body.appendChild(quantumBox(s.quantum) || document.createTextNode(""));
      if (isArr(s.findings)) body.appendChild(subCollapsible("Findings", s.findings.length, true, findingsTable(s.findings, key)));
      if (s.rdp) body.appendChild(rdpBox(s.rdp, key));
      if (s.ike) body.appendChild(ikeBox(s.ike, key));
      if (s.dns && (s.protocol === "dns" || !s.dns.zone)) body.appendChild(dnsServerBox(s.dns));
      if (s.dns && (s.dns.zone || s.protocol === "dnssec")) body.appendChild(dnssecBox(s.dns, key));
      if (s.tls && isArr(s.tls.vulnerabilities)) {
        const vs = s.tls.vulnerabilities;
        const nInc = vs.filter((v) => v.status === "inconclusive").length;
        body.appendChild(subCollapsible(
          ["Vulnerabilities ", nv ? el("span", { class: "vstat vs-bad", text: nv + " vulnerable" }) : el("span", { class: "vstat vs-ok", text: "none vulnerable" })],
          vs.length + (nInc ? ", " + nInc + " inconclusive" : ""), true, vulnTable(vs, key)));
      }
      if (s.tls) appendKids(body, tlsSection(s.tls, key));
      if (s.ssh) appendKids(body, sshSection(s.ssh, key));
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
    meta.push(el("span", { text: items.length + " item" + (items.length === 1 ? "" : "s") }));
    if (w && sevRank(w) < 2) meta.push(sevPill(w));
    meta.push(...sevCountPills(all));
    if (isArr(f.errors)) meta.push(el("span", { class: "error", text: f.errors.length + " error" + (f.errors.length === 1 ? "" : "s") }));
    d.appendChild(el("summary", null,
      el("span", { class: "grade grade-none", text: "📄", attrs: { "aria-hidden": "true" } }),
      el("div", { class: "svc-title" }, el("div", { class: "svc-name", text: f.name || "(unnamed)" }), el("div", { class: "svc-meta" }, meta))));
    const body = el("div", { class: "svc-body" });
    if (isArr(f.errors)) body.appendChild(el("ul", { class: "plain" }, f.errors.map((e) => el("li", { class: "error", text: e }))));
    if (!items.length && !isArr(f.errors)) body.appendChild(el("p", { class: "empty", text: "No certificates or keys recognised." }));
    items.forEach((it, i) => body.appendChild(certCard(it, { key: "file:" + f.name + "#" + i })));
    d.appendChild(body);
    return d;
  }

  // ------------------------------------------------------------------- mail
  const MODE_CLS = { enforce: "mode-good", testing: "mode-warn", none: "mode-bad" };
  function mtaModePill(mode) {
    const m = mode || "";
    return el("span", {
      class: "badge " + (MODE_CLS[m] || "mode-bad"), text: m ? "MTA-STS " + m : "no MTA-STS",
      title: m === "enforce" ? "Senders must use verified TLS" : m === "testing" ? "Policy published but only reported, not enforced" : "No enforced MTA-STS policy: STARTTLS can be stripped",
    });
  }
  function mailCard(m, defaultOpen) {
    const w = worstOf(m.findings);
    const d = el("details", { class: "svc w-" + (m.error && !w ? "high" : (w || "none")), dataset: { key: "mail:" + m.domain, filter: ["mail", m.domain].concat(m.mx || []).join(" ").toLowerCase() } });
    d.open = defaultOpen;
    const meta = [mtaModePill(m.mtaStsMode),
      el("span", { class: "badge " + (m.tlsRpt ? "mode-good" : "mode-warn"), text: m.tlsRpt ? "TLS-RPT" : "no TLS-RPT", title: "SMTP TLS reporting (RFC 8460)" }),
      el("span", { text: (m.mx || []).length + " MX" })];
    if (w && sevRank(w) < 2) meta.push(sevPill(w));
    meta.push(...sevCountPills(m.findings));
    if (m.error) meta.push(el("span", { class: "error", text: m.error }));
    d.appendChild(el("summary", null,
      el("span", { class: "grade grade-none", text: "✉", attrs: { "aria-hidden": "true" } }),
      el("div", { class: "svc-title" }, el("div", { class: "svc-name" }, m.domain || "?", el("span", { class: "svc-service", text: " · mail policy" })), el("div", { class: "svc-meta" }, meta))));
    const body = el("div", { class: "svc-body" });
    if (m.error) body.appendChild(el("p", { class: "error", text: "Error: " + m.error }));
    const kv = kvList();
    kv.add("MX hosts", isArr(m.mx) ? chips(m.mx) : el("span", { class: "no", text: "none found" }));
    kv.add("MTA-STS mode", mtaModePill(m.mtaStsMode));
    kv.add("MTA-STS record", m.mtaStsTxt, "mono", "_mta-sts TXT record");
    kv.add("Policy MX", isArr(m.mtaStsMx) ? chips(m.mtaStsMx) : null, null, "mx: patterns in the MTA-STS policy file");
    if (m.mtaStsMaxAge) kv.add("Policy max-age", m.mtaStsMaxAge + " s (" + Math.floor(m.mtaStsMaxAge / 86400) + " days)");
    kv.add("TLS-RPT", m.tlsRpt || el("span", { class: "v-warn", text: "not published" }), m.tlsRpt ? "mono" : null, "_smtp._tls TXT record");
    body.appendChild(kv);
    if (isArr(m.findings)) body.appendChild(subCollapsible("Findings", m.findings.length, true, findingsTable(m.findings, "mail:" + m.domain)));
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
  function summaryStats(r) {
    const svcs = r.services || [], files = r.files || [], mail = r.mail || [];
    const S = r.stats || computeStats(r);
    const tiles = [];
    const stat = (n, l, tip, cls) => tiles.push(el("div", { class: "stat" + (cls ? " " + cls : ""), title: tip || "" }, el("div", { class: "n", text: String(n) }), el("div", { class: "l", text: l })));
    const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");
    const grades = [];
    if (svcs.length) {
      stat(svcs.length, "services");
      const byP = S.byProtocol || {};
      let known = 0;
      for (const p of Object.keys(PROTO_NAMES)) {
        const n = byP[p] || 0;
        known += n;
        if (n) stat(n, PROTO_NAMES[p], plural(n, "service") + " detected as " + PROTO_NAMES[p]);
      }
      const other = svcs.length - known;
      if (other) stat(other, "closed / other", "Closed or disabled ports, errors or unknown protocols");
      const tls = svcs.filter((s) => s.tls).length;
      const ikes = svcs.filter((s) => s.ike);
      if (ikes.length) {
        const n = ikes.filter((s) => s.ike.ikev1MainMode || s.ike.ikev1Aggressive).length;
        stat(n, "IKEv1 enabled", "IKE responders still answering IKEv1 (deprecated by RFC 9395)", n ? "stat-bad" : "stat-good");
      }
      const zones = svcs.filter((s) => s.dns && (s.dns.zone || s.protocol === "dnssec"));
      if (zones.length) {
        const n = zones.filter((s) => !(s.dns.signed && s.dns.secure)).length;
        stat(n, "DNSSEC insecure", "Zones that are unsigned or whose chain of trust does not validate", n ? "stat-bad" : "stat-good");
      }
      const by = S.byTlsVersion || {}, best = S.byBestTls || {};
      for (const v of TLS_VERSIONS) {
        const n = by[v] || 0;
        const legacy = tlsRank(v) <= 3;
        if (!n && (legacy || !tls)) continue;
        stat(n, v, plural(n, "service") + " accept " + v + "; " + (best[v] || 0) + " have it as their newest version",
          n ? (tlsRank(v) <= 1 ? "stat-bad" : legacy ? "stat-warn" : "stat-good") : "");
      }
      const pq = typeof S.pqKeyExchange === "number" ? S.pqKeyExchange : 0;
      const kexSvcs = svcs.filter((s) => s.tls || s.ssh || s.ike).length;
      if (kexSvcs) stat(pq + "/" + kexSvcs, "PQ key exchange", "TLS / SSH / IKE services offering a hybrid or post-quantum key exchange", pq ? "stat-good" : "stat-warn");
      const vs = svcs.filter((s) => vulnCount(s) > 0).length;
      const names = Object.keys(S.vulnerable || {}).map((k) => k + ": " + S.vulnerable[k]).join(", ");
      if (tls) stat(vs, "vulnerable", "Services with at least one confirmed vulnerability" + (names ? " — " + names : ""), vs ? "stat-bad" : "stat-good");
      for (const g of GRADE_LIST) {
        const n = (S.byGrade || {})[g];
        if (n) grades.push(el("div", { class: "stat stat-grade", title: plural(n, "service") + " graded " + g }, gradeBadge(g, null, true), el("div", { class: "n", text: String(n) })));
      }
    }
    if (svcs.length || files.length) {
      stat(S.expired || 0, "expired certs", "Expired certificates", S.expired ? "stat-bad" : "");
      stat(S.expiringSoon || 0, "expiring soon", "Certificates within the expiry warning / critical limits", S.expiringSoon ? "stat-warn" : "");
      const certs = [];
      for (const s of svcs) certs.push(...svcCerts(s));
      for (const f of files) certs.push(...(f.items || []));
      const tracked = certs.filter((c) => c.change);
      if (tracked.length) {
        const nChanged = tracked.filter((c) => c.change.status === "changed").length;
        const nNew = tracked.filter((c) => c.change.status === "new").length;
        stat(nChanged, "changed certs", "Certificates / host keys that differ from the previous check", nChanged ? "stat-bad" : "stat-good");
        stat(nNew, "new certs", "Certificates / host keys seen for the first time", nNew ? "stat-new" : "");
      }
    }
    if (mail.length) stat(mail.length, "mail domains");
    if (files.length) {
      stat(files.length, "files");
      stat(files.reduce((a, f) => a + (f.items ? f.items.length : 0), 0), "items");
    }
    const c = S.bySeverity || {};
    for (const s of ["critical", "high", "medium"]) if (c[s]) stat(c[s], s, plural(c[s], s + " finding"), "stat-" + s);
    return el("div", { class: "summary-wrap" }, el("div", { class: "summary" }, tiles), grades.length ? el("div", { class: "summary grades" }, grades) : null);
  }

  // servicesOverview: one sortable row per service; activating a row opens
  // and scrolls to its card.
  function servicesOverview(svcs, key, pick) {
    return dataTable({
      key, cls: "overview", rows: svcs,
      cols: [
        { h: "Host", get: (s) => s.host || s.target },
        { h: "Port", type: "num", title: "Port · service", get: (s) => s.port },
        { h: "Proto", title: "Protocol", get: (s) => protoName(s.protocol) },
        { h: "TLS", type: "tls", title: "Newest accepted protocol version", get: (s) => s.tlsVersion },
        { h: "Grade", type: "grade", get: (s) => s.grade },
        { h: "PQ KEX", type: "q", title: "Post-quantum key exchange", get: (s) => (s.quantum ? s.quantum.keyExchange : null) },
        { h: "Cert days", type: "num", title: "Days until the earliest certificate expires", get: (s) => s.certDaysLeft },
        { h: "Worst", type: "sev", title: "Worst finding", get: (s) => worstOf(s.findings) },
        { h: "Vulns", type: "num", first: "desc", title: "Confirmed vulnerabilities", get: (s) => (s.tls && s.tls.vulnerabilities ? vulnCount(s) : null) },
        { h: "Changed", type: "num", first: "desc", title: "Certificates / host keys changed since the previous check", get: (s) => (svcCerts(s).some((c) => c.change) ? changedCount(s) : null) },
      ],
      row: (s) => {
        const w = worstOf(s.findings);
        const wf = (s.findings || []).find((f) => f.severity === w);
        const nv = vulnCount(s);
        return el("tr", { class: "clickable", on: { click: () => pick(svcKey(s)) } },
          td(el("button", { type: "button", class: "row-link", text: s.host || s.target || "?", title: "Show details of " + (s.host || s.target) + ":" + s.port })),
          td([String(s.port), s.service ? el("span", { class: "no", text: " · " + s.service }) : null], "nowrap"),
          td(PROTO_NAMES[s.protocol] ? protoPill(s.protocol) : (s.protocol || ""), "nowrap" + (PROTO_NAMES[s.protocol] ? "" : " dim")),
          td(tlsPill(s.tlsVersion), "nowrap"),
          td(gradeBlock(s.grade, s.gradeIfTrusted, true), "nowrap"),
          td(s.quantum && s.quantum.keyExchange ? qPill(s.quantum.keyExchange) : "", "nowrap"),
          td(daysShort(s.certDaysLeft, expiryState(s.certDaysLeft, s.findings)), "num nowrap", s.certExpiry ? fmtDate(s.certExpiry) : null),
          td(w ? [sevPill(w), wf && sevRank(w) >= 2 ? el("span", { class: "worst-t", text: " " + wf.title }) : null] : (s.error ? el("span", { class: "error", text: "error" }) : ""), "worst", wf ? wf.title : (s.error || null)),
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
        { h: "File", get: (x) => x.f.name },
        { h: "Kind", get: (x) => KIND_LABEL[x.it.kind] || x.it.kind },
        { h: "Name", get: (x) => certTitle(x.it) },
        { h: "Key", get: (x) => [x.it.keyAlgorithm, x.it.keyBits ? x.it.keyBits + " bits" : "", x.it.curve].filter(Boolean).join(" ") },
        { h: "Quantum", type: "q", title: "Key quantum readiness", get: (x) => x.it.keyQuantum },
        { h: "Expires", type: "date", get: (x) => x.it.notAfter },
        { h: "Days left", type: "num", get: (x) => x.it.daysLeft },
        { h: "Worst", type: "sev", title: "Worst finding", get: (x) => worstOf(x.it.findings) },
        { h: "Cache", title: "Change since the previous check", get: (x) => (x.it.change ? x.it.change.status : null) },
      ],
      row: (x) => {
        const it = x.it, w = worstOf(it.findings);
        return el("tr", { class: "clickable", on: { click: () => pick("file:" + x.f.name) } },
          td(el("button", { type: "button", class: "row-link", text: x.f.name + ((x.f.items || []).length > 1 ? " #" + (x.i + 1) : ""), title: "Show details of " + x.f.name })),
          td(KIND_LABEL[it.kind] || it.kind || "", "nowrap dim"),
          td(certTitle(it)),
          td([it.keyAlgorithm, it.keyBits ? it.keyBits + " bits" : "", it.curve].filter(Boolean).join(" "), "nowrap"),
          td(qPill(it.keyQuantum), "nowrap"),
          td(fmtDate(it.notAfter), "nowrap dim"),
          td(daysShort(it.daysLeft, expiryState(it.daysLeft, it.findings)), "num nowrap"),
          td(w ? sevPill(w) : "", "nowrap"),
          td(changePill(it.change), "nowrap"));
      },
    });
  }

  // renderResult replaces container's content with the rendered result while
  // preserving per-container UI state (filter text, which cards are open).
  function renderResult(container, r) {
    const st = container._state || (container._state = { filter: "", open: new Map() });
    for (const d of container.querySelectorAll("details.svc[data-key]")) st.open.set(d.dataset.key, d.open);
    clear(container);
    if (!r || (!isArr(r.services) && !isArr(r.files) && !isArr(r.mail))) {
      container.appendChild(el("p", { class: "empty", text: "No results (yet)." }));
      return;
    }
    container.appendChild(summaryStats(r));
    const svcs = r.services || [];
    const files = r.files || [];
    const mail = r.mail || [];
    const n = svcs.length + files.length + mail.length;
    const list = el("div", { class: "cards" });
    let search = null;
    const applyFilter = () => {
      const q = st.filter.trim().toLowerCase();
      for (const d of list.querySelectorAll("details.svc")) show(d, !q || (d.dataset.filter || "").includes(q));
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
    if (svcs.length > 1) {
      container.appendChild(el("h3", { class: "section-title", text: "Overview" }));
      container.appendChild(servicesOverview(svcs, cid + ":overview", pick));
    }
    const nItems = files.reduce((a, f) => a + (f.items ? f.items.length : 0), 0);
    if (nItems > 1) {
      container.appendChild(el("h3", { class: "section-title", text: "Certificates & keys" }));
      container.appendChild(filesOverview(files, cid + ":items", pick));
    }
    if (n > 1) {
      search = el("input", {
        type: "search", value: st.filter, placeholder: "Filter by host, IP, port, service, file name…",
        attrs: { "aria-label": "Filter results" },
        on: { input: (e) => { st.filter = e.target.value; applyFilter(); } },
      });
      const setAll = (open) => { for (const d of list.querySelectorAll("details.svc")) if (!d.classList.contains("hidden")) { d.open = open; st.open.set(d.dataset.key, open); } };
      container.appendChild(el("div", { class: "toolbar" }, search,
        el("button", { type: "button", class: "small-btn", text: "Expand all", on: { click: () => setAll(true) } }),
        el("button", { type: "button", class: "small-btn", text: "Collapse all", on: { click: () => setAll(false) } })));
    }
    const defOpen = n <= 3;
    const isOpen = (key) => (st.open.has(key) ? st.open.get(key) : defOpen);
    const sections = [svcs.length, mail.length, files.length].filter(Boolean).length;
    if (mail.length) {
      if (sections > 1) list.appendChild(el("h3", { class: "section-title", text: "Mail domains" }));
      for (const m of mail) list.appendChild(mailCard(m, isOpen("mail:" + m.domain)));
    }
    if (svcs.length) {
      if (sections > 1) list.appendChild(el("h3", { class: "section-title", text: "Services" }));
      for (const s of svcs) list.appendChild(serviceCard(s, isOpen(svcKey(s))));
    }
    if (files.length) {
      if (sections > 1) list.appendChild(el("h3", { class: "section-title", text: "Files" }));
      for (const f of files) list.appendChild(fileCard(f, isOpen("file:" + f.name)));
    }
    container.appendChild(list);
    if (st.filter) applyFilter();
  }

  const FORMATS = [["json", "JSON"], ["html", "HTML"], ["pdf", "PDF"], ["csv", "CSV"], ["md", "Markdown"], ["txt", "Text"]];
  function renderDownloads(container, id) {
    clear(container);
    if (!id) { show(container, false); return; }
    container.appendChild(el("span", { text: "Download:" }));
    for (const [f, label] of FORMATS) {
      container.appendChild(el("a", {
        href: "api/download?id=" + encodeURIComponent(id) + "&format=" + f,
        text: label, title: "Download the report as " + label, attrs: { download: "" },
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
  JobView.prototype.error = function (msg) {
    const e = this.o.error;
    if (!e) return;
    e.textContent = msg || "";
    show(e, !!msg);
  };
  JobView.prototype.start = function (id) {
    this.stop();
    this.id = id;
    this.lastSig = "";
    this.error("");
    renderDownloads(this.o.downloads, null);
    if (this.o.results) this.o.results._state = null;
    this.poll();
  };
  JobView.prototype.poll = async function () {
    const id = this.id;
    let job;
    try {
      job = await api("api/jobs/" + encodeURIComponent(id));
    } catch (e) {
      if (id !== this.id) return;
      this.error("Could not fetch job " + id + ": " + e.message);
      if (this.o.onEnd) this.o.onEnd(null);
      return;
    }
    if (id !== this.id) return;
    this.update(job);
    if (job.status === "running") {
      this.timer = setTimeout(() => this.poll(), 700);
    } else if (this.o.onEnd) {
      this.o.onEnd(job);
    }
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
      o.progress.querySelector(".progress-text").textContent =
        (running ? "Scanning… " : job.status + " · ") + done + " / " + (total || "?") + " services" + (total ? " (" + pct + "%)" : "");
      const log = o.progress.querySelector(".progress-log");
      const lines = job.log || [];
      if (log.childNodes.length !== lines.length) {
        const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 4;
        clear(log);
        for (const l of lines) log.appendChild(el("div", { class: "log-line", text: l }));
        if (atBottom) log.scrollTop = log.scrollHeight;
      }
    }
    if (job.error) this.error(job.error);
    else if (job.status === "cancelled") this.error("Scan cancelled — showing the results collected so far.");
    const r = job.result;
    const sig = job.status + "|" + (r ? ((r.services || []).length + "/" + (r.files || []).length + "/" + (r.mail || []).length + "/" + (r.stats ? 1 : 0)) : "none");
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
  function applyTheme(t) {
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
    else document.documentElement.removeAttribute("data-theme");
  }
  applyTheme(load("theme"));
  $("theme-btn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") ||
      (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    const next = cur === "light" ? "dark" : "light";
    applyTheme(next);
    store("theme", next);
  });

  // ---------------------------------------------------------------- version
  api("api/version").then((v) => { if (v && v.version) $("version").textContent = v.version; }).catch(() => {});

  // ------------------------------------------------------------------- scan
  const FIELDS = ["targets", "ports", "protocol", "starttls", "sni", "mode", "timeout", "concurrency", "expiry-warn", "expiry-crit", "safe",
    "files-expiry-warn", "files-expiry-crit", "no-cache", "files-no-cache",
    "check-tls", "check-ssh", "check-rdp", "check-ike", "check-dns", "check-mail"];
  const CHECKS = ["tls", "ssh", "rdp", "ike", "dns", "mail"];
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
    if (!Number.isInteger(warn) || warn < 0 || warn > 3650) return { err: "The expiry warning limit must be a whole number of days between 0 and 3650.", field: wId };
    if (!Number.isInteger(crit) || crit < 0 || crit > 3650) return { err: "The critical expiry limit must be a whole number of days between 0 and 3650.", field: cId };
    if (crit > warn) return { err: "The critical limit (" + crit + " days) must not be larger than the warning limit (" + warn + " days).", field: cId };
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
      scanStatus.textContent = job ? "Scan " + job.status + "." : "";
    },
  });
  $("scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    for (const f of FIELDS) saveField(f);
    const targets = $("targets").value.trim();
    if (!targets) { scanStatus.textContent = "Enter at least one target."; return; }
    const exp = checkScanExpiry();
    if (exp.err) { scanStatus.textContent = exp.err; $(exp.field).focus(); return; }
    const disable = CHECKS.filter((c) => !$("check-" + c).checked);
    if (disable.length === CHECKS.length) { scanStatus.textContent = "Enable at least one check."; $("check-tls").focus(); return; }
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
    };
    scanBtn.disabled = true;
    scanStatus.textContent = "Starting…";
    scanJob.error("");
    try {
      const res = await api("api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (!res || !res.id) throw new Error("server returned no job id");
      scanStatus.textContent = "Job " + res.id + " running.";
      show(cancelBtn, true);
      cancelBtn.disabled = false;
      const log = $("scan-progress").querySelector(".progress-log");
      clear(log);
      clear($("scan-results"));
      scanJob.start(res.id);
    } catch (err) {
      scanBtn.disabled = false;
      scanStatus.textContent = "";
      scanJob.error("Could not start scan: " + err.message);
    }
  });
  cancelBtn.addEventListener("click", async () => {
    if (!scanJob.id) return;
    cancelBtn.disabled = true;
    scanStatus.textContent = "Cancelling…";
    try {
      await api("api/jobs/" + encodeURIComponent(scanJob.id) + "/cancel", { method: "POST" });
    } catch (err) {
      scanJob.error("Cancel failed: " + err.message);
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
          el("button", { type: "button", class: "link-btn", text: "remove", attrs: { "aria-label": "Remove " + f.name },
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

  const filesBtn = $("files-btn"), filesStatus = $("files-status"), filesErr = $("files-error");
  $("files-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pem = $("pem").value;
    if (!pickedFiles.length && !pem.trim()) { filesStatus.textContent = "Add at least one file or paste some text."; return; }
    const exp = checkFilesExpiry();
    if (exp.err) { filesStatus.textContent = exp.err; $(exp.field).focus(); return; }
    saveField("files-expiry-warn"); saveField("files-expiry-crit"); saveField("files-no-cache");
    const fd = new FormData();
    fd.append("expiryWarnDays", String(exp.warn));
    fd.append("expiryCritDays", String(exp.crit));
    if ($("files-no-cache").checked) fd.append("noCache", "true");
    for (const f of pickedFiles) fd.append("files", f, f.name);
    if (pem.trim()) fd.append("pem", pem);
    filesBtn.disabled = true;
    filesStatus.textContent = "Analysing…";
    filesErr.textContent = ""; show(filesErr, false);
    try {
      const res = await api("api/files", { method: "POST", body: fd });
      const r = (res && res.result) || null;
      const container = $("files-results");
      container._state = null;
      renderResult(container, r);
      renderDownloads($("files-downloads"), res && res.id);
      const n = r && r.files ? r.files.reduce((a, f) => a + (f.items ? f.items.length : 0), 0) : 0;
      filesStatus.textContent = "Done: " + n + " item" + (n === 1 ? "" : "s") + " found.";
    } catch (err) {
      filesStatus.textContent = "";
      filesErr.textContent = "Analysis failed: " + err.message;
      show(filesErr, true);
    } finally {
      filesBtn.disabled = false;
    }
  });

  // ---------------------------------------------------------------- history
  const histList = $("history-list");
  let histActive = null;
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
      histList.appendChild(el("p", { class: "error", text: "Could not load history: " + err.message }));
      return;
    }
    clear(histList);
    if (!Array.isArray(items) || !items.length) {
      histList.appendChild(el("p", { class: "empty", text: "No scans or file checks yet." }));
      return;
    }
    histList.appendChild(dataTable({
      key: "history", cls: "hist-tbl", rows: items,
      cols: [
        { h: "When", type: "date", get: (h) => h.at },
        { h: "ID", get: (h) => h.id },
        { h: "Kind", get: (h) => (h.kind === "files" ? "files" : "scan") },
        { h: "Status", get: (h) => h.status },
        { h: "Summary", get: (h) => h.summary },
      ],
      row: (h) => el("tr", { class: "clickable" + (h.id === histActive ? " active" : ""), dataset: { id: h.id }, on: { click: () => openHistory(h) } },
        td(fmtLocal(h.at), "nowrap dim"),
        td(el("button", { type: "button", class: "row-link mono", text: h.id, title: "Show result of " + h.id }), "nowrap"),
        td(el("span", { class: "badge b-kind", text: h.kind === "files" ? "files" : "scan" })),
        td(h.status ? el("span", { class: "st st-" + h.status, text: h.status }) : ""),
        td(h.summary || "", "dim")),
    }));
  }
  function openHistory(h) {
    histActive = h.id;
    for (const tr of histList.querySelectorAll("tr[data-id]")) tr.classList.toggle("active", tr.dataset.id === h.id);
    $("history-title").textContent = (h.kind === "files" ? "File check " : "Scan ") + h.id;
    clear($("history-results"));
    $("history-results").appendChild(el("p", { class: "empty", text: "Loading…" }));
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
      cacheMsg("Could not load the certificate cache: " + e.message, true);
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
      cacheMsg("Failed: " + e.message, true);
    }
    await loadCache();
  }
  const droppedText = (r) => (typeof r.dropped === "number" ? r.dropped + " entr" + (r.dropped === 1 ? "y" : "ies") + " dropped." : "Done.");
  const cnOf = (subj) => { const m = /(?:^|,\s*)CN=([^,]+)/i.exec(subj || ""); return m ? m[1] : (subj || ""); };
  function daysUntil(t) {
    const x = Date.parse(t || "");
    return isNaN(x) ? null : Math.floor((x - Date.now()) / 86400000);
  }
  function cacheDetail(e) {
    const kv = kvList();
    kv.add("Cache key", e.key, "mono");
    kv.add("Subject", e.subject);
    kv.add("Issuer", e.issuer);
    kv.add("SANs", listOrCollapsible(e.sans, 12));
    kv.add("SSH principals", isArr(e.sshPrincipals) ? chips(e.sshPrincipals) : null);
    kv.add("Serial", e.serial, "mono");
    kv.add("Validity", e.notBefore || e.notAfter ? (fmtDate(e.notBefore) || "?") + " → " + (fmtDate(e.notAfter) || "?") : null);
    kv.add("Signature", e.signatureAlgorithm);
    kv.add("SHA-256", fpRow(e.fingerprintSha256, "SHA-256 fingerprint"));
    kv.add("SPKI SHA-256", fpRow(e.spkiSha256, "SPKI SHA-256 pin"));
    kv.add("Chain", isArr(e.chain) ? el("ol", { class: "plain" }, e.chain.map((x) => el("li", { text: x }))) : null);
    const out = [kv];
    if (isArr(e.history)) {
      out.push(el("h4", { class: "mini-h", text: "Previous versions (" + e.history.length + ")" }));
      out.push(dataTable({
        key: "cache:hist:" + e.key, rows: e.history,
        cols: [
          { h: "Replaced", type: "date", get: (h) => h.replacedAt },
          { h: "Fingerprint", get: (h) => h.fingerprintSha256 },
          { h: "Subject", get: (h) => h.subject },
          { h: "Issuer", get: (h) => h.issuer },
          { h: "Expired", type: "date", title: "notAfter of the old certificate", get: (h) => h.notAfter },
          { h: "First seen", type: "date", get: (h) => h.firstSeen },
          { h: "Changes", get: (h) => (h.changes || []).join("; ") },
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
    if (!d) { box.appendChild(el("p", { class: "empty", text: "Cache not loaded." })); return; }
    const all = d.entries || [];
    const q = cacheState.filter.trim().toLowerCase();
    const list = all.filter((e) => cacheMatches(e, q));
    $("cache-count").textContent = q ? list.length + " of " + all.length + " entries" : all.length + " entr" + (all.length === 1 ? "y" : "ies");
    if (!list.length) {
      box.appendChild(el("p", { class: "empty", text: all.length ? "No entries match the filter." : "The cache is empty." }));
      return;
    }
    const N = 12;
    box.appendChild(dataTable({
      key: "cache", cls: "cache-tbl", rows: list,
      cols: [
        { h: "", title: "Details" },
        { h: "Key", get: (e) => e.key },
        { h: "Location", get: (e) => e.location },
        { h: "Kind", get: (e) => e.kind },
        { h: "Subject / CN", get: (e) => cnOf(e.subject) },
        { h: "Issuer", get: (e) => cnOf(e.issuer) },
        { h: "Key alg", get: (e) => [e.keyAlgorithm, e.keyBits ? e.keyBits + " bits" : ""].filter(Boolean).join(" ") },
        { h: "Expires", type: "date", get: (e) => e.notAfter },
        { h: "First seen", type: "date", get: (e) => e.firstSeen },
        { h: "Last seen", type: "date", get: (e) => e.lastSeen },
        { h: "History", type: "num", first: "desc", title: "Previous versions recorded", get: (e) => (e.history || []).length },
        { h: "Actions" },
      ],
      row: (e) => {
        const open = cacheState.expanded.has(e.key);
        const det = el("tr", { class: "detail-row" + (open ? "" : " hidden") }, el("td", { attrs: { colspan: N } }, open ? cacheDetail(e) : null));
        const tog = el("button", {
          type: "button", class: "exp-btn", text: open ? "▾" : "▸", title: "Show details and history",
          attrs: { "aria-expanded": String(open), "aria-label": "Details of " + e.key },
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
          td(e.kind || "", "nowrap dim"),
          td(cnOf(e.subject), null, e.subject || null),
          td(cnOf(e.issuer), "dim", e.issuer || null),
          td([e.keyAlgorithm, e.keyBits ? e.keyBits + " bits" : ""].filter(Boolean).join(" "), "nowrap"),
          td(e.notAfter ? [fmtDate(e.notAfter).replace(/ \d\d:\d\d UTC$/, ""), " ", daysShort(dl, dl === null ? "ok" : dl < 0 ? "bad" : dl < 30 ? "warn" : "ok")] : "", "nowrap"),
          td(fmtDate(e.firstSeen), "nowrap dim"),
          td(fmtDate(e.lastSeen), "nowrap dim"),
          td(hist ? el("span", { class: "vcount warn", text: String(hist) }) : "0", "num"),
          td(el("span", { class: "row-actions" },
            el("button", { type: "button", class: "small-btn", text: "Drop", title: "Remove this entry from the cache (it is re-recorded at the next check)",
              on: { click: () => cachePost("api/cache/drop", { pattern: e.key }, (r) => "Dropped " + e.key + " (" + droppedText(r) + ")") } }),
            el("button", { type: "button", class: "small-btn", text: "Exclude", title: "Never record this key again (also drops it)",
              on: { click: () => cachePost("api/cache/exclude", { pattern: e.key }, (r) => "Excluded " + e.key + (typeof r.dropped === "number" ? "; " + droppedText(r) : "")) } }),
            e.hasPem ? el("a", { class: "small-btn", href: "api/cache/pem?key=" + encodeURIComponent(e.key), text: "PEM", title: "Download the cached certificate as PEM", attrs: { download: "" } }) : null), "nowrap"));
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
    if (!d) info.appendChild(el("p", { class: "empty", text: "Cache status unknown." }));
    else if (!enabled) info.appendChild(el("p", { class: "scan-error", text: "The certificate cache is disabled (the server was started with --no-cache). Changes between checks are not tracked." }));
    else info.appendChild(el("dl", { class: "kv" }, el("dt", { text: "Cache file" }), el("dd", { class: "mono" }, el("code", { text: d.path || "(in memory)" }))));
    for (const id of ["cache-exclude-input", "cache-exclude-btn", "cache-drop-input", "cache-drop-btn", "cache-clear-btn", "cache-filter"]) $(id).disabled = !enabled;
    const ex = $("cache-excludes");
    clear(ex);
    const pats = (d && d.excludes) || [];
    if (!pats.length) ex.appendChild(el("li", { class: "empty", text: "No exclusions." }));
    for (const pat of pats) {
      ex.appendChild(el("li", null, el("code", { text: pat }),
        el("button", { type: "button", class: "small-btn", text: "Remove", attrs: { "aria-label": "Remove exclusion " + pat },
          on: { click: () => cachePost("api/cache/unexclude", { pattern: pat }, "Removed exclusion " + pat + ".") } })));
    }
    renderCacheEntries();
  }
  $("cache-filter").addEventListener("input", (e) => { cacheState.filter = e.target.value; renderCacheEntries(); });
  $("cache-refresh").addEventListener("click", () => { cacheMsg(""); loadCache(); });
  $("cache-exclude-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const pat = $("cache-exclude-input").value.trim();
    if (!pat) { cacheMsg("Enter a pattern to exclude.", true); return; }
    cachePost("api/cache/exclude", { pattern: pat }, (r) => { $("cache-exclude-input").value = ""; return "Added exclusion " + pat + (typeof r.dropped === "number" ? "; " + droppedText(r) : "."); });
  });
  $("cache-drop-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const pat = $("cache-drop-input").value.trim();
    if (!pat) { cacheMsg("Enter a pattern to drop.", true); return; }
    if (!window.confirm("Drop every cache entry matching “" + pat + "”?")) return;
    cachePost("api/cache/drop", { pattern: pat }, droppedText);
  });
  $("cache-clear-btn").addEventListener("click", () => {
    if (!window.confirm("Clear the whole certificate cache? All recorded certificates and their history are deleted.")) return;
    cachePost("api/cache/clear", {}, (r) => "Cache cleared" + (typeof r.dropped === "number" ? " (" + droppedText(r).replace(/\.$/, "") + ")." : "."));
  });

  // ------------------------------------------------------------------- init
  const initial = load("view");
  showView(["scan", "files", "history", "cache", "reference"].includes(initial) ? initial : "scan");

  // Exposed for debugging / tests only.
  window.qcc = { renderResult, certCard, dataTable, computeStats };
})();
