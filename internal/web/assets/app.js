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
  function gradeBadge(g) {
    if (!g) return el("span", { class: "grade grade-none", text: "–", title: "No grade" });
    const key = g.replace("+", "plus").replace("-", "minus").replace(/[^A-Za-z]/g, "");
    return el("span", { class: "grade grade-" + key, text: g, title: "Grade " + g, attrs: { "aria-label": "Grade " + g } });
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
  function tableWrap(headers, rows) {
    return el("div", { class: "tbl-wrap" },
      el("table", { class: "tbl" },
        el("thead", null, el("tr", null, headers.map((h) => (typeof h === "string" ? el("th", { text: h }) : h)))),
        el("tbody", null, rows)));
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
  function findingsTable(findings) {
    const list = (findings || []).slice().sort((a, b) =>
      sevRank(b.severity) - sevRank(a.severity) ||
      String(a.category || "").localeCompare(String(b.category || "")) ||
      String(a.title || "").localeCompare(String(b.title || "")));
    return tableWrap(["Severity", "Category", "Finding", "Detail"],
      list.map((f) => el("tr", null,
        td(sevPill(f.severity), "nowrap"),
        td(f.category || "", "dim nowrap"),
        td(f.title || ""),
        td(f.detail || "", "dim"))));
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
  function cipherTable(suites, order) {
    const groups = new Map();
    for (const c of suites || []) {
      const k = c.protocol || "?";
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(c);
    }
    const rows = [];
    for (const [proto, list] of groups) {
      const so = order ? order[proto] : undefined;
      rows.push(el("tr", { class: "grp" }, el("td", { attrs: { colspan: 10 } },
        proto, " ", el("span", { class: "ord", text: list.length + " suite" + (list.length === 1 ? "" : "s") }),
        so === true ? el("span", { class: "ord", text: "· server order enforced", title: "The server picks the suite from its own preference list (listed in server order)" }) :
        so === false ? el("span", { class: "ord", text: "· client order", title: "The server follows the client's preference" }) : null)));
      list.forEach((c, i) => rows.push(el("tr", null,
        td(so === true ? String(i + 1) : "", "num dim"),
        td(c.name, "mono", c.id !== undefined ? "0x" + Number(c.id).toString(16).padStart(4, "0") : null),
        td(c.keyExchange || ""),
        td(c.auth || ""),
        td(c.cipher || ""),
        td(c.bits ? String(c.bits) : "", "num"),
        td(c.mac || (c.aead ? "AEAD" : ""), "nowrap"),
        td(c.pfs ? el("span", { class: "yes", text: "✓", title: "Forward secrecy" }) : el("span", { class: "no", text: "✗", title: "No forward secrecy" })),
        td(strPill(c.strength)),
        td([c.note || "", c.note && c.kexDetail ? " · " : "", c.kexDetail ? el("span", { class: "mono", text: c.kexDetail }) : null], "dim"))));
    }
    return tableWrap([el("th", { text: "#", title: "Position in server preference order" }), "Cipher suite", "Kex", "Auth", "Cipher", "Bits", "MAC", "PFS", "Strength", "Note / kex detail"], rows);
  }
  function groupsTable(groups, negotiated) {
    return tableWrap(["Group", "Protocol", "Quantum", "Bits", "Strength"],
      (groups || []).map((g) => el("tr", null,
        td([el("span", { class: "mono", text: g.name }), g.name && g.name === negotiated ? el("span", { class: "ord", text: "· negotiated", title: "Chosen for a modern client" }) : null]),
        td(g.protocol || "", "dim nowrap"),
        td(qPill(g.quantum, "—")),
        td(g.bits ? String(g.bits) : "", "num"),
        td(strPill(g.strength)))));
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
  function tlsSection(t) {
    const out = [];
    out.push(sub("Protocols", null, protocolRow(t.protocols)));
    out.push(sub("Connection properties", null, tlsMisc(t),
      t.chainError ? el("p", { class: "error", text: "Chain error: " + t.chainError }) : null));
    if (isArr(t.cipherSuites)) {
      out.push(subCollapsible("Cipher suites", t.cipherSuites.length, false, cipherTable(t.cipherSuites, t.serverCipherOrder)));
    }
    if (isArr(t.groups)) out.push(subCollapsible("Key-exchange groups", t.groups.length, true, groupsTable(t.groups, t.negotiatedGroup)));
    if (isArr(t.signatureSchemes)) out.push(subCollapsible("Signature schemes", t.signatureSchemes.length, false, chips(t.signatureSchemes)));
    if (isArr(t.chains)) {
      const chainsEl = t.chains.map((chain, i) => el("div", { class: "chain" },
        t.chains.length > 1 ? el("p", { class: "chain-head", text: "Chain " + (i + 1) + " of " + t.chains.length + " (" + chain.length + " certificate" + (chain.length === 1 ? "" : "s") + ")" }) : null,
        (chain || []).map((c, j) => certCard(c, { chainPos: j, chainLen: chain.length }))));
      out.push(subCollapsible("Certificate chain" + (t.chains.length > 1 ? "s" : ""), t.chains.reduce((a, c) => a + (c ? c.length : 0), 0), true, chainsEl));
    }
    return out;
  }

  // -------------------------------------------------------------------- SSH
  function algTable(algs) {
    return tableWrap(["Algorithm", "Strength", "Quantum", "Note"],
      (algs || []).map((a) => el("tr", null,
        td(a.name, "mono"), td(strPill(a.strength)), td(qPill(a.quantum, "—")), td(a.note || "", "dim"))));
  }
  function sshSection(s) {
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
    for (const [title, algs, open] of tables) if (isArr(algs)) out.push(subCollapsible(title, algs.length, open, algTable(algs)));
    if (isArr(s.hostKeys)) out.push(subCollapsible("Host keys", s.hostKeys.length, true, s.hostKeys.map((c) => certCard(c, {}))));
    if (isArr(s.hostKeyErrors)) out.push(sub("Host-key errors", s.hostKeyErrors.length, el("ul", { class: "plain" }, s.hostKeyErrors.map((e) => el("li", { class: "error", text: e })))));
    return out;
  }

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
    kv.add("SHA-256", fpRow(c.fingerprintSha256, "SHA-256 fingerprint"));
    kv.add("SHA-1", fpRow(c.fingerprintSha1, "SHA-1 fingerprint"));
    kv.add("SPKI SHA-256", fpRow(c.spkiSha256, "SPKI SHA-256 pin"), null, "Base64 SHA-256 of the SubjectPublicKeyInfo (pinning)");
    // make multi-line URL lists render one per line
    for (const dd of kv.querySelectorAll("dd.mono")) dd.style.whiteSpace = "pre-line";
    card.appendChild(kv);

    if (isArr(c.findings)) {
      const open = sevRank(worstOf(c.findings)) >= 3;
      const d = el("details", { class: "inline" }, el("summary", { text: "Findings (" + c.findings.length + ")" }), findingsTable(c.findings));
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

  // ---------------------------------------------------------------- service
  function protoLabel(s) {
    const p = s.protocol || "unknown";
    if (p === "tls") return "TLS" + (s.tls && s.tls.starttls && s.tls.starttls !== "none" ? " (STARTTLS " + s.tls.starttls + ")" : "");
    if (p === "ssh") return "SSH";
    return p;
  }
  function svcKey(s) { return (s.host || s.target || "") + ":" + s.port + "/" + (s.protocol || ""); }
  function serviceCard(s, defaultOpen) {
    const w = worstOf(s.findings);
    const d = el("details", { class: "svc w-" + (w || "none"), dataset: { key: svcKey(s), filter: [s.target, s.host, s.ip, s.port, s.protocol, s.grade].join(" ").toLowerCase() } });
    d.open = defaultOpen;
    const hostport = (s.host || s.target || "?") + ":" + s.port;
    const meta = [];
    // count pills cover low..critical; show a single pill when the worst is only info/ok
    if (w && sevRank(w) < 2) meta.push(el("span", { title: "Worst finding" }, sevPill(w)));
    meta.push(...sevCountPills(s.findings));
    if (s.quantum && s.quantum.keyExchange) meta.push(el("span", { title: "Key exchange quantum readiness" }, qPill(s.quantum.keyExchange)));
    if (s.duration) meta.push(el("span", { text: "⏱ " + s.duration, title: "Scan duration" }));
    if (s.error) meta.push(el("span", { class: "error", text: s.error }));
    d.appendChild(el("summary", null,
      gradeBadge(s.grade),
      el("div", { class: "svc-title" },
        el("div", { class: "svc-name" }, hostport, " · ", protoLabel(s), s.ip && s.ip !== s.host ? " · " + s.ip : ""),
        s.target && s.target !== hostport && s.target !== s.host ? el("div", { class: "svc-meta", text: "target: " + s.target }) : null,
        el("div", { class: "svc-meta" }, meta))));
    // body is built lazily on first open to keep large scans fast
    let built = false;
    const build = () => {
      if (built) return;
      built = true;
      const body = el("div", { class: "svc-body" });
      if (s.error) body.appendChild(el("p", { class: "error", text: "Error: " + s.error }));
      body.appendChild(quantumBox(s.quantum) || document.createTextNode(""));
      if (isArr(s.findings)) body.appendChild(subCollapsible("Findings", s.findings.length, true, findingsTable(s.findings)));
      if (s.tls) appendKids(body, tlsSection(s.tls));
      if (s.ssh) appendKids(body, sshSection(s.ssh));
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
    for (const it of items) body.appendChild(certCard(it, {}));
    d.appendChild(body);
    return d;
  }

  // ---------------------------------------------------------- whole result
  function summaryStats(r) {
    const svcs = r.services || [];
    const files = r.files || [];
    const stats = [];
    const stat = (n, l, tip) => stats.push(el("div", { class: "stat", title: tip || "" }, el("div", { class: "n", text: String(n) }), el("div", { class: "l", text: l })));
    if (svcs.length) {
      stat(svcs.length, "services");
      const tls = svcs.filter((s) => s.protocol === "tls").length;
      const ssh = svcs.filter((s) => s.protocol === "ssh").length;
      if (tls) stat(tls, "TLS");
      if (ssh) stat(ssh, "SSH");
      const other = svcs.length - tls - ssh;
      if (other) stat(other, "closed / other", "Closed ports, errors or unknown protocols");
      const pq = svcs.filter((s) => s.quantum && (s.quantum.keyExchange === "pq-hybrid" || s.quantum.keyExchange === "post-quantum")).length;
      if (tls + ssh) stat(pq + "/" + (tls + ssh), "PQ key exchange", "Services offering a hybrid or post-quantum key exchange");
    }
    if (files.length) {
      stat(files.length, "files");
      stat(files.reduce((a, f) => a + (f.items ? f.items.length : 0), 0), "items");
    }
    const all = [];
    for (const s of svcs) for (const f of s.findings || []) all.push(f);
    for (const f of files) for (const it of f.items || []) for (const x of it.findings || []) all.push(x);
    const c = sevCounts(all);
    for (const s of ["critical", "high", "medium"]) if (c[s]) stat(c[s], s);
    return el("div", { class: "summary" }, stats);
  }

  // renderResult replaces container's content with the rendered result while
  // preserving per-container UI state (filter text, which cards are open).
  function renderResult(container, r) {
    const st = container._state || (container._state = { filter: "", open: new Map() });
    for (const d of container.querySelectorAll("details.svc[data-key]")) st.open.set(d.dataset.key, d.open);
    clear(container);
    if (!r || (!isArr(r.services) && !isArr(r.files))) {
      container.appendChild(el("p", { class: "empty", text: "No results (yet)." }));
      return;
    }
    container.appendChild(summaryStats(r));
    const svcs = r.services || [];
    const files = r.files || [];
    const n = svcs.length + files.length;
    const list = el("div", { class: "cards" });
    const applyFilter = () => {
      const q = st.filter.trim().toLowerCase();
      for (const d of list.querySelectorAll("details.svc")) show(d, !q || (d.dataset.filter || "").includes(q));
    };
    if (n > 1) {
      const search = el("input", {
        type: "search", value: st.filter, placeholder: "Filter by host, IP, port, file name…",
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
    if (svcs.length) {
      if (files.length) list.appendChild(el("h3", { class: "section-title", text: "Services" }));
      const sorted = svcs.slice();
      for (const s of sorted) list.appendChild(serviceCard(s, isOpen(svcKey(s))));
    }
    if (files.length) {
      if (svcs.length) list.appendChild(el("h3", { class: "section-title", text: "Files" }));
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
    const sig = job.status + "|" + (r ? ((r.services || []).length + "/" + (r.files || []).length) : "none");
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
  const FIELDS = ["targets", "ports", "protocol", "starttls", "sni", "mode", "timeout"];
  for (const f of FIELDS) {
    const v = load("form." + f);
    const n = $(f);
    if (v !== null && n) {
      if (n.tagName === "SELECT" && !Array.from(n.options).some((o) => o.value === v)) continue;
      n.value = v;
    }
    if (n) n.addEventListener("change", () => store("form." + f, n.value));
  }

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
    for (const f of FIELDS) store("form." + f, $(f).value);
    const targets = $("targets").value.trim();
    if (!targets) { scanStatus.textContent = "Enter at least one target."; return; }
    const body = {
      targets,
      ports: $("ports").value.trim(),
      protocol: $("protocol").value,
      starttls: $("starttls").value,
      sni: $("sni").value.trim(),
      mode: $("mode").value,
      timeoutSec: Math.max(1, parseInt($("timeout").value, 10) || 8),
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
    const fd = new FormData();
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
      histList.appendChild(el("li", { class: "error", text: "Could not load history: " + err.message }));
      return;
    }
    clear(histList);
    if (!Array.isArray(items) || !items.length) {
      histList.appendChild(el("li", { class: "empty", text: "No scans or file checks yet." }));
      return;
    }
    for (const h of items) {
      const btn = el("button", {
        type: "button", class: "history-item" + (h.id === histActive ? " active" : ""), title: "Show result of " + h.id,
        on: { click: () => openHistory(h, btn) },
      },
      el("div", { class: "h-top" },
        el("span", { class: "h-id", text: h.id }),
        el("span", { class: "badge b-kind", text: h.kind === "files" ? "files" : "scan" }),
        el("span", { class: "st st-" + (h.status || "done"), text: h.status || "" }),
        el("span", { class: "h-at", text: fmtLocal(h.at) })),
      h.summary ? el("div", { class: "h-sum", text: h.summary }) : null);
      histList.appendChild(el("li", null, btn));
    }
  }
  function openHistory(h, btn) {
    histActive = h.id;
    for (const b of histList.querySelectorAll(".history-item")) b.classList.toggle("active", b === btn);
    $("history-title").textContent = (h.kind === "files" ? "File check " : "Scan ") + h.id;
    clear($("history-results"));
    $("history-results").appendChild(el("p", { class: "empty", text: "Loading…" }));
    histJob.start(h.id);
    if (window.matchMedia && window.matchMedia("(max-width: 900px)").matches) $("history-results").scrollIntoView({ behavior: "smooth", block: "start" });
  }
  $("history-refresh").addEventListener("click", loadHistory);

  // ------------------------------------------------------------------- init
  const initial = load("view");
  showView(["scan", "files", "history", "reference"].includes(initial) ? initial : "scan");

  // Exposed for debugging / tests only.
  window.qcc = { renderResult, certCard };
})();
