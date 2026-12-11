/* Gmail Transactions viewer — runs entirely in the browser.
 * Auth: the first "Connect Gmail" uses a Google Identity Services code client (popup); the server
 * (google.js) keeps the refresh token for the signed-in user and hands out fresh access tokens,
 * so later visits connect automatically. Scope: gmail.readonly.
 * Data: Gmail REST API (messages.list + messages.get), parsed client-side.
 */
(() => {
  "use strict";

  const SCOPE = "https://www.googleapis.com/auth/gmail.readonly";
  const API = "https://gmail.googleapis.com/gmail/v1/users/me";
  const DEFAULT_QUERY =
    '{debited credited spent withdrawn refund refunded "transaction alert" "payment received" ' +
    '"payment successful" "you paid" "you have paid" "received payment" UPI txn "money sent"} ' +
    "-category:promotions -in:spam -in:trash";
  const PAGE_SIZE = 50;
  // Axis alerts come from axisbank.com and, since the RBI .bank.in move, axis.bank.in.
  const BANKS = {
    all: { query: "", match: () => true },
    axis: { query: "from:(axisbank.com OR axis.bank.in OR axisbank.co.in)", match: (s) => /axis/i.test(s) },
  };
  const bank = () => BANKS[$("bankFilter").value] || BANKS.all;
  const CONCURRENCY = 8;

  // ---------- small helpers ----------
  const $ = (id) => document.getElementById(id);
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} },
  };
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const ymd = (d) => `${d.getFullYear()}/${String(d.getMonth() + 1).padStart(2, "0")}/${String(d.getDate()).padStart(2, "0")}`;
  const fmtDate = (ts) => new Date(ts).toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric" });
  const fmtTime = (ts) => new Date(ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  const fmtMoney = (n, cur) => {
    try {
      return new Intl.NumberFormat(cur === "INR" ? "en-IN" : undefined, { style: "currency", currency: cur, maximumFractionDigits: 2 }).format(n);
    } catch { return `${cur} ${n.toFixed(2)}`; }
  };

  // ---------- state ----------
  const state = {
    token: null,
    server: null,           // /api/gmail/status: { username, gmail, connected, email, clientId, scope }
    email: "",
    demo: false,
    range: { days: 30, from: null, to: null },
    ids: [],                // message ids in current result set (order from Gmail = newest first)
    cache: new Map(),       // id -> parsed tx or null (not a transaction)
    nextPageToken: null,
    loading: false,
    loadSeq: 0,
    openId: null,
  };

  const clientId = () => (state.server && state.server.clientId) || (window.APP_CONFIG && window.APP_CONFIG.GOOGLE_CLIENT_ID) || "";
  const baseQuery = () => store.get("tx.query") || DEFAULT_QUERY;

  // ---------- auth ----------
  function waitForGis() {
    return new Promise((resolve, reject) => {
      const t0 = Date.now();
      (function check() {
        if (window.google && google.accounts && google.accounts.oauth2) return resolve();
        if (Date.now() - t0 > 10000) return reject(new Error("Could not load Google sign-in. Check your internet connection."));
        setTimeout(check, 100);
      })();
    });
  }

  async function server(action, body = {}) {
    const res = await fetch(`/api/gmail/${action}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (res.status === 401) { location.replace("/login"); throw new Error("Signed out."); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { const e = new Error(data.error || "Server error."); e.reconnect = !!data.reconnect; throw e; }
    return data;
  }

  // One-time Google consent: returns an authorization code that the server exchanges for lasting access.
  async function getAuthCode() {
    await waitForGis();
    return new Promise((resolve, reject) => {
      google.accounts.oauth2.initCodeClient({
        client_id: clientId(),
        scope: SCOPE,
        ux_mode: "popup",
        login_hint: (state.server && state.server.gmail) || undefined,
        select_account: !(state.server && state.server.gmail),
        callback: (resp) => (resp.error ? reject(new Error(resp.error_description || resp.error)) : resolve(resp.code)),
        error_callback: (err) => reject(new Error(err && err.type === "popup_closed" ? "Sign-in window was closed." : (err && err.message) || "Sign-in failed.")),
      }).requestCode();
    });
  }

  async function refreshToken() {
    const t = await server("token");
    state.token = t.access_token;
    state.email = t.email;
  }

  async function api(path, params = {}, retried = false) {
    const url = new URL(API + path);
    Object.entries(params).forEach(([k, v]) => v != null && v !== "" && url.searchParams.set(k, v));
    const res = await fetch(url, { headers: { Authorization: `Bearer ${state.token}` } });
    if (res.status === 401 && !retried) {
      await refreshToken();              // token expired (~1h) — the server gets a new one
      return api(path, params, true);
    }
    if (res.status === 429 && !retried) {
      await new Promise((r) => setTimeout(r, 1500));
      return api(path, params, true);
    }
    if (!res.ok) {
      let msg = `Gmail API error ${res.status}`;
      try { const j = await res.json(); if (j.error && j.error.message) msg = j.error.message; } catch {}
      throw new Error(msg);
    }
    return res.json();
  }

  // ---------- email body decoding ----------
  function b64urlToText(data) {
    const bin = atob(data.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8").decode(bytes);
  }
  function htmlToText(html) {
    const prepared = html.replace(/<(br|\/p|\/div|\/tr|\/td|\/th|\/li|\/h\d|\/table)\b[^>]*>/gi, " \n");
    const doc = new DOMParser().parseFromString(prepared, "text/html");
    doc.querySelectorAll("style,script,head").forEach((n) => n.remove());
    return doc.body ? doc.body.textContent || "" : "";
  }
  function extractBody(payload) {
    let plain = "", html = "";
    (function walk(p) {
      if (!p) return;
      if (p.body && p.body.data) {
        if (p.mimeType === "text/plain" && !plain) plain = b64urlToText(p.body.data);
        else if (p.mimeType === "text/html" && !html) html = b64urlToText(p.body.data);
      }
      (p.parts || []).forEach(walk);
    })(payload);
    const text = plain.trim().length > 30 ? plain : html ? htmlToText(html) : plain;
    return text.replace(/ /g, " ").replace(/[ \t]+/g, " ").replace(/\s*\n\s*/g, "\n").trim();
  }

  // ---------- transaction parsing ----------
  const NUM = "([0-9]{1,3}(?:,[0-9]{2,3})+(?:\\.[0-9]{1,2})?|[0-9]+(?:\\.[0-9]{1,2})?)";
  const CUR_BEFORE = "(₹|(?<![a-z])rs\\.?|(?<![a-z])inr|us\\$|\\$|(?<![a-z])usd|€|(?<![a-z])eur|£|(?<![a-z])gbp)";
  const CUR_AFTER = "(inr|rs|usd|eur|gbp)(?![a-z])";
  const AMOUNT_RE = new RegExp(`${CUR_BEFORE}\\s*${NUM}|${NUM}\\s*${CUR_AFTER}`, "gi");
  const DEBIT_RE = /\b(debited|used\s+(?:for|at)|using\s+your\s+(?:card|credit|debit)|transaction\s+alert|transaction\s+of|txn\s+of|debit(?!\s*card)|spent|paid|withdrawn|withdrawal|purchase[ds]?|sent|charged|deducted|transferred\s+to|payment\s+of|dr\b)/gi;
  const CREDIT_RE = /\b(credited|credit(?!\s*card|\s*limit|\s*score)|received|refund(?:ed)?|deposited|cashback|reversed|reversal|cr\b)/gi;
  const BALANCE_BEFORE = /(bal(?:ance)?|limit|avl|available|outstanding|minimum|min\.?\s*due|total\s+due|due)[^0-9]{0,22}$/i;
  const MERCHANT_STOP = /^(rs|inr|usd|eur|gbp|neft|imps|rtgs|upi|vpa|your|you|the|a|an|a\/c|ac|account|acct|card|bank|us|our|this|it|beneficiary|mobile|registered)\b/i;

  function curCode(sym) {
    const s = sym.toLowerCase().replace(".", "");
    if (s === "₹" || s === "rs" || s === "inr") return "INR";
    if (s === "$" || s === "us$" || s === "usd") return "USD";
    if (s === "€" || s === "eur") return "EUR";
    if (s === "£" || s === "gbp") return "GBP";
    return "INR";
  }
  function allMatches(re, text) {
    const out = []; re.lastIndex = 0; let m;
    while ((m = re.exec(text))) { out.push(m); if (m[0] === "") re.lastIndex++; }
    return out;
  }
  function nearestDist(idx, matches) {
    let best = Infinity;
    for (const m of matches) best = Math.min(best, Math.abs(m.index - idx));
    return best;
  }

  const CHANNEL = /^(upi|imps|neft|rtgs|ach|nach|ecs|pos|ecom|atm|atw|nfs|mb|ib|inb|cms|brn|clg|mmt|p2a|p2m|p2p|cr|dr|tpt|bil|onl|billpay|ift|mandate|collect|pay|payment|na)$/i;
  const BANKISH = /\b(bank|bk|ltd bank)\b|^(hdfc|icici|sbi|axis|kotak|yes|idfc|pnb|bob|canara|federal|indusind|paytm|airtel)(\s|$)/i;

  // Axis (and many other banks) put "Info: UPI/P2M/434012345678/SWIGGY LIMITED/..." or "Merchant Name: X" in alerts.
  function infoMerchant(text) {
    const m = text.match(/\bmerchant\s+name\s*[:\-]\s*([^\n]{2,60}?)(?=\s*(?:\n|axis bank|date|time|amount|available|$))/i);
    if (m && /[a-z]/i.test(m[1])) return m[1].trim();
    const info = text.match(/\b(?:transaction\s+)?info(?:rmation)?\s*[:\-]+\s*([A-Za-z]{2,8}\/[^\s\n]*(?:[ ][^\s\n/]+)*(?:\/[^\n]*)?)/i);
    if (!info) return "";
    const segs = info[1].split("/").map((x) => x.trim()).filter(Boolean);
    for (const seg of segs.slice(1)) {
      if (CHANNEL.test(seg) || !/[a-z]{2}/i.test(seg) || /^[A-Z0-9]*\d{5,}[A-Z0-9]*$/i.test(seg) || BANKISH.test(seg)) continue;
      return seg.replace(/(\.\s|\s+(?:on|dated|at|avl|avail|available|bal|ref)\b).*$/i, "").replace(/\.$/, "");
    }
    return "";
  }

  function parseTransaction(msg) {
    const headers = Object.fromEntries((msg.payload.headers || []).map((h) => [h.name.toLowerCase(), h.value]));
    const subject = headers.subject || "";
    const fromRaw = headers.from || "";
    const fromName = (fromRaw.match(/^\s*"?([^"<]+?)"?\s*</) || [])[1] || fromRaw.replace(/<.*>/, "").trim() || fromRaw;
    const fromEmail = (fromRaw.match(/<([^>]+)>/) || [, fromRaw])[1];
    const body = extractBody(msg.payload);
    const text = (subject + "\n" + body).slice(0, 6000);

    const debits = allMatches(DEBIT_RE, text);
    const credits = allMatches(CREDIT_RE, text);
    if (!debits.length && !credits.length) return null;

    // Choose the amount closest to a debit/credit keyword, ignoring balances/limits.
    const amounts = allMatches(AMOUNT_RE, text)
      .map((m) => {
        const sym = m[1] || m[4];
        const num = parseFloat((m[2] || m[3]).replace(/,/g, ""));
        return { idx: m.index, sym, num, raw: m[0] };
      })
      .filter((a) => a.num > 0 && a.num < 1e9 && !BALANCE_BEFORE.test(text.slice(Math.max(0, a.idx - 40), a.idx)));
    if (!amounts.length) return null;
    const keywords = debits.concat(credits);
    amounts.forEach((a) => (a.dist = nearestDist(a.idx, keywords)));
    amounts.sort((a, b) => a.dist - b.dist || a.idx - b.idx);
    const amt = amounts[0];
    if (amt.dist > 250) return null;

    const dD = nearestDist(amt.idx, debits);
    const dC = nearestDist(amt.idx, credits);
    const type = dC < dD ? "credit" : "debit";

    // Merchant / counterparty
    let merchant = infoMerchant(text);
    const vpa =text.match(/\bVPA\s*:?\s*([\w.\-]+@[\w.]+)/i) || text.match(/\b([\w.\-]{3,}@(?:ok\w+|ybl|ibl|axl|paytm|upi|apl|icici|hdfcbank|sbi|axisbank|kotak|yesbank|freecharge|jupiteraxis|fbl|ptyes|ptaxis|pthdfc|ptsbi))\b/i);
    const named = allMatches(
      /\b(?:at|to|towards|from|by|on account of|for)\s+([A-Za-z0-9][A-Za-z0-9&.'*_\- ]{1,40}?)(?=\s+(?:on|via|ref|upi|for|using|with|at|dated|avl|avail|txn|is|has|was|and|from|towards|info)\b|\s*[.,;:(\n]|\s+\d|$)/gi,
      text
    ).filter((m) => !MERCHANT_STOP.test(m[1].trim()) && /[a-z]/i.test(m[1]));
    if (!merchant && named.length) {
      named.sort((a, b) => Math.abs(a.index - amt.idx) - Math.abs(b.index - amt.idx));
      merchant = named[0][1].trim();
    }
    if (!merchant && vpa) merchant = vpa[1];
    if (!merchant) merchant = subject.replace(/^(re|fwd?):\s*/i, "").slice(0, 70) || fromName;

    const acct =
      text.match(/(?:a\/c|acct|account|card)[^0-9]{0,25}?[xX*]+\s*-?(\d{3,4})\b/i) ||
      text.match(/ending\s*(?:with|in)?\s*[xX*]*(\d{4})\b/i) ||
      text.match(/(?:a\/c|account|card)\s*(?:no\.?)?\s*[xX*]{2,}(\d{2,4})/i);

    return {
      id: msg.id,
      threadId: msg.threadId,
      ts: Number(msg.internalDate),
      type,
      amount: amt.num,
      currency: curCode(amt.sym),
      merchant: merchant.replace(/\s+/g, " "),
      vpa: vpa ? vpa[1] : "",
      account: acct ? acct[1] : "",
      from: fromName.trim(),
      fromEmail,
      subject,
      snippet: body.slice(0, 600),
    };
  }

  // ---------- loading ----------
  function rangeQuery() {
    const { days, from, to } = state.range;
    const parts = [];
    if (days === "custom") {
      if (from) parts.push(`after:${ymd(new Date(from + "T00:00:00"))}`);
      if (to) { const d = new Date(to + "T00:00:00"); d.setDate(d.getDate() + 1); parts.push(`before:${ymd(d)}`); }
    } else if (days !== "all") {
      const d = new Date(); d.setDate(d.getDate() - days); parts.push(`after:${ymd(d)}`);
    }
    return `${bank().query} ${baseQuery()} ${parts.join(" ")}`.trim();
  }

  async function pool(items, n, fn) {
    let i = 0;
    const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
      while (i < items.length) { const item = items[i++]; await fn(item); }
    });
    await Promise.all(workers);
  }

  async function load(reset) {
    if (state.demo) return render();
    const seq = ++state.loadSeq;
    if (reset) { state.ids = []; state.nextPageToken = null; state.openId = null; render(); }
    state.loading = true; updateLoadMore();
    try {
      let found = 0, pages = 0;
      do {
        setStatus(`Searching Gmail${state.ids.length ? " for older emails" : ""}…`);
        const list = await api("/messages", { q: rangeQuery(), maxResults: PAGE_SIZE, pageToken: state.nextPageToken || undefined });
        if (seq !== state.loadSeq) return;
        const ids = (list.messages || []).map((m) => m.id);
        state.nextPageToken = list.nextPageToken || null;
        const todo = ids.filter((id) => !state.cache.has(id));
        let done = 0;
        await pool(todo, CONCURRENCY, async (id) => {
          try {
            const msg = await api(`/messages/${id}`, { format: "full" });
            state.cache.set(id, parseTransaction(msg));
          } catch (e) {
            console.warn("Skipping message", id, e);
            state.cache.set(id, null);
          }
          done++;
          if (seq === state.loadSeq && done % 5 === 0) setStatus(`Reading emails… ${done}/${todo.length}`);
        });
        if (seq !== state.loadSeq) return;
        state.ids.push(...ids);
        found += ids.filter((id) => state.cache.get(id)).length;
        pages++;
        render();
        // Keep going automatically if this page had few real transactions.
      } while (state.nextPageToken && found < 20 && pages < 5);
      setStatus("");
    } catch (e) {
      if (seq === state.loadSeq) setStatus(`⚠ ${e.message}`, true);
    } finally {
      if (seq === state.loadSeq) { state.loading = false; updateLoadMore(); render(); }
    }
  }

  // ---------- demo data ----------
  function makeDemo() {
    const merchants = [
      ["Swiggy", "swiggy@icici", 180, 900], ["Zomato", "zomato@hdfcbank", 150, 1100], ["Amazon", "", 299, 6500],
      ["Uber India", "uber@axisbank", 120, 650], ["Big Basket", "bigbasket@ybl", 400, 3200], ["Netflix", "", 649, 649],
      ["Airtel Prepaid", "airtel@paytm", 299, 999], ["Indian Oil Petrol", "", 500, 3000], ["Flipkart", "", 399, 12000],
      ["Apollo Pharmacy", "apollo@okhdfcbank", 120, 1800], ["BESCOM Electricity", "", 900, 2600], ["IRCTC", "", 450, 3800],
    ];
    const banks = [["HDFC Bank InstaAlerts", "4821"], ["ICICI Bank", "1097"], ["SBI Card", "7734"], ["Axis Bank Alerts", "5530"]];
    const out = []; let seed = 42;
    const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
    const now = Date.now();
    for (let i = 0; i < 260; i++) {
      const ts = now - Math.floor(rnd() * 540) * 864e5 - Math.floor(rnd() * 864e5);
      const [name, vpa, lo, hi] = merchants[Math.floor(rnd() * merchants.length)];
      const [bank, acct] = banks[Math.floor(rnd() * banks.length)];
      const amount = Math.round((lo + rnd() * (hi - lo)) * 100) / 100;
      out.push({ id: "d" + i, ts, type: "debit", amount, currency: "INR", merchant: name, vpa, account: acct, from: bank,
        fromEmail: "alerts@example.com", subject: `Rs.${amount} debited from your account`,
        snippet: `Dear Customer, Rs.${amount.toFixed(2)} has been debited from account **${acct} to ${vpa ? "VPA " + vpa : name} on ${new Date(ts).toLocaleDateString()}.\n(This is sample data.)` });
    }
    for (let m = 0; m < 18; m++) {
      const d = new Date(); d.setMonth(d.getMonth() - m, 1); d.setHours(10);
      if (d.getTime() > now) continue;
      out.push({ id: "s" + m, ts: d.getTime(), type: "credit", amount: 85000, currency: "INR", merchant: "Salary - Acme Pvt Ltd",
        vpa: "", account: "4821", from: "HDFC Bank InstaAlerts", fromEmail: "alerts@example.com",
        subject: "Rs.85000 credited to your account", snippet: "Rs.85,000.00 credited to a/c **4821 by NEFT from ACME PVT LTD. (This is sample data.)" });
      if (rnd() > 0.5) out.push({ id: "r" + m, ts: d.getTime() + 9 * 864e5, type: "credit", amount: Math.round(rnd() * 1500 + 100),
        currency: "INR", merchant: "Refund - Amazon", vpa: "", account: "1097", from: "ICICI Bank", fromEmail: "alerts@example.com",
        subject: "Refund credited", snippet: "A refund has been credited to your account. (This is sample data.)" });
    }
    return out;
  }

  // ---------- rendering ----------
  function currentTxs() {
    let txs;
    if (state.demo) {
      const { days, from, to } = state.range;
      let lo = -Infinity, hi = Infinity;
      if (days === "custom") {
        if (from) lo = new Date(from + "T00:00:00").getTime();
        if (to) hi = new Date(to + "T23:59:59").getTime();
      } else if (days !== "all") lo = Date.now() - days * 864e5;
      txs = state.demoTxs.filter((t) => t.ts >= lo && t.ts <= hi);
    } else {
      const seen = new Set();
      txs = state.ids.filter((id) => !seen.has(id) && seen.add(id)).map((id) => state.cache.get(id)).filter(Boolean);
    }
    const q = $("search").value.trim().toLowerCase();
    const b = bank();
    txs = txs.filter((t) => b.match(`${t.from} ${t.fromEmail}`));
    const type = $("typeFilter").value;
    if (type !== "all") txs = txs.filter((t) => t.type === type);
    if (q) txs = txs.filter((t) =>
      [t.merchant, t.vpa, t.from, t.fromEmail, t.account, t.subject, String(t.amount)].join(" ").toLowerCase().includes(q));
    const sort = $("sortBy").value;
    const cmp = {
      "date-desc": (a, b) => b.ts - a.ts, "date-asc": (a, b) => a.ts - b.ts,
      "amt-desc": (a, b) => b.amount - a.amount, "amt-asc": (a, b) => a.amount - b.amount,
    }[sort];
    return txs.sort(cmp);
  }

  function render() {
    const txs = currentTxs();
    // Totals use the most common currency.
    const counts = {};
    txs.forEach((t) => (counts[t.currency] = (counts[t.currency] || 0) + 1));
    const main = Object.keys(counts).sort((a, b) => counts[b] - counts[a])[0] || "INR";
    let out = 0, inn = 0, other = 0;
    txs.forEach((t) => { if (t.currency !== main) other++; else if (t.type === "debit") out += t.amount; else inn += t.amount; });
    $("sumDebit").textContent = fmtMoney(out, main);
    $("sumCredit").textContent = fmtMoney(inn, main);
    const net = inn - out;
    $("sumNet").textContent = (net > 0 ? "+" : "") + fmtMoney(net, main);
    $("sumNet").className = "value " + (net >= 0 ? "credit" : "debit");
    $("sumCount").textContent = txs.length.toLocaleString();

    const byDate = $("sortBy").value.startsWith("date");
    const rows = [];
    let lastMonth = null;
    const monthTotals = {};
    if (byDate) txs.forEach((t) => {
      const k = new Date(t.ts).toISOString().slice(0, 7);
      const mt = (monthTotals[k] ||= { out: 0, in: 0 });
      if (t.currency === main) t.type === "debit" ? (mt.out += t.amount) : (mt.in += t.amount);
    });
    for (const t of txs) {
      if (byDate) {
        const d = new Date(t.ts), k = d.toISOString().slice(0, 7);
        if (k !== lastMonth) {
          lastMonth = k;
          const mt = monthTotals[k];
          rows.push(`<tr class="month"><td colspan="4">${esc(d.toLocaleDateString(undefined, { month: "long", year: "numeric" }))}</td>
            <td class="num"><span class="debit">−${esc(fmtMoney(mt.out, main))}</span>${mt.in ? ` · <span class="credit">+${esc(fmtMoney(mt.in, main))}</span>` : ""}</td></tr>`);
        }
      }
      const sign = t.type === "debit" ? "−" : "+";
      rows.push(`<tr class="row" data-id="${esc(t.id)}">
        <td class="date">${esc(fmtDate(t.ts))}<div class="sub">${esc(fmtTime(t.ts))}</div></td>
        <td><div class="desc">${esc(t.merchant)}</div>${t.vpa && t.vpa !== t.merchant ? `<div class="sub">${esc(t.vpa)}</div>` : ""}</td>
        <td class="hide-sm">${esc(t.from)}</td>
        <td class="hide-sm">${t.account ? "••" + esc(t.account) : '<span class="muted">—</span>'}</td>
        <td class="num ${t.type}">${sign}${esc(fmtMoney(t.amount, t.currency))}</td>
      </tr>`);
      if (state.openId === t.id) {
        const link = state.demo ? "" :
          `<a href="https://mail.google.com/mail/?authuser=${encodeURIComponent(state.email)}#all/${encodeURIComponent(t.id)}" target="_blank" rel="noopener">Open email in Gmail ↗</a>`;
        rows.push(`<tr class="detail"><td colspan="5"><strong>${esc(t.subject)}</strong>
          <div class="sub">${esc(t.from)} &lt;${esc(t.fromEmail)}&gt;</div>
          <div class="snippet">${esc(t.snippet)}</div>${link}</td></tr>`);
      }
    }
    $("txBody").innerHTML = rows.join("");
    $("empty").classList.toggle("hidden", txs.length > 0 || state.loading);
    if (!state.loading && other) setStatus(`${other} transaction(s) in other currencies are listed but not included in the totals.`);
    updateLoadMore();
  }

  function setStatus(msg, isError) {
    const el = $("status");
    el.textContent = msg;
    el.style.color = isError ? "var(--debit)" : "";
  }
  function updateLoadMore() {
    const btn = $("loadMoreBtn");
    btn.classList.toggle("hidden", state.demo || !state.nextPageToken);
    btn.disabled = state.loading;
    btn.textContent = state.loading ? "Loading…" : "Load older transactions";
    $("refreshBtn").disabled = state.loading;
  }

  function exportCsv() {
    const txs = currentTxs();
    const cell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const lines = [["Date", "Time", "Type", "Amount", "Currency", "Description", "UPI/VPA", "Account", "From", "Subject"].map(cell).join(",")];
    txs.forEach((t) => lines.push([new Date(t.ts).toISOString().slice(0, 10), fmtTime(t.ts), t.type, t.amount, t.currency,
      t.merchant, t.vpa, t.account, t.from, t.subject].map(cell).join(",")));
    const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `transactions-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  // ---------- views ----------
  function showApp() {
    $("connectView").classList.add("hidden");
    $("appView").classList.remove("hidden");
    $("signOutBtn").classList.remove("hidden");
    $("signOutBtn").textContent = state.demo ? "Exit demo" : "Disconnect";
    $("userEmail").textContent = state.demo ? "Sample data" : state.email;
  }

  // On page load: if this account already linked Gmail, go straight to the transactions.
  async function start() {
    try {
      state.server = await server("status");
      $("accountName").textContent = state.server.username;
      if (state.server.admin) {
        const n = state.server.pendingApprovals;
        $("adminLink").textContent = n ? `Admin (${n} waiting)` : "Admin";
        $("adminLink").classList.remove("hidden");
      }
      if (state.server.connected) {
        setStatus("Connecting to Gmail…");
        await refreshToken();
        showApp();
        return load(true);
      }
    } catch (e) {
      if (!e.reconnect) { $("connectError").textContent = e.message; $("connectError").classList.remove("hidden"); }
      if (state.server) state.server.connected = false;
    }
    setStatus("");
    showConnect();
  }
  function showConnect() {
    const s = state.server;
    const waiting = !!s && !s.approved;
    $("connectHint").textContent = waiting
      ? `Your account is waiting for the admin to allow ${s.gmail}. You'll be able to connect Gmail once you're approved. Refresh this page to check.`
      : s && s.gmail
        ? `Connect ${s.gmail} once. After that, this account opens your transactions straight away.`
        : "Connect your Gmail once. After that, this account opens your transactions straight away.";
    $("connectHint").classList.toggle("waiting", waiting);
    $("connectBtn").disabled = waiting;
    $("appView").classList.add("hidden");
    $("connectView").classList.remove("hidden");
    $("signOutBtn").classList.add("hidden");
    $("userEmail").textContent = "";
  }

  async function connect() {
    const err = $("connectError");
    err.classList.add("hidden");
    if (!clientId()) { err.textContent = "Google sign-in is not configured on the server."; err.classList.remove("hidden"); return; }
    $("connectBtn").disabled = true;
    try {
      const t = await server("connect", { code: await getAuthCode() });
      state.token = t.access_token;
      state.email = t.email;
      state.server = { ...state.server, connected: true, email: t.email, gmail: (state.server && state.server.gmail) || t.email };
      state.demo = false;
      showApp();
      load(true);
    } catch (e) {
      err.textContent = e.message;
      err.classList.remove("hidden");
    } finally {
      $("connectBtn").disabled = !!(state.server && !state.server.approved);
    }
  }

  // Unlinks Gmail from this account (the next visit will ask to connect again).
  async function disconnect() {
    if (!state.demo) {
      if (!confirm("Disconnect Gmail from this account? You will need to connect it again to see transactions.")) return;
      try { await server("disconnect"); } catch {}
      if (state.server) state.server.connected = false;
    }
    state.loadSeq++;
    Object.assign(state, { token: null, email: "", demo: false, ids: [], nextPageToken: null, loading: false, openId: null });
    state.cache.clear();
    setStatus("");
    showConnect();
  }

  function openSettings(note) {
    $("queryInput").value = baseQuery();
    if (note) { $("connectError").textContent = note; $("connectError").classList.remove("hidden"); }
    $("settingsDlg").showModal();
  }

  // ---------- events ----------
  $("connectBtn").addEventListener("click", connect);
  $("demoBtn").addEventListener("click", () => {
    state.demo = true; state.demoTxs = makeDemo(); showApp(); render();
  });
  $("signOutBtn").addEventListener("click", disconnect);
  $("settingsBtn").addEventListener("click", () => openSettings());
  $("resetQuery").addEventListener("click", () => ($("queryInput").value = DEFAULT_QUERY));
  $("settingsDlg").addEventListener("close", () => {
    if ($("settingsDlg").returnValue !== "save") return;
    const q = $("queryInput").value.trim();
    const changed = (q || DEFAULT_QUERY) !== baseQuery();
    store.set("tx.query", q && q !== DEFAULT_QUERY ? q : null);
    $("connectError").classList.add("hidden");
    if (changed && state.token) { state.cache.clear(); load(true); }
  });

  document.querySelectorAll(".ranges button").forEach((b) =>
    b.addEventListener("click", () => {
      document.querySelectorAll(".ranges button").forEach((x) => x.classList.toggle("active", x === b));
      const r = b.dataset.range;
      $("customRange").classList.toggle("hidden", r !== "custom");
      if (r === "custom") return;
      state.range = { days: r === "all" ? "all" : Number(r), from: null, to: null };
      load(true);
    })
  );
  $("applyCustom").addEventListener("click", () => {
    const from = $("fromDate").value, to = $("toDate").value;
    if (!from && !to) { setStatus("Pick a start and/or end date.", true); return; }
    if (from && to && from > to) { setStatus("The start date must be before the end date.", true); return; }
    state.range = { days: "custom", from, to };
    load(true);
  });
  $("loadMoreBtn").addEventListener("click", () => load(false));
  $("refreshBtn").addEventListener("click", () => {
    if (!state.demo) state.ids.forEach((id) => state.cache.delete(id));
    load(true);
  });
  $("exportBtn").addEventListener("click", exportCsv);
  // Site logout. Gmail stays linked to the account (server-side), so the next login opens straight away.
  $("logoutBtn").addEventListener("click", async () => {
    state.token = null;
    try { await fetch("/api/auth/logout", { method: "POST" }); } catch {}
    location.replace("/login");
  });
  ["search", "typeFilter", "sortBy"].forEach((id) => $(id).addEventListener("input", render));
  // A different bank means a different Gmail search, so reload (demo data just re-filters).
  $("bankFilter").addEventListener("change", () => (state.demo ? render() : load(true)));
  $("txBody").addEventListener("click", (e) => {
    if (e.target.closest("a")) return;
    const row = e.target.closest("tr.row");
    if (!row) return;
    state.openId = state.openId === row.dataset.id ? null : row.dataset.id;
    render();
  });
  $("toDate").max = $("fromDate").max = new Date().toISOString().slice(0, 10);

  start();

  // Expose the parser for quick testing in the console / Node.
  window.__parseTransaction = parseTransaction;
})();
