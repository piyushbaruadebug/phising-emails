(function(){
 
  const URGENCY_WORDS = [
    "urgent","immediately","verify","suspend","suspended","expire","expires","expired",
    "action required","act now","limited time","click here","confirm your","final notice",
    "locked","unusual activity","unauthorized","security alert","restricted","reactivate",
    "winner","congratulations","claim your","wire transfer","gift card","guaranteed",
    "risk-free","unusual sign-in"
  ];
 
  const CREDENTIAL_WORDS = [
    "password","log in","login","ssn","social security","credit card",
    "bank account","verify your identity","pin number","account number"
  ];
 
  const BRANDS = ["paypal","amazon","apple","microsoft","google","netflix","bankofamerica",
    "wellsfargo","chase","irs","usps","fedex","dhl","linkedin","facebook"];
  // Short or common-word brands require token boundaries to avoid substring false positives
  const TOKEN_ONLY_BRANDS = new Set(["apple","chase","irs","usps","fedex","dhl"]);

  const FREE_DOMAINS = ["gmail.com","yahoo.com","outlook.com","hotmail.com","aol.com","icloud.com"];
  const SUSPICIOUS_TLDS = [".biz",".info",".xyz",".top",".click",".gq",".tk",".ml",".cf",".ga",".icu"];
  const URL_SHORTENERS = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rb.gy","cutt.ly","shorturl.at"]);
  const MULTI_PART_SLDS = new Set(["co","com","org","net","gov","ac","edu"]);

  function escapeRegex(s){
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  function containsPhrase(text, phrase){
    return new RegExp(`\\b${escapeRegex(phrase)}\\b`, "i").test(text);
  }
  function extractUrls(text){
    const re = /(?:https?:\/\/|www\.)[^\s)>\]]+/gi;
    return (text.match(re) || []).map(u => u.replace(/[.,!?;:'"]+$/, ""));
  }
  function parseUrl(url){
    try{
      return new URL(/^https?:\/\//i.test(url) ? url : "http://" + url);
    } catch(e){ return null; }
  }
  function domainOf(url){
    const parsed = parseUrl(url);
    return parsed ? parsed.hostname.toLowerCase() : "";
  }
  function isIp(domain){
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || domain.startsWith("[");
  }
  function isSuspiciousTld(domain){ return SUSPICIOUS_TLDS.some(t => domain.endsWith(t)); }
  function senderDomain(sender){
    const m = sender.match(/@([^\s>]+)/);
    return m ? m[1].toLowerCase().trim() : "";
  }
  function getDomainOwnerLabel(domain){
    const labels = domain.split(".").filter(Boolean);
    if(labels.length < 2) return domain;
    if(labels.length >= 3 && MULTI_PART_SLDS.has(labels[labels.length - 2])){
      return labels[labels.length - 3];
    }
    return labels[labels.length - 2];
  }
  function normalizeLeetspeak(str){
    const base = str.replace(/0/g, "o").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t");
    return [base.replace(/1/g, "l"), base.replace(/1/g, "i")];
  }
  function matchesBrandPattern(candidate, brand){
    if(TOKEN_ONLY_BRANDS.has(brand)){
      return new RegExp(`(^|[^a-z0-9])${escapeRegex(brand)}($|[^a-z0-9])`).test(candidate);
    }
    return candidate.includes(brand);
  }
  function isBrandLookalikeDomain(domain){
    if(!domain) return false;
    if(domain.includes("xn--")) return true;
    const owner = getDomainOwnerLabel(domain);
    if(BRANDS.includes(owner)) return false;
    const variants = [domain, ...normalizeLeetspeak(domain)];
    return BRANDS.some(b => variants.some(v => matchesBrandPattern(v, b)));
  }
  function isLookalikeDomain(sender){
    return isBrandLookalikeDomain(senderDomain(sender));
  }
  function escapeHtml(s){
    return String(s).replace(/[&<>"']/g, c => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
    }[c]));
  }
  function inspectUrl(url){
    const parsed = parseUrl(url);
    if(!parsed) return { domain: url, reasons: ["malformed URL"] };
    const d = parsed.hostname.toLowerCase();
    const reasons = [];
    if(isIp(d)) reasons.push("IP address");
    if(isSuspiciousTld(d)) reasons.push("odd TLD");
    if(parsed.protocol === "http:" && d !== "localhost" && d !== "127.0.0.1") reasons.push("unencrypted http");
    if(parsed.username || parsed.password) reasons.push("embedded credentials");
    if(URL_SHORTENERS.has(d)) reasons.push("URL shortener");
    if(isBrandLookalikeDomain(d)) reasons.push("lookalike domain");
    return { domain: d || url, reasons };
  }
 
  // Each rule: id, label, weight, test(ctx) -> {fired, detail}
  const RULES = [
    {
      id: "urgency",
      label: "Urgency / pressure language",
      weight: 2.2,
      test: (ctx) => {
        const hits = URGENCY_WORDS.filter(w => containsPhrase(ctx.text, w));
        return { fired: hits.length > 0, detail: hits.length ? `matched: ${hits.slice(0,3).join(", ")}${hits.length>3 ? " +"+(hits.length-3):""}` : "no urgency phrases found" };
      }
    },
    {
      id: "lookalike",
      label: "Lookalike / spoofed sender domain",
      weight: 3.0,
      test: (ctx) => {
        const fired = isLookalikeDomain(ctx.sender);
        return { fired, detail: fired ? `"${senderDomain(ctx.sender)}" mimics a known brand` : "sender domain looks unremarkable" };
      }
    },
    {
      id: "credentials",
      label: "Requests credentials or financial info",
      weight: 2.6,
      test: (ctx) => {
        const hits = CREDENTIAL_WORDS.filter(w => containsPhrase(ctx.text, w));
        return { fired: hits.length > 0, detail: hits.length ? `mentions: ${hits.slice(0,3).join(", ")}` : "no credential/financial requests" };
      }
    },
    {
      id: "suspicious_link",
      label: "Suspicious link or lookalike URL",
      weight: 2.8,
      test: (ctx) => {
        const urls = extractUrls(ctx.rawText);
        const bad = urls.map(inspectUrl).filter(r => r.reasons.length > 0);
        const detail = bad.length
          ? `flagged: ${bad.slice(0, 2).map(b => `${b.domain} (${b.reasons.join(", ")})`).join("; ")}${bad.length > 2 ? ` +${bad.length - 2} more` : ""}`
          : (urls.length ? `${urls.length} link(s), none flagged` : "no links found");
        return { fired: bad.length > 0, detail };
      }
    },
    {
      id: "multi_link",
      label: "Multiple embedded links",
      weight: 0.8,
      test: (ctx) => {
        const urls = extractUrls(ctx.rawText);
        return { fired: urls.length >= 2, detail: `${urls.length} link(s) found` };
      }
    },
    {
      id: "free_email_brand",
      label: "\"Official\" message from a free email address",
      weight: 1.4,
      test: (ctx) => {
        const d = senderDomain(ctx.sender);
        const officialSignals = ["account", "official", "department"];
        const fired = FREE_DOMAINS.includes(d) && officialSignals.some(w => containsPhrase(ctx.text, w));
        return { fired, detail: fired ? `sent from ${d}, a consumer email provider` : "sender provider looks consistent with content" };
      }
    },
    {
      id: "generic_greeting",
      label: "Generic greeting (no personal name)",
      weight: 0.7,
      test: (ctx) => {
        const fired = /\bdear (customer|user|member|valued|sir|madam)\b/.test(ctx.text);
        return { fired, detail: fired ? "uses a generic salutation" : "no generic salutation detected" };
      }
    },
    {
      id: "caps_punct",
      label: "Excessive caps or exclamation marks",
      weight: 0.9,
      test: (ctx) => {
        const excl = (ctx.rawText.match(/!/g) || []).length;
        const capsWords = ctx.rawText.split(/\s+/).filter(w => w.length > 3 && w === w.toUpperCase() && /[A-Z]/.test(w)).length;
        const fired = excl >= 2 || capsWords >= 2;
        return { fired, detail: `${excl} exclamation mark(s), ${capsWords} all-caps word(s)` };
      }
    },
    {
      id: "prize",
      label: "Unsolicited prize, refund, or reward",
      weight: 1.6,
      test: (ctx) => {
        const words = ["you have won","gift card","lottery","refund","prize","selected to receive"];
        const hit = words.find(w => containsPhrase(ctx.text, w));
        return { fired: !!hit, detail: hit ? `phrase: "${hit}"` : "no reward/prize language" };
      }
    }
  ];
 
  function scoreToProbability(score){
    // logistic squash, tuned so ~1 rule ≈ low risk, 3+ rules ≈ high risk
    const x = (score - 3.4) * 0.9;
    return 1 / (1 + Math.exp(-x));
  }
 
  function getVerdict(p){
    if(p >= 0.6) return { cls: "phish", label: "LIKELY PHISHING", color: getCss("--danger") };
    if(p >= 0.35) return { cls: "suspicious", label: "SUSPICIOUS", color: getCss("--amber") };
    return { cls: "safe", label: "LIKELY LEGITIMATE", color: getCss("--safe") };
  }
  function getCss(v){ return getComputedStyle(document.documentElement).getPropertyValue(v).trim(); }
 
  function renderIdle(statusText = "idle — awaiting message"){
    document.getElementById("verdictArea").innerHTML = "";
    document.getElementById("ledgerArea").innerHTML = `
      <div class="empty-state">
        no message scanned yet<br>— paste an email and hit "scan message" —
      </div>`;
    document.getElementById("statusLine").textContent = statusText;
  }
 
  function runScan(){
    const sender = document.getElementById("senderInput").value || "";
    const subject = document.getElementById("subjectInput").value || "";
    const body = document.getElementById("bodyInput").value || "";
    const rawText = subject + " " + body;
    const text = rawText.toLowerCase();
 
    if(!sender.trim() && !subject.trim() && !body.trim()){
      renderIdle("enter a sender, subject, or body to scan");
      return;
    }
 
    const ctx = { sender, subject, body, rawText, text };
 
    const results = RULES.map(rule => {
      const r = rule.test(ctx);
      return { ...rule, fired: r.fired, detail: r.detail };
    });
 
    const score = results.reduce((s, r) => s + (r.fired ? r.weight : 0), 0);
    const proba = scoreToProbability(score);
    const pct = Math.round(proba * 100);
    const verdict = getVerdict(proba);
 
    document.getElementById("statusLine").textContent = `scan complete — ${results.filter(r=>r.fired).length}/${results.length} signals triggered`;
 
    // circle gauge math
    const r = 38, circ = 2 * Math.PI * r;
    const offset = circ * (1 - proba);
    const color = verdict.color;
 
    document.getElementById("verdictArea").innerHTML = `
      <div class="verdict-wrap">
        <div class="gauge">
          <svg width="92" height="92" viewBox="0 0 92 92">
            <circle class="gauge-track" cx="46" cy="46" r="${r}"></circle>
            <circle class="gauge-fill" cx="46" cy="46" r="${r}"
              stroke="${color}"
              stroke-dasharray="${circ}"
              stroke-dashoffset="${circ}"></circle>
          </svg>
          <div class="gauge-num">${pct}%</div>
        </div>
        <div class="verdict-text">
          <div class="verdict-label">Phishing probability</div>
          <div class="verdict-title ${verdict.cls}">${verdict.label}</div>
          <div class="verdict-sub">based on ${results.filter(r=>r.fired).length} of ${results.length} known signals</div>
        </div>
      </div>
    `;
 
    const ledgerHtml = results.map(r => `
      <div class="rule" data-fired="${r.fired}">
        <div class="flag">${r.fired ? "▲" : "·"}</div>
        <div class="rule-body">
          <div class="rule-name">${escapeHtml(r.label)}</div>
          <div class="rule-detail">${escapeHtml(r.detail)}</div>
        </div>
        <div class="weight">${r.fired ? "+"+r.weight.toFixed(1) : "—"}</div>
      </div>
    `).join("");
 
    document.getElementById("ledgerArea").innerHTML = `<div class="ledger">${ledgerHtml}</div>`;
 
    // trigger gauge fill transition and stagger fired rule highlights
    requestAnimationFrame(() => {
      const fill = document.querySelector(".gauge-fill");
      if(fill){
        fill.getBoundingClientRect();
        fill.style.strokeDashoffset = offset;
      }
      document.querySelectorAll(".rule").forEach((el, i) => {
        if(el.dataset.fired === "true"){
          setTimeout(() => el.classList.add("fired"), i * 70);
        }
      });
    });
  }
 
  const PRESETS = {
    phish: {
      sender: "support@paypa1-secure-alerts.com",
      subject: "Urgent: Verify Your Account Now",
      body: "Dear Customer, we have detected unusual activity on your account. Click here immediately to verify your identity or your account will be suspended within 24 hours: http://secure-verify-account-paypal.com/login\n\nFailure to confirm your password and billing details may result in permanent suspension."
    },
    legit: {
      sender: "sarah.jones@ourcompany.com",
      subject: "Q3 Planning — Notes from Today",
      body: "Hi team,\n\nAttached are the notes from today's Q3 planning meeting. Let me know if I missed anything, and I'll circulate the updated timeline by Friday.\n\nThanks,\nSarah"
    },
    clear: { sender: "", subject: "", body: "" }
  };
 
  document.querySelectorAll(".chip").forEach(chip => {
    chip.addEventListener("click", () => {
      const p = PRESETS[chip.dataset.preset];
      document.getElementById("senderInput").value = p.sender;
      document.getElementById("subjectInput").value = p.subject;
      document.getElementById("bodyInput").value = p.body;
      if(chip.dataset.preset === "clear"){ renderIdle(); }
    });
  });
 
  document.getElementById("scanForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runScan();
  });
 
  renderIdle();
})();