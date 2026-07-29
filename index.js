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
 
  const FREE_DOMAINS = ["gmail.com","yahoo.com","outlook.com","hotmail.com","aol.com","icloud.com"];
  const SUSPICIOUS_TLDS = [".biz",".info",".xyz",".top",".click",".gq",".tk"];
 
  function extractUrls(text){
    const re = /https?:\/\/[^\s)>\]]+/gi;
    return text.match(re) || [];
  }
  function domainOf(url){
    try{ return new URL(url).hostname.toLowerCase(); } catch(e){ return ""; }
  }
  function isIp(domain){ return /^\d{1,3}(\.\d{1,3}){3}$/.test(domain); }
  function isSuspiciousTld(domain){ return SUSPICIOUS_TLDS.some(t => domain.endsWith(t)); }
  function senderDomain(sender){
    const at = sender.indexOf("@");
    return at === -1 ? "" : sender.slice(at+1).toLowerCase().trim();
  }
  function isLookalikeDomain(sender){
    const d = senderDomain(sender);
    if(!d) return false;
    return BRANDS.some(b => d.includes(b) && !d.startsWith(b + "."));
  }
  function countOccurrences(text, phrase){
    return text.split(phrase).length - 1;
  }
 
  // Each rule: id, label, weight, test(ctx) -> {fired, detail}
  const RULES = [
    {
      id: "urgency",
      label: "Urgency / pressure language",
      weight: 2.2,
      test: (ctx) => {
        const hits = URGENCY_WORDS.filter(w => ctx.text.includes(w));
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
        const hits = CREDENTIAL_WORDS.filter(w => ctx.text.includes(w));
        return { fired: hits.length > 0, detail: hits.length ? `mentions: ${hits.slice(0,3).join(", ")}` : "no credential/financial requests" };
      }
    },
    {
      id: "suspicious_link",
      label: "Suspicious link (IP address or odd TLD)",
      weight: 2.8,
      test: (ctx) => {
        const urls = extractUrls(ctx.rawText);
        const bad = urls.filter(u => { const d = domainOf(u); return isIp(d) || isSuspiciousTld(d); });
        return { fired: bad.length > 0, detail: bad.length ? `flagged: ${domainOf(bad[0])}` : (urls.length ? `${urls.length} link(s), none flagged` : "no links found") };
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
        const fired = FREE_DOMAINS.includes(d) && (ctx.text.includes("account") || ctx.text.includes("official") || ctx.text.includes("department"));
        return { fired, detail: fired ? `sent from ${d}, a consumer email provider` : "sender provider looks consistent with content" };
      }
    },
    {
      id: "generic_greeting",
      label: "Generic greeting (no personal name)",
      weight: 0.7,
      test: (ctx) => {
        const fired = /dear (customer|user|member|valued|sir|madam)/.test(ctx.text);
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
        const hit = words.find(w => ctx.text.includes(w));
        return { fired: !!hit, detail: hit ? `phrase: "${hit}"` : "no reward/prize language" };
      }
    }
  ];
 
  function scoreToProbability(score){
    // logistic squash, tuned so ~1 rule ≈ low risk, 3+ rules ≈ high risk
    const x = (score - 3.4) * 0.9;
    return 1 / (1 + Math.exp(-x));
  }
 
  function gaugeColor(p){
    if(p >= 0.6) return getCss('--danger');
    if(p >= 0.35) return getCss('--amber');
    return getCss('--safe');
  }
  function getCss(v){ return getComputedStyle(document.documentElement).getPropertyValue(v).trim(); }
 
  function renderIdle(){
    document.getElementById("verdictArea").innerHTML = "";
    document.getElementById("ledgerArea").innerHTML = `
      <div class="empty-state">
        no message scanned yet<br>— paste an email and hit "scan message" —
      </div>`;
    document.getElementById("statusLine").textContent = "idle — awaiting message";
  }
 
  function runScan(){
    const sender = document.getElementById("senderInput").value || "";
    const subject = document.getElementById("subjectInput").value || "";
    const body = document.getElementById("bodyInput").value || "";
    const rawText = subject + " " + body;
    const text = rawText.toLowerCase();
 
    if(!subject.trim() && !body.trim()){
      renderIdle();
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
    const verdict = proba >= 0.5 ? "phish" : "safe";
 
    document.getElementById("statusLine").textContent = `scan complete — ${results.filter(r=>r.fired).length}/${results.length} signals triggered`;
 
    // circle gauge math
    const r = 38, circ = 2 * Math.PI * r;
    const offset = circ * (1 - proba);
    const color = gaugeColor(proba);
 
    document.getElementById("verdictArea").innerHTML = `
      <div class="verdict-wrap">
        <div class="gauge">
          <svg width="92" height="92" viewBox="0 0 92 92">
            <circle class="gauge-track" cx="46" cy="46" r="${r}"></circle>
            <circle class="gauge-fill" cx="46" cy="46" r="${r}"
              stroke="${color}"
              stroke-dasharray="${circ}"
              stroke-dashoffset="${offset}"></circle>
          </svg>
          <div class="gauge-num">${pct}%</div>
        </div>
        <div class="verdict-text">
          <div class="verdict-label">Phishing probability</div>
          <div class="verdict-title ${verdict === 'phish' ? 'phish' : 'safe'}">${verdict === 'phish' ? 'LIKELY PHISHING' : 'LIKELY LEGITIMATE'}</div>
          <div class="verdict-sub">based on ${results.filter(r=>r.fired).length} of ${results.length} known signals</div>
        </div>
      </div>
    `;
 
    const ledgerHtml = results.map((r, i) => `
      <div class="rule" style="animation-delay:${i*40}ms" data-fired="${r.fired}">
        <div class="flag">${r.fired ? "▲" : "·"}</div>
        <div class="rule-body">
          <div class="rule-name">${r.label}</div>
          <div class="rule-detail">${r.detail}</div>
        </div>
        <div class="weight">${r.fired ? "+"+r.weight.toFixed(1) : "—"}</div>
      </div>
    `).join("");
 
    document.getElementById("ledgerArea").innerHTML = `<div class="ledger">${ledgerHtml}</div>`;
 
    // stagger the "fired" class in for a lighting-up effect
    requestAnimationFrame(() => {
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
 
  document.getElementById("scanBtn").addEventListener("click", runScan);
 
  renderIdle();
})();