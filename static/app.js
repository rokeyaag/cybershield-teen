const state = {
  lang: "en",
  presets: [],
  lastSummaryText: "",
  lastAnalysis: null,
  lastImpact: null,
};

const I18N = {
  en: {
    tagline: "Privacy-First Explainable AI Digital Safety & Wellness Guardian",
    dyslexiaBtn: "Readable Mode",
    themeBtn: "High Contrast",
    quickExitBtn: "Quick Exit (Esc)",
    returnBtn: "Return to CyberShield",
    trust1: "Zero Message Storage",
    trust2: "Auto PII Redaction",
    trust3: "Explainable AI Evidence",
    trust4: "Non-Blaming Teen Support",
    tabAnalyzer: "Risk Analyzer",
    tabWellness: "Wellness & Helplines",
    tabImpact: "Measurable Impact",
    analyzerHeading: "Check a Suspicious Message, Comment, or Link",
    analyzerDesc:
      "Paste any DM, SMS, email, or URL below. Personal emails, phone numbers, @handles, and URL tokens are masked before analysis.",
    presetsLabel: "Try a quick demo example:",
    contextLabel: "Who sent this message or link?",
    ctxStranger: "Unknown stranger / new account",
    ctxPeer: "Classmate / peer I know",
    ctxSupport: "Someone claiming to be Support / Admin",
    ctxGroup: "Group chat / public comment",
    analyzeBtn: "Analyze Safety",
    analyzingBtn: "Analyzing…",
    clearBtn: "Clear",
    riskScoreLabel: "Safety Risk Score",
    speakBtn: "🔊 Read Aloud",
    downloadBriefBtn: "📄 Save Safe Report (.txt)",
    categoryHeading: "Risk Breakdown by Category",
    privacyPreviewHeading: "Privacy Shield: PII Redacted Preview",
    evidenceHeading: "Why It Was Flagged (Explainable AI)",
    checklistHeading: "Recommended Safety Steps",
    repliesHeading: "Empowering Reply & Report Drafts",
    repliesSub: "You can copy a calm boundary reply or a ready-to-send report to a trusted adult.",
    ethicsHeading: "AI Ethics, Privacy & Limitations",
    ethics1: "Privacy-by-Design: Personal emails, phone numbers, @handles, and URL tokens are masked before AI analysis, and message text is never saved.",
    ethics2: "Human-in-the-Loop: Risk scores explain detected clues transparently, but AI is an assistant—not legal, medical, or law-enforcement advice.",
    ethics3: "Fairness & Caution: Automated models can occasionally miss sarcasm or flag benign words; if you feel unsafe, always trust your instincts and talk to a trusted adult.",
    wellnessHeading: "Private Digital Wellness Check-In",
    wellnessDesc:
      "Nothing you select here is saved or tracked. Tell us how you feel so we can share calm grounding steps and trusted helplines.",
    feelingLabel: "How are you feeling right now?",
    incidentLabel: "What kind of situation happened?",
    wellnessBtn: "Get Support & Helplines",
    groundingHeading: "60-Second Grounding Exercise",
    nextStepsHeading: "Practical Next Steps",
    helplinesHeading: "Free & Confidential Helplines",
    impactHeading: "Measurable Safety Impact (Zero-PII Analytics)",
    impactDesc:
      "SQLite stores only anonymous category & score counts—never messages, links, or user identities.",
    refreshBtn: "Refresh Stats",
    exportImpactBtn: "Export JSON",
    kpiScans: "Total Checks Run",
    kpiThreats: "Threats Flagged",
    kpiAvg: "Average Risk Score",
    kpiPii: "PII Items Masked",
    impactCats: "Detections by Category",
    impactSev: "Detections by Severity",
    footerText:
      "Built for Teens in AI Global Challenge 2027 (Track: AI for Health, Safety & Inclusion) • Ethical, Privacy-First AI",
    noFlags: "No risky clues detected in this text.",
    copyBtn: "Copy Text",
    copiedBtn: "Copied!",
    piiNone: "No personal identifiers detected.",
    piiMasked: "Masked before AI processing:",
    placeholder: "Paste a suspicious message, comment, or URL here...",
    emptyError: "Please paste a message or URL first.",
    serverError: "Could not reach the backend server. Please make sure uvicorn is running and refresh the page.",
    loadingBtn: "Loading…",
    feelAnxious: "Anxious or overwhelmed",
    feelUpset: "Hurt or upset",
    feelPressured: "Pressured or scared",
    feelConfused: "Unsure / confused",
    feelOkay: "Okay, just checking",
    incBullying: "Cyberbullying / mean comments",
    incScam: "Suspicious link / scam",
    incCoercion: "Pressure for photos / secrecy",
    incImpersonation: "Fake account / impersonation",
    incOther: "Something else",
  },
  bn: {
    tagline: "প্রাইভেসি-ফার্স্ট ও ব্যাখ্যাযোগ্য AI ডিজিটাল নিরাপত্তা ও মানসিক সহায়তা গার্ডিয়ান",
    dyslexiaBtn: "সহজ পাঠ মোড",
    themeBtn: "হাই কনট্রাস্ট",
    quickExitBtn: "দ্রুত লুকান (Esc)",
    returnBtn: "CyberShield-এ ফিরুন",
    trust1: "কোনো মেসেজ সংরক্ষণ নয়",
    trust2: "স্বয়ংক্রিয় PII গোপন",
    trust3: "ব্যাখ্যাযোগ্য AI প্রমাণ",
    trust4: "দোষারোপমুক্ত সহায়তা",
    tabAnalyzer: "ঝুঁকি যাচাই",
    tabWellness: "মানসিক সহায়তা ও হেল্পলাইন",
    tabImpact: "পরিমাপযোগ্য প্রভাব",
    analyzerHeading: "সন্দেহজনক মেসেজ, কমেন্ট বা লিংক যাচাই করুন",
    analyzerDesc:
      "যেকোনো DM, SMS, ইমেইল বা লিংক নিচে পেস্ট করুন। বিশ্লেষণের আগেই ব্যক্তিগত ইমেইল, ফোন নম্বর, @হ্যান্ডেল এবং টোকেন স্বয়ংক্রিয়ভাবে ঢেকে দেওয়া হয়।",
    presetsLabel: "দ্রুত ডেমো উদাহরণ দিয়ে পরীক্ষা করুন:",
    contextLabel: "এই মেসেজ বা লিংক কে পাঠিয়েছে?",
    ctxStranger: "অচেনা ব্যক্তি / নতুন অ্যাকাউন্ট",
    ctxPeer: "সহপাঠী / পরিচিত বন্ধু",
    ctxSupport: "নিজেকে সাপোর্ট বা অ্যাডমিন দাবি করছে",
    ctxGroup: "গ্রুপ চ্যাট / পাবলিক কমেন্ট",
    analyzeBtn: "নিরাপত্তা যাচাই করুন",
    analyzingBtn: "বিশ্লেষণ হচ্ছে…",
    clearBtn: "মুছুন",
    riskScoreLabel: "ঝুঁকি স্কোর (Risk Score)",
    speakBtn: "🔊 পড়ে শোনান",
    downloadBriefBtn: "📄 সেফ রিপোর্ট সেভ করুন (.txt)",
    categoryHeading: "ক্যাটাগরি অনুযায়ী ঝুঁকি বিশ্লেষণ",
    privacyPreviewHeading: "প্রাইভেসি শিল্ড: গোপনকৃত টেক্সট প্রিভিউ",
    evidenceHeading: "কেন ঝুঁকিপূর্ণ ধরা হয়েছে (Explainable AI)",
    checklistHeading: "করণীয় নিরাপত্তা ধাপসমূহ",
    repliesHeading: "নিরাপদ উত্তর ও রিপোর্ট খসড়া",
    repliesSub: "শান্তভাবে সীমা নির্ধারণের উত্তর বা বড়দের জানানোর খসড়া এক ক্লিকে কপি করতে পারেন।",
    ethicsHeading: "AI নৈতিকতা, প্রাইভেসি ও সীমাবদ্ধতা",
    ethics1: "প্রাইভেসি-বাই-ডিজাইন: বিশ্লেষণের আগেই ব্যক্তিগত ইমেইল, ফোন, @হ্যান্ডেল ও টোকেন ঢেকে দেওয়া হয় এবং কোনো মেসেজ সেভ করা হয় না।",
    ethics2: "মানব-নিয়ন্ত্রিত সহায়তা: AI কেন ঝুঁকি ধরেছে তা ব্যাখ্যা করে, তবে এটি আইনি বা চিকিৎসা পরামর্শের বিকল্প নয়।",
    ethics3: "ন্যায্যতা ও সতর্কতা: স্বয়ংক্রিয় মডেল কখনো মজা বা স্বাভাবিক কথাকেও ফ্ল্যাগ করতে পারে—নিজের নিরাপত্তা নিয়ে অস্বস্তি লাগলে বিশ্বস্ত বড়দের জানান।",
    wellnessHeading: "গোপনীয় ডিজিটাল মানসিক সহায়তা চেক-ইন",
    wellnessDesc:
      "এখানে আপনার দেওয়া কোনো তথ্য কোথাও সেভ করা হয় না। আপনার অনুভূতি জানালে আমরা শান্ত হওয়ার উপায় ও জরুরি হেল্পলাইন দেখাব।",
    feelingLabel: "এই মুহূর্তে আপনার কেমন লাগছে?",
    incidentLabel: "কী ধরনের ঘটনা ঘটেছে?",
    wellnessBtn: "সহায়তা ও হেল্পলাইন দেখুন",
    groundingHeading: "৬০ সেকেন্ডের শান্ত হওয়ার অনুশীলন",
    nextStepsHeading: "বাস্তবসম্মত পরবর্তী পদক্ষেপ",
    helplinesHeading: "ফ্রি ও গোপনীয় হেল্পলাইনসমূহ",
    impactHeading: "পরিমাপযোগ্য নিরাপত্তা প্রভাব (Zero-PII অ্যানালিটিক্স)",
    impactDesc:
      "SQLite ডাটাবেসে শুধু বেনামী ক্যাটাগরি ও সংখ্যা রাখা হয়—কোনো মেসেজ, লিংক বা পরিচয় কখনোই সেভ হয় না।",
    refreshBtn: "তথ্য রিফ্রেশ করুন",
    exportImpactBtn: "JSON ডাউনলোড",
    kpiScans: "মোট যাচাই করা হয়েছে",
    kpiThreats: "ঝুঁকি শনাক্ত হয়েছে",
    kpiAvg: "গড় ঝুঁকি স্কোর",
    kpiPii: "ব্যক্তিগত তথ্য সুরক্ষিত",
    impactCats: "ক্যাটাগরি অনুযায়ী শনাক্তকরণ",
    impactSev: "তীব্রতা অনুযায়ী শনাক্তকরণ",
    footerText:
      "Teens in AI Global Challenge 2027-এর জন্য নির্মিত (ট্র্যাক: AI for Health, Safety & Inclusion) • নৈতিক ও প্রাইভেসি-ফার্স্ট AI",
    noFlags: "এই লেখায় বড় কোনো ঝুঁকির সংকেত পাওয়া যায়নি।",
    copyBtn: "কপি করুন",
    copiedBtn: "কপি হয়েছে!",
    piiNone: "কোনো ব্যক্তিগত তথ্য (ইমেইল/ফোন/@হ্যান্ডেল) পাওয়া যায়নি।",
    piiMasked: "বিশ্লেষণের আগে গোপন করা হয়েছে:",
    placeholder: "এখানে সন্দেহজনক মেসেজ, কমেন্ট বা লিংক পেস্ট করুন...",
    emptyError: "অনুগ্রহ করে আগে একটি মেসেজ বা লিংক লিখুন।",
    serverError: "সার্ভারের সাথে সংযোগ করা যাচ্ছে না। অনুগ্রহ করে uvicorn সার্ভার চালু আছে কিনা দেখে পেজ রিফ্রেশ করুন।",
    loadingBtn: "লোড হচ্ছে…",
    feelAnxious: "উদ্বিগ্ন বা চাপে আছি",
    feelUpset: "মন খারাপ বা আঘাত পেয়েছি",
    feelPressured: "চাপে বা ভয়ে আছি",
    feelConfused: "বুঝতে পারছি না / দ্বিধায় আছি",
    feelOkay: "ঠিক আছি, শুধু যাচাই করছি",
    incBullying: "সাইবারবুলিং / খারাপ মন্তব্য",
    incScam: "সন্দেহজনক লিংক / প্রতারণা",
    incCoercion: "ছবি বা গোপন রাখার জন্য চাপ",
    incImpersonation: "ভুয়া অ্যাকাউন্ট / ছদ্মবেশ",
    incOther: "অন্যান্য সমস্যা",
  },
};

const qs = (sel) => document.querySelector(sel);
const qsa = (sel) => Array.from(document.querySelectorAll(sel));

function t(key) {
  return I18N[state.lang][key] || I18N.en[key] || key;
}

function applyTranslations() {
  qsa("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key && t(key)) el.textContent = t(key);
  });
  qs("#message-input").placeholder = t("placeholder");
  qs("#lang-toggle").textContent = state.lang === "en" ? "বাংলা" : "English";
  renderPresets();
}

function renderPresets() {
  const wrap = qs("#preset-buttons");
  wrap.innerHTML = "";
  state.presets.forEach((p) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-btn";
    btn.textContent = state.lang === "bn" ? p.label_bn : p.label_en;
    btn.addEventListener("click", () => {
      const input = qs("#message-input");
      input.value = p.text;
      qs("#char-count").textContent = `${input.value.length} / 4000`;
      input.focus();
    });
    wrap.appendChild(btn);
  });
}

function meterColorForSeverity(severity) {
  const map = {
    safe: "var(--safe)",
    low: "var(--low)",
    moderate: "var(--moderate)",
    high: "var(--high)",
    critical: "var(--critical)",
  };
  return map[severity] || "var(--primary)";
}

function renderBars(container, items) {
  container.innerHTML = "";
  items.forEach(({ label, value, max = 100, suffix = "%" }) => {
    const row = document.createElement("div");
    const pct = max > 0 ? Math.min(100, Math.round((value / max) * 100)) : 0;
    row.innerHTML = `
      <div class="bar-row-top">
        <span></span>
        <span>${value}${suffix}</span>
      </div>
      <div class="bar-track">
        <div class="bar-fill" style="width: ${pct}%"></div>
      </div>
    `;
    row.querySelector(".bar-row-top span").textContent = label;
    container.appendChild(row);
  });
}

function renderAnalysis(data) {
  state.lastAnalysis = data;
  qs("#results-area").classList.remove("hidden");
  qs("#risk-score").textContent = data.risk_score;

  const badge = qs("#severity-badge");
  badge.textContent = data.severity.toUpperCase();
  badge.className = `severity-badge sev-${data.severity}`;

  const fill = qs("#risk-meter-fill");
  fill.style.width = `${data.risk_score}%`;
  fill.style.background = meterColorForSeverity(data.severity);

  qs("#result-summary").textContent = data.summary;
  state.lastSummaryText = data.summary;

  qs("#mode-used").textContent =
    data.analysis_mode === "gemini" ? "Mode: Gemini AI + Guardrails" : "Mode: Local Explainable AI";

  renderBars(
    qs("#category-bars"),
    data.categories.map((c) => ({ label: c.label, value: c.score }))
  );

  qs("#pii-badges").textContent =
    data.pii_redacted_types.length > 0
      ? `${t("piiMasked")} ${data.pii_redacted_types.join(", ")}`
      : t("piiNone");
  qs("#redacted-preview").textContent = data.redacted_preview;

  const evList = qs("#evidence-list");
  evList.innerHTML = "";
  if (data.evidence_flags.length === 0) {
    const li = document.createElement("li");
    li.textContent = t("noFlags");
    evList.appendChild(li);
  } else {
    data.evidence_flags.forEach((flag) => {
      const li = document.createElement("li");
      const strong = document.createElement("strong");
      strong.textContent = `${flag.category}: `;
      const span = document.createElement("span");
      span.textContent = flag.reason;
      const clue = document.createElement("div");
      clue.className = "clue-chip";
      clue.textContent = flag.matched_clue;
      li.append(strong, span, clue);
      evList.appendChild(li);
    });
  }

  const checkList = qs("#checklist-list");
  checkList.innerHTML = "";
  data.action_checklist.forEach((step) => {
    const li = document.createElement("li");
    li.textContent = step;
    checkList.appendChild(li);
  });

  const repliesGrid = qs("#replies-grid");
  repliesGrid.innerHTML = "";
  data.safe_replies.forEach((reply) => {
    const card = document.createElement("div");
    card.className = "reply-card";
    const h4 = document.createElement("h4");
    h4.textContent = reply.title;
    const p = document.createElement("p");
    p.textContent = reply.text;
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-secondary small-btn";
    copyBtn.textContent = t("copyBtn");
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(reply.text);
        copyBtn.textContent = t("copiedBtn");
        setTimeout(() => (copyBtn.textContent = t("copyBtn")), 1500);
      } catch {
        copyBtn.textContent = reply.text;
      }
    });
    card.append(h4, p, copyBtn);
    repliesGrid.appendChild(card);
  });
}

async function runAnalyze() {
  const input = qs("#message-input").value.trim();
  const errBox = qs("#analysis-error");
  errBox.classList.add("hidden");

  if (!input) {
    errBox.textContent = t("emptyError");
    errBox.classList.remove("hidden");
    return;
  }

  const btn = qs("#analyze-btn");
  btn.disabled = true;
  btn.textContent = t("analyzingBtn");

  try {
    const sender_context = qs("#sender-context-select").value;
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: input, sender_context, language: state.lang }),
    });
    if (!res.ok) throw new Error("Request failed");
    const data = await res.json();
    renderAnalysis(data);
    loadImpactStats();
  } catch (err) {
    errBox.textContent = t("serverError");
    errBox.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = t("analyzeBtn");
  }
}

async function runWellness() {
  const errBox = qs("#wellness-error");
  errBox.classList.add("hidden");
  const btn = qs("#wellness-btn");
  btn.disabled = true;
  btn.textContent = t("loadingBtn");

  try {
    const feeling = qs("#feeling-select").value;
    const incident_type = qs("#incident-select").value;
    const res = await fetch("/api/wellness", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ feeling, incident_type, language: state.lang }),
    });
    if (!res.ok) throw new Error("Request failed");
    const data = await res.json();

    qs("#wellness-results").classList.remove("hidden");
    qs("#wellness-affirmation").textContent = data.affirmation;

    const gList = qs("#grounding-list");
    gList.innerHTML = "";
    data.grounding_steps.forEach((step) => {
      const li = document.createElement("li");
      li.textContent = step;
      gList.appendChild(li);
    });

    const sList = qs("#wellness-steps");
    sList.innerHTML = "";
    data.next_steps.forEach((step) => {
      const li = document.createElement("li");
      li.textContent = step;
      sList.appendChild(li);
    });

    const hGrid = qs("#helplines-grid");
    hGrid.innerHTML = "";
    data.helplines.forEach((h) => {
      const card = document.createElement("div");
      card.className = "helpline-card";
      card.innerHTML = `
        <div>
          <span class="muted small"></span>
          <h4></h4>
          <p class="small"></p>
        </div>
        <strong></strong>
      `;
      card.querySelector("span").textContent = h.region;
      card.querySelector("h4").textContent = h.name;
      card.querySelector("p").textContent = h.description;
      card.querySelector("strong").textContent = h.contact;
      hGrid.appendChild(card);
    });
  } catch {
    errBox.textContent = t("serverError");
    errBox.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = t("wellnessBtn");
  }
}

async function loadImpactStats() {
  try {
    const res = await fetch("/api/impact");
    const data = await res.json();
    state.lastImpact = data;
    qs("#kpi-total-scans").textContent = data.total_scans;
    qs("#kpi-threats").textContent = data.threats_flagged;
    qs("#kpi-avg").textContent = data.average_risk_score;
    qs("#kpi-pii").textContent = data.pii_protections_triggered;

    const maxCat = Math.max(1, ...Object.values(data.category_counts));
    renderBars(
      qs("#impact-categories"),
      Object.entries(data.category_counts).map(([k, v]) => ({
        label: k,
        value: v,
        max: maxCat,
        suffix: "",
      }))
    );

    const maxSev = Math.max(1, ...Object.values(data.severity_counts));
    renderBars(
      qs("#impact-severities"),
      Object.entries(data.severity_counts).map(([k, v]) => ({
        label: k,
        value: v,
        max: maxSev,
        suffix: "",
      }))
    );
  } catch {
    // Non-fatal if background fetch fails
  }
}

async function init() {
  qsa(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-tab");
      qsa(".tab").forEach((tEl) => {
        const active = tEl === tab;
        tEl.classList.toggle("active", active);
        tEl.setAttribute("aria-selected", String(active));
      });
      qsa(".tab-panel").forEach((panel) => {
        panel.classList.toggle("hidden", panel.id !== `panel-${target}`);
      });
      if (target === "impact") loadImpactStats();
    });
  });

  qs("#lang-toggle").addEventListener("click", () => {
    state.lang = state.lang === "en" ? "bn" : "en";
    document.documentElement.lang = state.lang;
    applyTranslations();
    if (!qs("#results-area").classList.contains("hidden") && qs("#message-input").value.trim()) {
      runAnalyze();
    }
    if (!qs("#wellness-results").classList.contains("hidden")) {
      runWellness();
    }
  });

  qs("#dyslexia-toggle").addEventListener("click", (e) => {
    const active = document.body.classList.toggle("dyslexia-mode");
    e.currentTarget.setAttribute("aria-pressed", String(active));
  });

  qs("#theme-toggle").addEventListener("click", (e) => {
    const active = document.body.classList.toggle("high-contrast");
    e.currentTarget.setAttribute("aria-pressed", String(active));
  });

  qs("#message-input").addEventListener("input", (e) => {
    qs("#char-count").textContent = `${e.target.value.length} / 4000`;
  });

  qs("#analyze-btn").addEventListener("click", runAnalyze);
  qs("#clear-btn").addEventListener("click", () => {
    qs("#message-input").value = "";
    qs("#char-count").textContent = "0 / 4000";
    qs("#results-area").classList.add("hidden");
    qs("#analysis-error").classList.add("hidden");
  });

  qs("#speak-btn").addEventListener("click", () => {
    if (!("speechSynthesis" in window) || !state.lastSummaryText) return;
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(state.lastSummaryText);
    utter.lang = state.lang === "bn" ? "bn-BD" : "en-US";
    window.speechSynthesis.speak(utter);
  });

  qs("#wellness-btn").addEventListener("click", runWellness);
  qs("#refresh-impact-btn").addEventListener("click", loadImpactStats);

  qs("#download-brief-btn").addEventListener("click", () => {
    if (!state.lastAnalysis) return;
    const d = state.lastAnalysis;
    const lines = [
      "=== CyberShield Teen — Safe Incident Brief (PII-Redacted) ===",
      `Generated: ${new Date().toISOString()}`,
      `Risk Score: ${d.risk_score}/100 (${d.severity.toUpperCase()})`,
      `Primary Category: ${d.primary_category}`,
      `Sender Context: ${d.sender_context}`,
      "",
      "--- Summary ---",
      d.summary,
      "",
      "--- PII-Redacted Message Preview ---",
      d.redacted_preview,
      "",
      "--- Explainable Evidence Flags ---",
      ...(d.evidence_flags.length
        ? d.evidence_flags.map((f) => `- [${f.category}] ${f.reason} (Clue: ${f.matched_clue})`)
        : ["- None"]),
      "",
      "--- Recommended Action Checklist ---",
      ...d.action_checklist.map((s, idx) => `${idx + 1}. ${s}`),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "cybershield-incident-brief.txt";
    a.click();
    URL.revokeObjectURL(url);
  });

  qs("#export-impact-btn").addEventListener("click", () => {
    if (!state.lastImpact) return;
    const blob = new Blob([JSON.stringify(state.lastImpact, null, 2)], {
      type: "application/json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "cybershield-anonymized-impact.json";
    a.click();
    URL.revokeObjectURL(url);
  });

  const activateSafeExit = () => {
    if ("speechSynthesis" in window) window.speechSynthesis.cancel();
    qs("#message-input").value = "";
    qs("#char-count").textContent = "0 / 4000";
    qs("#results-area").classList.add("hidden");
    qs("#wellness-results").classList.add("hidden");
    qs("#safe-exit-screen").classList.remove("hidden");
    qs("#return-app-btn").focus();
  };

  qs("#quick-exit-btn").addEventListener("click", activateSafeExit);
  qs("#return-app-btn").addEventListener("click", () => {
    qs("#safe-exit-screen").classList.add("hidden");
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (qs("#safe-exit-screen").classList.contains("hidden")) {
        activateSafeExit();
      } else {
        qs("#safe-exit-screen").classList.add("hidden");
      }
    }
  });

  try {
    const [healthRes, presetsRes] = await Promise.all([
      fetch("/api/health"),
      fetch("/api/presets"),
    ]);
    const health = await healthRes.json();
    const presetsData = await presetsRes.json();
    state.presets = presetsData.presets || [];
    qs("#ai-mode-badge").textContent =
      health.ai_mode === "gemini" ? "✨ Gemini AI Active" : "🛡️ Local Explainable AI";
  } catch {
    qs("#ai-mode-badge").textContent = "🛡️ Local Mode";
  }

  applyTranslations();
  loadImpactStats();
}

document.addEventListener("DOMContentLoaded", init);
