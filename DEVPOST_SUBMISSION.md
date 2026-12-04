# Devpost Submission Guide — CyberShield Teen

Use this ready-to-paste submission package for **Teens in AI Global Challenge 2027** (Devpost).

---

## Project Title
**CyberShield Teen — Privacy-First Explainable AI Digital Safety Guardian**

## Tagline (Short Description)
A privacy-preserving, bilingual AI safety & wellness companion that detects cyberbullying, phishing, and grooming—while masking personal data and empowering teens without blame.

## Track
**Track 2: AI for Health, Safety & Inclusion**

## Technologies & Tools Used
- **Languages:** Python 3.13, JavaScript (ES6+), HTML5, CSS3, SQL
- **Frameworks & Libraries:** FastAPI, Uvicorn, Pydantic, `google-genai`, `python-dotenv`, `httpx`
- **Database:** SQLite (Zero-PII anonymized aggregate analytics)
- **AI Models & Techniques:** Google Gemini (`gemini-2.5-flash`) with deterministic Local Explainable AI fallback, Regex PII Redaction, URL Forensics (Punycode `xn--`, `@` host masking, subdomain spoofing, raw IP & lookalike domain detection)
- **Accessibility:** Web Speech API (Read Aloud), High-Contrast Theme, Dyslexia-friendly Readable Mode, English + Bengali (`বাংলা`) localization, Quick Exit (`Esc`) safety screen

---

## Devpost Story (What to Paste into Description)

### Inspiration
Teenagers spend hours online every day for school, friendships, and learning—yet cyberbullying, fake giveaway/phishing links, and coercive grooming disproportionately target young users. Most safety tools either harvest private messages in the cloud, give vague "unsafe" labels without explaining *why*, or leave teens feeling ashamed and unsure what to do next.

### What It Does
**CyberShield Teen** is an ethical, trauma-informed web application that helps teens check suspicious DMs, comments, and links before reacting:
1. **Privacy-by-Design (Auto PII Redaction):** Masks emails, phone numbers, `@handles`, and URL tokens (`token=`, `otp=`) *before* AI analysis and never stores message text.
2. **Sender-Context Explainable Risk Analyzer:** Analyzes threats across 4 categories (*Cyberbullying & Harassment*, *Phishing & Scam*, *Coercion, Grooming & Sextortion*, *Misinformation Bait*) calibrated by who sent it (*Unknown Stranger*, *Claimed Support*, *Classmate*, *Group Chat*) and highlights exact clues.
3. **Empowering Safe Replies & Incident Brief Export:** Generates calm boundary replies, adult-report drafts, and a 1-click **PII-Redacted Incident Brief (`.txt`)** for parents, teachers, or counselors.
4. **Trauma-Informed Wellness & Quick Exit:** Includes a zero-storage emotional check-in, 60-second grounding steps, verified Bangladesh (`1098`, `999`, `109`) & global (`Take It Down`, `Crisis Text Line`) helplines, plus a **Quick Exit (`Esc`)** button that hides sensitive content behind a neutral study screen.
5. **Measurable Zero-PII Impact Dashboard:** Tracks anonymized category and severity counts in SQLite (with JSON export) so schools and communities can measure safety trends without spying on students.

### How We Built It
- **Backend:** FastAPI + Pydantic with `privacy.py` for pre-LLM PII redaction, `analyzer.py` combining Google Gemini (`google-genai`) and a deterministic Local Explainable AI + URL Forensics engine, `wellness.py` for trauma-informed support, and `database.py` for zero-PII SQLite metrics.
- **Frontend:** Accessible, responsive HTML/CSS/JS interface supporting English & Bengali (`বাংলা`), High Contrast, Readable Mode, Read Aloud speech synthesis, and Quick Exit (`Esc`).
- **Testing:** Automated unit & endpoint test suite (`unittest`) verifying PII redaction, threat detection across categories, sender context calibration, bilingual responses, and zero-PII SQLite schema guarantees.

### Challenges We Ran Into
- Balancing strong threat sensitivity (catching typos, Banglish phrases, and obfuscated URLs like `xn--` or `@`-masked links) with transparent explanations and low false positives.
- Designing a hybrid AI pipeline that leverages Gemini when configured while remaining 100% functional offline in Local Explainable AI mode.

### Accomplishments That We're Proud Of
- True **Zero-PII architecture** proven both in the UI (*Privacy Shield Preview*) and in SQLite schema tests.
- Real **accessibility & inclusion** with full Bengali (`বাংলা`) support, Read Aloud, High Contrast, Readable Mode, and Quick Exit (`Esc`).

### What's Next
- Browser extension integration to warn teens directly inside social DMs before clicking suspicious links.
- Multi-language expansion (Hindi, Spanish, Arabic) and school-counselor anonymized trend reporting.

---

## 3-Minute Video Presentation Script (for Devpost)

- **0:00–0:30 (Hook & Problem):** Introduce yourself and your team. Explain why teens face cyberbullying, phishing, and online coercion—and why existing tools fail on privacy and clarity.
- **0:30–1:30 (Live Demo — Risk Analyzer & Privacy Shield):**
  - Open `http://127.0.0.1:8000`, pick `Someone claiming to be Support / Admin` or `Unknown stranger`, paste a message with an email, phone, and phishing link.
  - Show **Privacy Shield** masking `[REDACTED_EMAIL]` and `[REDACTED_PHONE]`, the **Risk Score**, **Explainable AI clues**, **Safe Replies**, and **Save Safe Report (.txt)**.
  - Click **বাংলা** to show instant bilingual translation, toggle **Readable Mode / High Contrast**, and press **`Esc` (Quick Exit)** to demonstrate the study-notes safety screen.
- **1:30–2:15 (Wellness & Measurable Impact):**
  - Switch to **Wellness & Helplines**, run a quick check-in, show the 60-second grounding exercise and `1098` / `999` / `Take It Down` helplines.
  - Switch to **Measurable Impact**, show live SQLite KPIs and **Export JSON**, emphasizing zero message storage.
- **2:15–2:50 (Architecture & Ethics):** Briefly show the **AI Ethics, Privacy & Limitations** card and code structure (`app/`, `tests/`), plus `unittest` passing.
- **2:50–3:00 (Closing):** Summarize how CyberShield Teen aligns with *AI for Health, Safety & Inclusion*.
