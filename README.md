# CyberShield Teen

**Privacy-First, Explainable AI Digital Safety & Wellness Guardian for Teens**  
Built for **Teens in AI Global Challenge 2027** — Track 2: *AI for Health, Safety & Inclusion*.

---

## Problem Statement
Teenagers face rising online threats daily—cyberbullying, credential-stealing phishing links, brand-impersonating scams, and coercive grooming or sextortion—yet most tools either store sensitive chat logs, fail to explain *why* something is dangerous, or leave teens feeling blamed and overwhelmed.

## Our Solution
**CyberShield Teen** empowers young people to evaluate suspicious messages, comments, and links safely before reacting:

- **Privacy-by-Design (Auto PII Redaction):** Automatically masks emails, phone numbers, `@handles`, and URL auth tokens (`token=`, `code=`, `otp=`) *before* any AI processing or preview.
- **Sender-Context & Explainable AI Risk Engine:** Scores messages across 4 threat categories (**Cyberbullying & Harassment**, **Phishing & Scam**, **Coercion & Grooming**, and **Misinformation Bait**), calibrated by sender context (*Unknown Stranger*, *Classmate/Peer*, *Claimed Support*, *Group Chat*), with Punycode (`xn--`), `@`-masking, and subdomain-spoofing URL forensics.
- **Dual AI Mode (Live Gemini + Deterministic Fallback):** Uses Google Gemini (`google-genai`) when `GEMINI_API_KEY` is configured, and runs a deterministic, explainable local safety engine out-of-the-box so the app works reliably offline or in any demo environment.
- **Empowering Safe Replies & Downloadable Incident Brief:** Generates non-escalatory boundary replies, block/report instructions, ready-to-send adult report drafts, and a 1-click PII-redacted `.txt` incident brief.
- **Trauma-Informed Wellness & Quick Exit (`Esc`):** Provides a zero-storage emotional check-in, 60-second grounding steps, verified Bangladesh (`1098`, `999`, `109`) & global (`Take It Down`, `Crisis Text Line`) helplines, plus a Quick Exit button (`Esc`) that hides sensitive screen content behind neutral study notes.
- **Measurable Impact Analytics (Zero-PII SQLite):** Records only anonymized category/severity counts in SQLite (with JSON export)—never message text, URLs, or user identifiers.
- **Inclusive & Accessible UI:** Bilingual (**English** & **বাংলা**), High-Contrast theme, Dyslexia-friendly Readable Mode, keyboard navigation, and Read-Aloud speech support, plus a visible **AI Ethics, Privacy & Limitations** disclosure card.

---

## Tech Stack
- **Backend:** Python 3.13, FastAPI, Pydantic, SQLite
- **AI Layer:** Google Gemini (`google-genai`) + Local Explainable Heuristic & URL Inspection Engine
- **Frontend:** Semantic HTML5, Accessible CSS3, Vanilla ES6+ JavaScript, Web Speech API
- **Testing:** Python `unittest` + FastAPI `TestClient` (`httpx`)

---

## Project Structure
```text
.
├── app/
│   ├── __init__.py
│   ├── analyzer.py      # PII-redacted Gemini + local explainable risk engine
│   ├── database.py      # Zero-PII anonymized SQLite metrics store
│   ├── main.py          # FastAPI routes & static web server
│   ├── models.py        # Pydantic schemas
│   ├── privacy.py       # Automatic PII redaction utilities
│   └── wellness.py      # Grounding guidance & helpline directory
├── static/
│   ├── index.html       # Accessible bilingual UI
│   ├── styles.css       # Light, High-Contrast & Readable Mode styles
│   └── app.js           # Interactive client logic
├── tests/
│   └── test_app.py      # Unit & API integration tests
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Quick Start

1. **Install dependencies** (if not already installed):
   ```bash
   pip install -r requirements.txt
   ```

2. **(Optional) Configure Gemini API key:**
   Copy `.env.example` to `.env` and add your `GEMINI_API_KEY`.  
   *(If left empty, CyberShield Teen automatically uses its built-in Local Explainable AI mode.)*

3. **Run the web application:**
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```
   Open `http://localhost:8000` in your browser.

4. **Run automated tests:**
   ```bash
   python -m unittest discover -s tests -v
   ```
