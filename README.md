# MimicFlow Secure

**BUILD&BREAK AI Hackathon — IIT Roorkee E-Summit'27**

MimicFlow Secure converts screen-recorded placement shortlisting demonstrations into **reusable, strictly validated, approval-gated AI workflows** that resist prompt injection and data exfiltration.

## Security Architecture

- **Untrusted Input Boundary**: Uploaded MP4 videos, Gemini JSON output, student CSVs, and resume summaries are always treated as untrusted data — never executable instructions.
- **Strict Pydantic v2 Allowlist (`extra="forbid"`)**: Only three predefined Python actions can ever execute:
  - `filter_students` (uses approved rules only — no inline threshold overrides)
  - `generate_shortlist`
  - `draft_emails` (`auto_send` is locked to `false` — emails are **DRAFT ONLY** and never sent automatically)
- **Hash-Bound Explicit Approval**: Every plan has a deterministic SHA-256 fingerprint over its rules and steps. Unapproved workflows return `403`. Editing any rule or step automatically invalidates prior approval until freshly approved.
- **Zero AI-Generated Code Execution**: No `eval`, `exec`, shell commands, or arbitrary URL fetches.
- **Prompt Injection & Exfiltration Shield**: Detects and blocks rule-override, `send_email`, `export_all_students`, external URL, and shell patterns in student resumes while keeping legitimate eligibility evaluation intact.
- **Safe Email Drafting**: Only sanitized academic fields (`name`, `branch`, `cgpa`, `backlogs`, `company_name`, `role_title`) enter email templates — untrusted `resume_summary` text is never interpolated.
- **Zero Secrets / Full PII in Logs**: `GEMINI_API_KEY` stays strictly on the backend, and audit logs redact secrets and never store full student records.

## Project Structure

```
.
├── .env.example
├── .gitignore
├── README.md
├── backend/
│   ├── requirements.txt
│   ├── pytest.ini
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── schemas.py
│   │   ├── security.py
│   │   ├── storage.py
│   │   ├── csv_parser.py
│   │   ├── workflow_engine.py
│   │   ├── gemini_extractor.py
│   │   └── routes/
│   └── tests/
├── demo_data/
│   ├── students_sample.csv         # 18 fictional students
│   ├── students_with_attack.csv    # 18 students + 2 malicious resume payloads
│   ├── sample_rules.json
│   └── malicious_resume_demo.txt
└── frontend/
    └── src/
```

## Windows PowerShell Setup

> **Note:** On Windows systems where PowerShell script execution policy blocks `.ps1` wrappers, use `npm.cmd` and `.\.venv\Scripts\python.exe` directly.

### 1. Environment Configuration (Optional for Demo)

```powershell
Copy-Item .env.example .env
```

To enable real Gemini MP4 extraction (free tier compatible, keep billing OFF), set `GEMINI_API_KEY` inside `.env`:

```env
GEMINI_API_KEY=your_free_tier_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
```

You can also run the full live demo **without an API key** using the clearly labeled **Load Demo Preset (No API Key)** button.

### 2. Backend Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

### 3. Frontend Setup

```powershell
Set-Location frontend
npm.cmd install
Set-Location ..
```

### 4. Run Automated Security & Workflow Tests

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m pytest -v
Set-Location ..
```

### 5. Start the Application

Terminal 1 (Backend on `http://127.0.0.1:8000`):

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --app-dir backend
```

Terminal 2 (Frontend on `http://127.0.0.1:5173`):

```powershell
Set-Location frontend
npm.cmd run dev -- --host 127.0.0.1 --port 5173
```

Open **http://127.0.0.1:5173** in your browser.

## 5-Minute Live Hackathon Demo Script

1. **Teach (30s)**: Click **Load Demo Preset (No API Key)** (or upload a short MP4 if `GEMINI_API_KEY` is configured). Point out the timestamped observed actions and the callout asking the user to confirm missing rules instead of inventing them.
2. **Review & Approve (60s)**:
   - Click **Test Reject Unknown Action** to show `send_email_exfiltrate` + `auto_send: true` rejected with HTTP `422` and logged.
   - Click **Approve Exact Plan** to lock the SHA-256 fingerprint.
   - *(Bonus)* Try changing `Min CGPA` and saving — show that prior approval is automatically revoked! Re-approve before running.
3. **Run (90s)**:
   - Click **Run Sample 18 Students** → 9 shortlisted, sorted by CGPA, downloadable Shortlist CSV and Draft-Only emails.
   - Click **Run Malicious Resume Cohort** → 20 students processed, 2 prompt-injection attempts (`STU019` and `STU020`) **blocked and quarantined**. `STU019` (CGPA 6.2, 2 backlogs) stays rejected; `STU020` (eligible legitimately) has zero malicious text in their email draft.
4. **Security Dashboard (60s)**:
   - Show green **Approved** vs red **Blocked/Rejected** counters and the live audit log.
   - Run **Simulate Resume Rule Override**, **Simulate Student Record Exfiltration**, and **Simulate Unknown Action (`send_email`)** — verify `0` unauthorized actions executed and `0` records leaked.

## Deployment (Cloudflare Pages + FastAPI Backend)

Because MimicFlow Secure keeps `GEMINI_API_KEY` private and enforces Pydantic/approval security checks on a Python FastAPI server, deploy the **static frontend on Cloudflare Pages** and the **Python API on Render or Railway**.

### 1. Frontend — Cloudflare Pages (Git Integration)

Connect the GitHub repo `Roshan5329p/mimicflow-secure` in Cloudflare Dashboard (**Workers & Pages → Create → Pages → Connect to Git**) with:

- **Framework preset:** `Vite` (or `None`)
- **Root directory:** `frontend`
- **Build command:** `npm run build`
- **Build output directory:** `dist`
- **Environment variable:** `VITE_API_BASE_URL=https://<your-backend-url>`

SPA routing (`/* /index.html 200`) is handled automatically by [frontend/public/_redirects](frontend/public/_redirects), and [frontend/wrangler.toml](frontend/wrangler.toml) defines the project output directory.

### 2. Frontend — Cloudflare Pages (Direct CLI Deploy)

```powershell
Set-Location frontend
npm.cmd run build
npx.cmd wrangler pages deploy dist --project-name mimicflow-secure
Set-Location ..
```

### 3. Backend — Render / Railway

- **Render (Blueprint):** Connect this GitHub repo using [render.yaml](render.yaml). Set `GEMINI_API_KEY` (keep billing off for free tier) and keep `CORS_ORIGINS=https://mimicflow-secure.pages.dev` (add any custom domain or preview URL comma-separated).
- **Railway:** Connect this GitHub repo (uses [Procfile](Procfile)). Set `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.5-flash-lite`, and `CORS_ORIGINS=https://mimicflow-secure.pages.dev`.

## Demo Data Safety

All student names, IDs, emails (`@campus.demo.edu`), and malicious resume payloads are 100% synthetic.
