# BreachAlert — Week 2: Backend API

A REST API built with Flask that powers BreachAlert: it checks an
email against known breaches, analyzes password strength, and
computes a single security score — the same score shown on the
Week 1 frontend's scan card, now backed by real logic.

## Project structure

```
breachalert-backend/
├── app.py               # Routes, status codes, error handling, rate limiting
├── validators.py          # The "Gatekeeper" — all request validation lives here
├── security_utils.py       # Breach lookup, password analysis, scoring logic
├── test_app.py               # Quality gate — run before you trust any change
├── requirements.txt
├── .gitignore
└── README.md
```

## Setup

You need Python 3.9+ installed.

### 1. Open a terminal in this folder

In VS Code: **Terminal → New Terminal**.

### 2. Create a virtual environment (recommended)

```bash
python -m venv venv
```

Activate it:

- **Windows (PowerShell):** `venv\Scripts\Activate.ps1`
- **Windows (cmd):** `venv\Scripts\activate.bat`
- **Mac/Linux:** `source venv/bin/activate`

> If `python` isn't recognized on Windows, try `py` instead (e.g.
> `py -m venv venv`) — see the troubleshooting note at the bottom.

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the API

```bash
python app.py
```

You should see:

```
BreachAlert API running
→ http://localhost:5000/api/v1/health
```

Leave this terminal running. Open a **second** terminal for the
frontend's `server.py` (from Project 1) so both run at once — the
API on port 5000, the frontend on port 8000.

## Endpoints

| Method | Path | Description | Success | Errors |
|---|---|---|---|---|
| GET | `/api/v1/health` | Confirms the API is running | `200` | — |
| POST | `/api/v1/scans` | Creates a scan (breach check + optional password analysis) | `201` | `400`, `429` |
| GET | `/api/v1/scans/<id>` | Retrieves a previous scan | `200` | `404` |
| POST | `/api/v1/passwords/analyze` | Stateless password strength check | `200` | `400`, `429` |
| GET | `/api/v1/stats` | Aggregate scan statistics | `200` | — |

Every error response has the same shape:

```json
{
  "error": {
    "code": "invalid_email",
    "message": "Email format is invalid."
  }
}
```

## Try it with curl

**Health check:**
```bash
curl http://localhost:5000/api/v1/health
```

**Run a scan (clean email):**
```bash
curl -X POST http://localhost:5000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d "{\"email\": \"test@example.com\"}"
```

**Run a scan against the demo breached account:**
```bash
curl -X POST http://localhost:5000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d "{\"email\": \"demo@breachalert.app\", \"password\": \"password123\"}"
```

**Fetch a scan by id** (use the `id` from a previous response):
```bash
curl http://localhost:5000/api/v1/scans/PASTE_ID_HERE
```

**Analyze a password directly:**
```bash
curl -X POST http://localhost:5000/api/v1/passwords/analyze \
  -H "Content-Type: application/json" \
  -d "{\"password\": \"correcthorsebatterystaple\"}"
```

**Trigger a validation error on purpose:**
```bash
curl -X POST http://localhost:5000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d "{\"email\": \"not-an-email\"}"
```

## Run the tests

```bash
python -m unittest test_app.py -v
```

This is your quality gate — matches the "Code does not ship until it
passes inspection" principle from the slides. Run it before you
consider any change finished.

## Design notes

- **Passwords are never stored.** `/api/v1/scans` analyzes a password
  if you send one, includes the *analysis* in the response, and then
  discards the raw value — it's never written to `SCANS`. Check
  `app.py`'s `create_scan()` if you want to confirm this yourself.
- **The mock breach database** in `security_utils.py`
  (`MOCK_BREACH_DB`) simulates a real breach-checking API. Two demo
  accounts are pre-loaded so you can see both outcomes:
  - `demo@breachalert.app` — has breaches on file
  - `exposed@example.com` — has one breach on file
  - any other email — comes back clean
- **Rate limiting** is a simple in-memory counter (10 requests/minute
  per IP) on POST endpoints, just to demonstrate `429 Too Many
  Requests` correctly. It resets when the server restarts and won't
  work correctly if you ever run multiple server processes — fine
  for now, worth revisiting if you deploy this for real.
- **Storage is in-memory** (`SCANS = {}` in `app.py`). Restarting the
  server wipes all scans. This is intentional for Project 2 —
  Project 3 replaces this dict with a real database, and every route
  should keep working exactly the same from the frontend's
  perspective.

## Connecting this to the Week 1 frontend

In `script.js` from the frontend project, replace the `setTimeout`
simulation in the scan form handler with a real call:

```javascript
const response = await fetch('http://localhost:5000/api/v1/scans', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: value })
});

if (!response.ok) {
  const { error } = await response.json();
  // show error.message to the user
} else {
  const scan = await response.json();
  // use scan.score to update the gauge in .scan-card
}
```

CORS is already enabled in `app.py` for all origins during
development (`CORS(app, resources={r"/api/*": {"origins": "*"}})`) —
tighten this to your actual frontend URL before deploying anywhere
real.

## Troubleshooting

**`python` not recognized / opens the Microsoft Store (Windows):**
Try `py` instead of `python` for every command in this README (e.g.
`py app.py`). If that also fails, install Python from
[python.org](https://python.org) and make sure to check **"Add
python.exe to PATH"** during installation, then restart your
terminal.

**`ModuleNotFoundError: No module named 'flask'`:**
Your virtual environment probably isn't activated, or you skipped
step 3. Activate the venv, then re-run `pip install -r
requirements.txt`.

**Frontend can't reach the API / CORS error in browser console:**
Make sure `app.py` is actually running (check the terminal) and that
you're calling `http://localhost:5000/...`, not port 8000 (that's the
frontend's own server).
