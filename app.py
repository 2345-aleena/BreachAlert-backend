"""
app.py
=================================================
BreachAlert API — Project 2: Backend API Development

A small, stateless-per-request REST API that powers the BreachAlert
frontend. Storage is in-memory for now (a plain dict) — Project 3
swaps this for a real database without changing any route contracts.

Run:
    python app.py
Then the API is live at:
    http://localhost:5000
"""

import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone

from flask import Flask, jsonify, request
from flask_cors import CORS

from validators import (
    require_json_fields,
    validate_email,
    validate_password_field,
    validate_password_required,
)
from security_utils import analyze_password, calculate_security_score, check_breach

app = Flask(__name__)

# Allow the frontend (served separately, e.g. http://localhost:8000)
# to call this API from the browser. In production, replace "*" with
# your actual frontend origin.
CORS(app, resources={r"/api/*": {"origins": "*"}})


# ---------------------------------------------------------------
# In-memory storage
#
# SCANS: scan_id -> scan record. Resets every time the server
# restarts. This is intentional for Project 2 — Project 3 replaces
# this dict with real persistence (see README).
# ---------------------------------------------------------------
SCANS = {}

# ---------------------------------------------------------------
# Minimal in-memory rate limiter: N requests per IP per window.
# Not production-grade (won't survive multiple server processes or
# a restart), but it's enough to demonstrate 429 Too Many Requests
# correctly, which is part of the brief.
# ---------------------------------------------------------------
RATE_LIMIT_MAX_REQUESTS = 10
RATE_LIMIT_WINDOW_SECONDS = 60
_request_log = defaultdict(deque)


def is_rate_limited(client_ip):
    now = time.time()
    log = _request_log[client_ip]

    while log and now - log[0] > RATE_LIMIT_WINDOW_SECONDS:
        log.popleft()

    if len(log) >= RATE_LIMIT_MAX_REQUESTS:
        return True

    log.append(now)
    return False


def error_response(status_code, error_code, message):
    """Consistent error shape across every endpoint."""
    response = jsonify({
        "error": {
            "code": error_code,
            "message": message,
        }
    })
    response.status_code = status_code
    return response


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------
# Rate limit gate — applied to the two POST endpoints that do
# actual work. Runs before route logic via before_request.
# ---------------------------------------------------------------
@app.before_request
def enforce_rate_limit():
    if request.method != "POST":
        return None

    client_ip = request.remote_addr or "unknown"
    if is_rate_limited(client_ip):
        response = error_response(
            429,
            "rate_limited",
            f"Too many requests. Limit is {RATE_LIMIT_MAX_REQUESTS} per {RATE_LIMIT_WINDOW_SECONDS} seconds.",
        )
        response.headers["Retry-After"] = str(RATE_LIMIT_WINDOW_SECONDS)
        return response

    return None


# =================================================================
# GET /api/v1/health
# Safe, idempotent. Confirms the API is up.
# =================================================================
@app.route("/api/v1/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "ok",
        "service": "BreachAlert API",
        "version": "1.0.0",
        "time": utc_now_iso(),
    }), 200


# =================================================================
# POST /api/v1/scans
# Creates a new scan: checks breach exposure and, optionally,
# password strength, then computes a single security score.
# =================================================================
@app.route("/api/v1/scans", methods=["POST"])
def create_scan():
    payload = request.get_json(silent=True)

    is_valid, error = require_json_fields(payload, required_fields=["email"])
    if not is_valid:
        return error_response(400, "invalid_request", error)

    email = payload.get("email")
    password = payload.get("password")  # optional

    is_valid, error = validate_email(email)
    if not is_valid:
        return error_response(400, "invalid_email", error)

    is_valid, error = validate_password_field(password)
    if not is_valid:
        return error_response(400, "invalid_password", error)

    breach_result = check_breach(email)
    password_analysis = analyze_password(password) if password else None
    score = calculate_security_score(breach_result, password_analysis)

    scan_id = str(uuid.uuid4())
    scan_record = {
        "id": scan_id,
        "score": score,
        "breach": breach_result,
        "password_analysis": password_analysis,
        "created_at": utc_now_iso(),
    }

    # Password is analyzed but deliberately never stored — matches
    # the frontend's promise that passwords never leave the device
    # in a form that could be persisted.
    SCANS[scan_id] = scan_record

    response = jsonify(scan_record)
    response.status_code = 201
    response.headers["Location"] = f"/api/v1/scans/{scan_id}"
    return response


# =================================================================
# GET /api/v1/scans/<scan_id>
# Retrieves a previously created scan result.
# =================================================================
@app.route("/api/v1/scans/<scan_id>", methods=["GET"])
def get_scan(scan_id):
    scan_record = SCANS.get(scan_id)

    if scan_record is None:
        return error_response(404, "scan_not_found", f"No scan found with id '{scan_id}'.")

    return jsonify(scan_record), 200


# =================================================================
# POST /api/v1/passwords/analyze
# Stateless password strength check — nothing is stored, ever.
# Exists as its own endpoint so the frontend can offer live
# strength feedback without creating a full scan record.
# =================================================================
@app.route("/api/v1/passwords/analyze", methods=["POST"])
def analyze_password_endpoint():
    payload = request.get_json(silent=True)

    is_valid, error = require_json_fields(payload, required_fields=["password"])
    if not is_valid:
        return error_response(400, "invalid_request", error)

    password = payload.get("password")

    is_valid, error = validate_password_required(password)
    if not is_valid:
        return error_response(400, "invalid_password", error)

    result = analyze_password(password)
    return jsonify(result), 200


# =================================================================
# GET /api/v1/stats
# Aggregate, non-identifying numbers — feeds the frontend's stats
# strip with real data instead of the Week 1 placeholder copy.
# =================================================================
@app.route("/api/v1/stats", methods=["GET"])
def get_stats():
    total_scans = len(SCANS)
    breaches_found = sum(1 for s in SCANS.values() if s["breach"]["breach_found"])
    scores = [s["score"] for s in SCANS.values()]
    average_score = round(sum(scores) / len(scores), 1) if scores else None

    return jsonify({
        "total_scans": total_scans,
        "breaches_found": breaches_found,
        "average_score": average_score,
    }), 200


# =================================================================
# Error handlers — cover cases that never reach a route handler
# (unknown paths, wrong HTTP method) plus a safety net for anything
# unexpected, so the client never sees a raw stack trace.
# =================================================================
@app.errorhandler(404)
def handle_404(e):
    return error_response(404, "not_found", "This endpoint doesn't exist.")


@app.errorhandler(405)
def handle_405(e):
    return error_response(405, "method_not_allowed", "This HTTP method isn't supported on this endpoint.")


@app.errorhandler(500)
def handle_500(e):
    return error_response(500, "internal_error", "Something went wrong on our end. Please try again.")


if __name__ == "__main__":
    print("=" * 55)
    print("  BreachAlert API running")
    print("  → http://localhost:5000/api/v1/health")
    print("  → Press Ctrl+C to stop")
    print("=" * 55)
    app.run(host="0.0.0.0", port=5000, debug=True)
