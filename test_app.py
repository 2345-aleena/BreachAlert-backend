"""
test_app.py
=================================================
A minimal quality gate for the API — run before you consider any
endpoint "done". Uses Flask's built-in test client, so no extra
dependencies beyond what's already in requirements.txt.

Run:
    python -m unittest test_app.py -v
"""

import unittest

from app import SCANS, _request_log, app


class BreachAlertAPITests(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()
        SCANS.clear()          # keep scan data isolated between tests
        _request_log.clear()   # keep rate-limit state isolated between tests

    # -----------------------------------------------------------
    # Health check
    # -----------------------------------------------------------
    def test_health_check_returns_200(self):
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")

    # -----------------------------------------------------------
    # POST /api/v1/scans
    # -----------------------------------------------------------
    def test_create_scan_with_valid_email_returns_201(self):
        response = self.client.post("/api/v1/scans", json={"email": "test@example.com"})
        self.assertEqual(response.status_code, 201)
        body = response.get_json()
        self.assertIn("id", body)
        self.assertIn("score", body)
        self.assertIn("Location", response.headers)

    def test_create_scan_missing_email_returns_400(self):
        response = self.client.post("/api/v1/scans", json={})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"]["code"], "invalid_request")

    def test_create_scan_invalid_email_format_returns_400(self):
        response = self.client.post("/api/v1/scans", json={"email": "not-an-email"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"]["code"], "invalid_email")

    def test_create_scan_with_known_breach_flags_it(self):
        response = self.client.post("/api/v1/scans", json={"email": "demo@breachalert.app"})
        body = response.get_json()
        self.assertTrue(body["breach"]["breach_found"])
        self.assertGreater(body["breach"]["breach_count"], 0)

    def test_create_scan_with_password_includes_analysis(self):
        response = self.client.post(
            "/api/v1/scans",
            json={"email": "test@example.com", "password": "Str0ng!Passw0rd"},
        )
        body = response.get_json()
        self.assertIsNotNone(body["password_analysis"])
        self.assertIn("score", body["password_analysis"])

    def test_create_scan_does_not_store_raw_password(self):
        response = self.client.post(
            "/api/v1/scans",
            json={"email": "test@example.com", "password": "hunter2"},
        )
        body = response.get_json()
        self.assertNotIn("password", body)

    # -----------------------------------------------------------
    # GET /api/v1/scans/<id>
    # -----------------------------------------------------------
    def test_get_existing_scan_returns_200(self):
        create_response = self.client.post("/api/v1/scans", json={"email": "test@example.com"})
        scan_id = create_response.get_json()["id"]

        response = self.client.get(f"/api/v1/scans/{scan_id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["id"], scan_id)

    def test_get_nonexistent_scan_returns_404(self):
        response = self.client.get("/api/v1/scans/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json()["error"]["code"], "scan_not_found")

    # -----------------------------------------------------------
    # POST /api/v1/passwords/analyze
    # -----------------------------------------------------------
    def test_analyze_weak_password(self):
        response = self.client.post("/api/v1/passwords/analyze", json={"password": "123456"})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertIn("common_password", body["flags"])
        self.assertEqual(body["strength_label"], "very_weak")

    def test_analyze_strong_password(self):
        response = self.client.post(
            "/api/v1/passwords/analyze",
            json={"password": "Tr0ub4dor&3xamplePhrase!"},
        )
        body = response.get_json()
        self.assertGreaterEqual(body["score"], 70)

    def test_analyze_missing_password_returns_400(self):
        response = self.client.post("/api/v1/passwords/analyze", json={})
        self.assertEqual(response.status_code, 400)

    # -----------------------------------------------------------
    # GET /api/v1/stats
    # -----------------------------------------------------------
    def test_stats_reflect_created_scans(self):
        self.client.post("/api/v1/scans", json={"email": "a@example.com"})
        self.client.post("/api/v1/scans", json={"email": "demo@breachalert.app"})

        response = self.client.get("/api/v1/stats")
        body = response.get_json()
        self.assertEqual(body["total_scans"], 2)
        self.assertEqual(body["breaches_found"], 1)

    # -----------------------------------------------------------
    # Unknown routes / methods
    # -----------------------------------------------------------
    def test_unknown_route_returns_404_with_structured_error(self):
        response = self.client.get("/api/v1/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertIn("error", response.get_json())

    def test_wrong_method_returns_405(self):
        response = self.client.delete("/api/v1/health")
        self.assertEqual(response.status_code, 405)


if __name__ == "__main__":
    unittest.main()
