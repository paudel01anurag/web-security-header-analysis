"""Tests for the composite scorer. Run with: python -m unittest discover -s tests"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "core"))

import multi_vector_scorer as scorer  # noqa: E402


def ssl_row(weaknesses=(), **cert):
    return {"certificate": json.dumps(cert), "weaknesses": json.dumps(list(weaknesses)), "error": None}


class ScoreSslTests(unittest.TestCase):
    def test_clean_site_scores_zero(self):
        self.assertEqual(scorer.score_ssl(ssl_row(days_until_expiry=60)), 0)

    def test_each_certificate_failure_is_penalised(self):
        for reason in ("hostname mismatch", "untrusted issuer", "ee certificate key too weak"):
            with self.subTest(reason):
                row = ssl_row([f"Strict verification failed: {reason}"])
                self.assertEqual(scorer.score_ssl(row), 25)

    def test_verification_failure_adds_to_expiry_and_self_signed(self):
        expired = ssl_row(["Strict verification failed: expired"], is_expired=True)
        self_signed = ssl_row(["Strict verification failed: self-signed"], is_self_signed=True)
        self.assertEqual(scorer.score_ssl(expired), 85)
        self.assertEqual(scorer.score_ssl(self_signed), 65)

    def test_dropped_connection_is_not_a_certificate_failure(self):
        row = ssl_row(["Strict verification failed: handshake failed: timed out"])
        self.assertEqual(scorer.score_ssl(row), 0)

    def test_old_tls_versions_are_penalised_and_capped(self):
        old = [f"Weak TLS version still enabled: TLSv1.{n}" for n in (0, 1)]
        self.assertEqual(scorer.score_ssl(ssl_row(old[:1])), 15)
        self.assertEqual(scorer.score_ssl(ssl_row(old)), 30)
        self.assertEqual(scorer.score_ssl(ssl_row(old + ["Negotiated weak TLS version: TLSv1.0"])), 30)


class TierTests(unittest.TestCase):
    def test_tier_boundaries(self):
        cases = [(19.99, "Elite"), (20, "Proactive"), (40, "Basic"), (60, "At Risk"), (80, "Critical")]
        for score, tier in cases:
            self.assertEqual(scorer.assign_tier(score), tier)


class ScoreDatabaseTests(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = sqlite3.connect(self.path)
        conn.execute("CREATE TABLE scan_progress (domain, rank, status)")
        for table in ("headers", "dns", "ssl", "attack_surface", "dependencies"):
            conn.execute(f"CREATE TABLE {table}_scans (domain, error)")
        rows = [("up.example", 1, None), ("down.example", 2, "TimeoutError: ")]
        for domain, rank, error in rows:
            conn.execute("INSERT INTO scan_progress VALUES (?, ?, 'completed')", (domain, rank))
            for table in ("headers", "dns", "ssl", "attack_surface", "dependencies"):
                conn.execute(f"INSERT INTO {table}_scans VALUES (?, ?)", (domain, error))
        conn.commit()
        conn.close()

    def tearDown(self):
        os.remove(self.path)

    def test_unreachable_domain_is_not_assessed_or_counted(self):
        df = scorer.score_database(self.path).set_index("domain")
        self.assertEqual(df.loc["down.example", "tier"], "Not assessed")
        self.assertTrue(df.loc["down.example"].filter(like="score_").isna().all())
        self.assertNotEqual(df.loc["up.example", "tier"], "Not assessed")

        summary = scorer.summarize(df.reset_index())
        self.assertEqual((summary["n_domains"], summary["n_assessed"], summary["n_not_assessed"]), (2, 1, 1))
        self.assertEqual(summary["composite_risk"]["mean"], df.loc["up.example", "composite_risk"])
        self.assertNotIn("Not assessed", summary["tier_distribution"])

    def test_published_scores_do_not_identify_sites(self):
        public = scorer.anonymise(scorer.score_database(self.path))
        self.assertEqual(len(public), 2)
        self.assertNotIn("domain", public.columns)
        self.assertNotIn("rank", public.columns)


if __name__ == "__main__":
    unittest.main()
