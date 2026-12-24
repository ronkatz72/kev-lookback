import gzip
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import lookback


def epss_file(scores):
    text = "#model_version:test,score_date:2024-01-01\ncve,epss,percentile\n"
    text += "".join(f"{cve},{score},0.5\n" for cve, score in scores.items())
    return gzip.compress(text.encode())


class LookbackTest(unittest.TestCase):
    def test_parse_skips_the_comment_line(self):
        model, scores = lookback.parse_epss(epss_file({"CVE-1": 0.2}))
        self.assertEqual(("test", {"CVE-1": 0.2}), (model, scores))

    def test_evaluate_uses_the_earlier_day_and_counts_unscored(self):
        asked = []

        def get(url):
            asked.append(url)
            return epss_file({"CVE-1": 0.8, "CVE-9": 0.001})

        entries = [("CVE-1", date(2024, 1, 31)), ("CVE-2", date(2024, 1, 31))]
        with tempfile.TemporaryDirectory() as folder:
            result = lookback.evaluate(entries, 30, Path(folder), get)
            lookback.evaluate(entries, 30, Path(folder), get)  # cached

        self.assertEqual([lookback.EPSS_URL.format(day="2024-01-01")], asked)
        self.assertEqual(1, result["unscored"])
        top = result["rows"][-1]
        self.assertEqual((1.0, 0.5, 0.5),
                         (top["caught_of_scored"], top["caught_of_all"], top["flagged"]))

    def test_cvss_prefers_primary(self):
        cve = {"metrics": {"cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 5.0}},
            {"type": "Primary", "cvssData": {"baseScore": 9.8}},
        ]}}
        self.assertEqual(9.8, lookback.cvss_score(cve))
        self.assertIsNone(lookback.cvss_score({}))

    def test_cvss_is_fetched_again_only_for_new_cves(self):
        known, calls = ["CVE-1"], []

        def get(url):
            calls.append(url)
            items = [{"cve": {"id": cve}} for cve in known]
            return json.dumps({"totalResults": len(items), "vulnerabilities": items}).encode()

        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder)
            lookback.load_nvd(["CVE-1"], cache, get)
            lookback.load_nvd(["CVE-1"], cache, get)
            self.assertEqual(1, len(calls))
            known.append("CVE-2")
            self.assertIn("CVE-2", lookback.load_nvd(["CVE-1", "CVE-2"], cache, get))
            self.assertEqual(2, len(calls))

    def test_interrupted_write_keeps_the_old_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "data.json"
            lookback.write_json(path, {"old": 1})
            with mock.patch("lookback.os.replace", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    lookback.write_json(path, {"new": 2})
            self.assertEqual({"old": 1}, json.loads(path.read_text(encoding="utf-8")))

    def test_unscored_entries_are_split_by_publication_date(self):
        added = date(2024, 1, 31)
        nvd = {"CVE-1": {"published": "2024-01-30"}, "CVE-2": {"published": "2023-05-01"}}
        entries = [("CVE-1", added), ("CVE-2", added), ("CVE-3", added)]
        self.assertEqual({"not_published": 1, "published": 1, "unknown": 1},
                         lookback.explain_unscored(entries, 7, nvd))

    def test_breakdown_splits_by_cvss_and_ransomware(self):
        entries = [("CVE-1", date(2024, 1, 31)), ("CVE-2", date(2024, 1, 31)),
                   ("CVE-3", date(2024, 1, 31))]
        nvd = {"CVE-1": {"cvss": 9.8}, "CVE-2": {"cvss": 5.0}}
        groups = lookback.severity_groups(entries, nvd, {"CVE-2"})
        self.assertEqual({"CVE-1"}, groups["CVSS 9.0 or higher"])
        self.assertEqual({"CVE-2"}, groups["CVSS below 9.0"])
        self.assertEqual({"CVE-2"}, groups["Used by ransomware"])

        scored, caught = lookback.breakdown({"scores": {"CVE-1": 0.8}},
                                            groups["CVSS 9.0 or higher"])
        self.assertEqual((1, 1.0), (scored, caught[-1]))
        self.assertIsNone(lookback.breakdown({"scores": {}}, groups["CVSS below 9.0"])[1][0])

    def test_cvss_base_rates_counts_both_ways(self):
        counts = {"CRITICAL": 10, "HIGH": 30, "MEDIUM": 50, "LOW": 10}

        def get(url):
            name = url.partition("cvssV3Severity=")[2]
            return json.dumps({"totalResults": counts.get(name, 200)}).encode()

        with tempfile.TemporaryDirectory() as folder, mock.patch("lookback.time.sleep"):
            rates = lookback.cvss_base_rates(Path(folder), get)
        self.assertEqual({(9.0, "all CVEs"): 0.05, (9.0, "rated CVEs"): 0.1,
                          (7.0, "all CVEs"): 0.2, (7.0, "rated CVEs"): 0.4}, rates)

    def test_epss_is_interpolated_only_inside_the_measured_range(self):
        rows = [{"flagged": 0.1, "caught_of_scored": 0.4},
                {"flagged": 0.3, "caught_of_scored": 0.6}]
        self.assertAlmostEqual(0.5, lookback.epss_at_workload(rows, 0.2))
        self.assertIsNone(lookback.epss_at_workload(rows, 0.5))

    def test_lead_times_compare_only_shared_entries(self):
        results = [{"scores": {"CVE-1": 0.2, "CVE-2": 0.3}}, {"scores": {"CVE-2": 0.1}}]
        self.assertEqual({"CVE-2"}, lookback.common_scored(results))

    def test_intervals(self):
        low, high = lookback.wilson(0.5, 100)
        self.assertAlmostEqual(0.404, low, places=3)
        self.assertAlmostEqual(0.596, high, places=3)
        gap, low, high = lookback.difference(0.259, 108, 0.324, 558)
        self.assertLess(low, 0)
        self.assertGreater(high, 0)


if __name__ == "__main__":
    unittest.main()
