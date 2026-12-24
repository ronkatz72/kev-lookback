import gzip
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
