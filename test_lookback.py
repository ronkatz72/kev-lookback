import gzip
import json
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

import lookback


def epss_file(scores, model="test"):
    text = f"#model_version:{model},score_date:2024-01-01\ncve,epss,percentile\n"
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

    def test_the_numbers_are_kept_for_each_model_version(self):
        def get(url):
            if url.endswith("2024-01-01.csv.gz"):
                return epss_file({"CVE-1": 0.8, "CVE-X": 0.001}, "v1")
            return epss_file({"CVE-2": 0.002, "CVE-Y": 0.9, "CVE-Z": 0.9, "CVE-W": 0.0001}, "v2")

        entries = [("CVE-1", date(2024, 1, 31)), ("CVE-2", date(2024, 3, 1))]
        with tempfile.TemporaryDirectory() as folder:
            result = lookback.evaluate(entries, 30, Path(folder), get)

        self.assertEqual(["v1", "v2"], list(result["models"]))
        first, second = result["models"]["v1"], result["models"]["v2"]
        self.assertEqual((1, 1), (first["scored"], second["scored"]))
        by_threshold = {r["threshold"]: r for r in second["rows"]}
        self.assertEqual(1.0, by_threshold[0.002]["caught_of_scored"])
        self.assertEqual(0.0, by_threshold[0.005]["caught_of_scored"])
        self.assertEqual(0.5, by_threshold[0.7]["flagged"])  # 2 of the 4 CVEs of that day
        self.assertEqual(0.5, {r["threshold"]: r for r in first["rows"]}[0.7]["flagged"])
        # The totals are still all entries together.
        self.assertEqual(2, result["total"])

    def test_a_cache_made_with_other_thresholds_is_read_again(self):
        asked = []

        def get(url):
            asked.append(url)
            return epss_file({"CVE-1": 0.8})

        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder)
            lookback.write_json(cache / "epss-2024-01-01.json", {
                "model": "old", "thresholds": [0.01], "total": 1, "above": [1],
                "asked": ["CVE-1"], "scores": {"CVE-1": 0.8}})
            data = lookback.snapshot(date(2024, 1, 1), ["CVE-1"], cache, get)

        self.assertEqual(1, len(asked))
        self.assertEqual(lookback.THRESHOLDS, data["thresholds"])
        self.assertEqual("test", data["model"])

    def test_the_chart_thresholds_are_some_of_the_thresholds(self):
        self.assertEqual(sorted(lookback.THRESHOLDS), lookback.THRESHOLDS)
        self.assertTrue(set(lookback.CHART_THRESHOLDS) <= set(lookback.THRESHOLDS))
        self.assertEqual(lookback.CHART_THRESHOLDS, lookback.chart_columns(lookback.THRESHOLDS))

    def test_age_groups_split_exactly_at_the_edges_of_each_bucket(self):
        added = date(2024, 6, 1)
        ages = {"CVE-0": 0, "CVE-7": 7, "CVE-8": 8, "CVE-30": 30, "CVE-31": 31,
                "CVE-365": 365, "CVE-366": 366, "CVE-1095": 1095, "CVE-1096": 1096,
                "CVE-BEFORE": -5}
        nvd = {cve: {"published": (added - timedelta(days=age)).isoformat()}
               for cve, age in ages.items()}
        entries = [(cve, added) for cve in ages] + [("CVE-NO-DATE", added)]

        groups, unknown = lookback.age_groups(entries, nvd)

        self.assertEqual({
            "up to 7 days": {"CVE-0", "CVE-7", "CVE-BEFORE"},
            "8 to 30 days": {"CVE-8", "CVE-30"},
            "31 days to 1 year": {"CVE-31", "CVE-365"},
            "1 to 3 years": {"CVE-366", "CVE-1095"},
            "over 3 years": {"CVE-1096"},
        }, groups)
        self.assertEqual(1, unknown)

    def test_the_share_added_within_a_month_counts_the_two_youngest_groups(self):
        groups = {"up to 7 days": {"A", "B"}, "8 to 30 days": {"C"},
                  "31 days to 1 year": {"D", "E", "F"}, "1 to 3 years": set(),
                  "over 3 years": {"G", "H", "I", "J"}}

        self.assertEqual(0.3, lookback.share_within_a_month(groups))
        self.assertEqual(0.0, lookback.share_within_a_month({name: set() for name in groups}))

    def test_the_age_table_gives_each_age_its_own_catch_rate(self):
        added = date(2024, 6, 1)
        ages = {"CVE-A": 3, "CVE-B": 5, "CVE-C": 2000}
        nvd = {cve: {"published": (added - timedelta(days=age)).isoformat()}
               for cve, age in ages.items()}
        entries = [(cve, added) for cve in ages] + [("CVE-NO-DATE", added)]
        result = {"scores": {"CVE-A": 0.5, "CVE-B": 0.02}}

        lines = lookback.age_table(result, nvd, entries)

        # 0.02 is caught at 0.01 but not at 0.1, so the two columns differ.
        self.assertIn("| up to 7 days | 2 | 66.7% | 2 | 100.0% | 50.0% |", lines)
        self.assertIn("| over 3 years | 1 | 33.3% | 0 | - | - |", lines)
        self.assertIn("Entries with no publication date, left out: 1.", lines)

    def test_the_chance_line_catches_as_much_as_it_flags(self):
        figure, axis = lookback.plt.subplots()
        lookback.draw_chance_line(axis)
        line = axis.lines[0]
        self.assertEqual([[0, 0], [100, 100]], line.get_xydata().tolist())
        self.assertEqual("Flagging at random", line.get_label())
        lookback.plt.close(figure)

    def test_run_writes_the_report_and_every_chart(self):
        added = [("CVE-1", date(2024, 1, 10)), ("CVE-2", date(2024, 1, 20)),
                 ("CVE-3", date(2024, 3, 10)), ("CVE-4", date(2024, 3, 20)),
                 ("CVE-5", date(2024, 3, 25))]
        catalog = {"vulnerabilities": [
            {"cveID": cve, "dateAdded": day.isoformat(),
             **({"knownRansomwareCampaignUse": "Known"} if cve == "CVE-1" else {})}
            for cve, day in added]}
        nvd = {"totalResults": 5, "vulnerabilities": [
            {"cve": {"id": cve, "published": "2023-01-01T00:00:00",
                     "metrics": {"cvssMetricV31": [
                         {"type": "Primary", "cvssData": {"baseScore": 9.8 if n % 2 else 5.0}}]}}}
            for n, (cve, _) in enumerate(added, 1)]}

        def get(url):
            if url == lookback.KEV_URL:
                return json.dumps(catalog).encode()
            if "hasKev" in url:
                return json.dumps(nvd).encode()
            if "noRejected" in url:
                return json.dumps({"totalResults": 25 if "cvssV3Severity" in url else 100}).encode()
            model = "v2" if url < lookback.EPSS_URL.format(day="2024-02-01") else "v3"
            return epss_file({cve: 0.2 * n for n, (cve, _) in enumerate(added, 1)}
                             | {"OTHER-%d" % n: 0.0001 for n in range(20)}, model)

        with tempfile.TemporaryDirectory() as folder, mock.patch("lookback.time.sleep"), \
                mock.patch("lookback.draw_chance_line", wraps=lookback.draw_chance_line) as chance:
            out = Path(folder) / "out"
            lookback.run(date(2022, 6, 1), [7, 30], Path(folder) / "cache", out, get)
            written = sorted(p.name for p in out.iterdir())
            results = (out / "results.md").read_text(encoding="utf-8")

        self.assertEqual(["age.png", "age_share.png", "coverage.png", "lead_times.png",
                          "models.png", "results.md", "severity.png"], written)
        self.assertIn("Age of the CVE on the day it was added", results)
        self.assertEqual(3, chance.call_count, "each of the three curve charts has the line")
        self.assertIn("By EPSS model version", results)
        self.assertIn("| v2 |", results)
        self.assertIn("| v3 |", results)


if __name__ == "__main__":
    unittest.main()
