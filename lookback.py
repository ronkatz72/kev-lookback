"""How well did EPSS flag CVEs *before* CISA added them to the KEV catalog?"""

import argparse
import csv
import gzip
import io
import json
import os
import time
import urllib.error
import urllib.request
from datetime import date, timedelta
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/develop/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000&startIndex={start}"
THRESHOLDS = [0.01, 0.05, 0.1, 0.3, 0.5, 0.7]


def fetch(url, attempts=4):
    """Return the body of url, or None if it does not exist."""
    request = urllib.request.Request(url, headers={"User-Agent": "kev-lookback"})
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            if attempt == attempts:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == attempts:
                raise
        time.sleep(6 * attempt)


def write_json(path, data):
    """Write through a temporary file, so an interrupted run leaves no partial JSON."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data), encoding="utf-8")
    os.replace(temporary, path)


def parse_epss(raw):
    """Map CVE id to score. The file may start with a '#model_version' comment."""
    text = gzip.decompress(raw).decode("utf-8")
    model = "unknown"
    lines = io.StringIO(text)
    first = lines.readline()
    if first.startswith("#"):
        model = first[1:].split(",")[0].split(":", 1)[-1]
    else:
        lines.seek(0)
    scores = {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines)}
    return model, scores


def snapshot(day, wanted, cache, get=fetch):
    """Scores of the wanted CVEs on one day, plus how many CVEs passed each threshold."""
    path = cache / f"epss-{day}.json"
    wanted = set(wanted)
    if path.exists():
        saved = json.loads(path.read_text(encoding="utf-8"))
        if saved["thresholds"] == THRESHOLDS and wanted <= set(saved["asked"]):
            return saved
        wanted |= set(saved["asked"])  # keep what another lead time asked for
    raw = get(EPSS_URL.format(day=day))
    if raw is None:
        return None
    model, scores = parse_epss(raw)
    saved = {
        "model": model,
        "thresholds": THRESHOLDS,
        "total": len(scores),
        "above": [sum(s >= t for s in scores.values()) for t in THRESHOLDS],
        "asked": sorted(wanted),
        "scores": {cve: scores[cve] for cve in wanted if cve in scores},
    }
    write_json(path, saved)
    return saved


def evaluate(entries, lead_days, cache, get=fetch):
    """Look up every KEV entry's score lead_days before it was added."""
    by_day = {}
    for cve, added in entries:
        by_day.setdefault(added - timedelta(days=lead_days), []).append(cve)

    hits = [0] * len(THRESHOLDS)
    flagged = [0.0] * len(THRESHOLDS)
    scored = unscored = skipped = 0
    for number, (day, cves) in enumerate(sorted(by_day.items()), 1):
        print(f"\r  {lead_days} days before: file {number}/{len(by_day)}", end="", flush=True)
        data = snapshot(day, cves, cache, get)
        if data is None:
            skipped += len(cves)
            continue
        for cve in cves:
            score = data["scores"].get(cve)
            if score is None:
                unscored += 1
                continue
            scored += 1
            for i, threshold in enumerate(THRESHOLDS):
                hits[i] += score >= threshold
        for i in range(len(THRESHOLDS)):
            flagged[i] += len(cves) * data["above"][i] / data["total"]
    print()

    total = scored + unscored
    if total == 0:
        raise SystemExit("No EPSS files found for the requested dates.")
    return {
        "lead_days": lead_days,
        "total": total,
        "unscored": unscored,
        "skipped": skipped,
        "rows": [
            {
                "threshold": t,
                "caught_of_scored": hits[i] / scored if scored else 0.0,
                "caught_of_all": hits[i] / total,
                "flagged": flagged[i] / total,
            }
            for i, t in enumerate(THRESHOLDS)
        ],
    }


def cvss_score(cve):
    """Base score from NVD, preferring the newest v3 and the NVD ('Primary') rating."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        found = metrics.get(key)
        if found:
            best = next((m for m in found if m.get("type") == "Primary"), found[0])
            return best["cvssData"]["baseScore"]
    return None


def load_cvss(wanted, cache, get=fetch):
    """CVSS scores from NVD, fetched again when the cache lacks a wanted CVE."""
    path = cache / "cvss.json"
    if path.exists():
        saved = json.loads(path.read_text(encoding="utf-8"))
        if set(wanted) <= set(saved):
            return saved
    scores, start = {}, 0
    while True:
        page = json.loads(get(NVD_URL.format(start=start)))
        for item in page["vulnerabilities"]:
            scores[item["cve"]["id"]] = cvss_score(item["cve"])
        start += len(page["vulnerabilities"])
        if not page["vulnerabilities"] or start >= page["totalResults"]:
            break
        time.sleep(6)
    write_json(path, scores)
    return scores


def report(results, cvss, entries):
    lines = ["# Results", "", f"KEV entries analysed: {len(entries)}", ""]
    for result in results:
        lines += [
            f"## EPSS {result['lead_days']} days before the KEV addition", "",
            f"Entries with a file: {result['total']}. No score yet on that day: "
            f"{result['unscored']}. Skipped (file missing): {result['skipped']}.", "",
            "| EPSS at least | Caught (scored only) | Caught (all) | All CVEs flagged |",
            "|---|---|---|---|",
        ]
        lines += [
            f"| {r['threshold']} | {r['caught_of_scored']:.1%} | {r['caught_of_all']:.1%} "
            f"| {r['flagged']:.1%} |"
            for r in result["rows"]
        ]
        lines.append("")
    known = [cvss[cve] for cve, _ in entries if cvss.get(cve) is not None]
    if known:
        lines += ["## CVSS of the same CVEs (today's score, not historical)", ""]
        lines += [f"- CVSS at least {t}: {sum(s >= t for s in known) / len(known):.1%}"
                  for t in (7.0, 9.0)]
        lines.append(f"- CVEs with a CVSS score: {len(known)} of {len(entries)}")
    return "\n".join(lines) + "\n"


def plot(results, path):
    figure, axis = plt.subplots(figsize=(8, 5))
    for result in results:
        x = [r["flagged"] * 100 for r in result["rows"]]
        y = [r["caught_of_all"] * 100 for r in result["rows"]]
        axis.plot(x, y, marker="o", label=f"{result['lead_days']} days before")
        for r, px, py in zip(result["rows"], x, y):
            axis.annotate(str(r["threshold"]), (px, py), textcoords="offset points",
                          xytext=(4, -10), fontsize=8)
    axis.set_xlabel("All CVEs flagged (%)")
    axis.set_ylabel("Future KEV entries caught (%)")
    axis.set_title("EPSS before KEV: coverage against workload")
    axis.grid(alpha=0.3)
    axis.legend()
    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)


def run(since, leads, cache, out, get=fetch):
    cache.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    catalog = json.loads(get(KEV_URL))
    entries = [(v["cveID"], date.fromisoformat(v["dateAdded"]))
               for v in catalog["vulnerabilities"]
               if date.fromisoformat(v["dateAdded"]) >= since]
    results = [evaluate(entries, lead, cache, get) for lead in leads]
    cvss = load_cvss([cve for cve, _ in entries], cache, get)
    (out / "results.md").write_text(report(results, cvss, entries), encoding="utf-8")
    plot(results, out / "coverage.png")
    print(f"Wrote {out / 'results.md'} and {out / 'coverage.png'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", type=date.fromisoformat, default=date(2022, 6, 1),
                        help="only KEV entries added from this date (default: %(default)s)")
    parser.add_argument("--lead", type=int, nargs="+", default=[7, 30],
                        help="days before the KEV addition (default: 7 30)")
    args = parser.parse_args()
    run(args.since, args.lead, Path("cache"), Path("out"))


if __name__ == "__main__":
    main()
