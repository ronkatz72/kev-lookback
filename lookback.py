"""How well did EPSS flag CVEs *before* CISA added them to the KEV catalog?"""

import argparse
import csv
import gzip
import io
import json
import math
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
NVD_COUNT_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&resultsPerPage=1"
CVSS_LEVELS = {9.0: ("CRITICAL",), 7.0: ("CRITICAL", "HIGH")}
# The low thresholds are there to compare with CVSS >= 7.0, which flags up to 55% of the
# CVEs that have a CVSS score. EPSS at 0.01 flags about 30%, so without them the curve stops
# before the workload CVSS is measured at. The bar charts show the higher ones only.
THRESHOLDS = [0.0005, 0.001, 0.002, 0.005, 0.01, 0.05, 0.1, 0.3, 0.5, 0.7]
CHART_THRESHOLDS = [0.01, 0.05, 0.1, 0.3, 0.5, 0.7]
# A model with fewer scored entries than this gets a row in the table but no curve.
MIN_MODEL_ENTRIES = 30
# How old the CVE was on the day it was added to KEV. A limit of None has no upper bound.
AGE_BUCKETS = [("up to 7 days", 7), ("8 to 30 days", 30), ("31 days to 1 year", 365),
               ("1 to 3 years", 3 * 365), ("over 3 years", None)]
AGE_THRESHOLDS = (0.01, 0.1)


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


def rows_of(hits, flagged, scored, total):
    """Per threshold: share of KEV entries caught, and share of all CVEs flagged."""
    return [
        {
            "threshold": t,
            "caught_of_scored": hits[i] / scored if scored else 0.0,
            "caught_of_all": hits[i] / total if total else 0.0,
            "flagged": flagged[i] / total if total else 0.0,
        }
        for i, t in enumerate(THRESHOLDS)
    ]


def evaluate(entries, lead_days, cache, get=fetch):
    """Look up every KEV entry's score lead_days before it was added."""
    cves_added = dict(entries)
    by_day = {}
    for cve, added in entries:
        by_day.setdefault(added - timedelta(days=lead_days), []).append(cve)

    hits = [0] * len(THRESHOLDS)
    flagged = [0.0] * len(THRESHOLDS)
    scored = skipped = 0
    unscored = []
    found = {}
    # The scores of one day come from one model. The model changed during the period, so the
    # same numbers are kept per model as well, to see whether the totals hide a difference.
    models = {}
    for number, (day, cves) in enumerate(sorted(by_day.items()), 1):
        print(f"\r  {lead_days} days before: file {number}/{len(by_day)}", end="", flush=True)
        data = snapshot(day, cves, cache, get)
        if data is None:
            skipped += len(cves)
            continue
        model = models.setdefault(data.get("model", "unknown"), {
            "hits": [0] * len(THRESHOLDS), "flagged": [0.0] * len(THRESHOLDS),
            "scored": 0, "total": 0})
        model["total"] += len(cves)
        for cve in cves:
            score = data["scores"].get(cve)
            if score is None:
                unscored.append((cve, cves_added[cve]))
                continue
            scored += 1
            model["scored"] += 1
            found[cve] = score
            for i, threshold in enumerate(THRESHOLDS):
                hits[i] += score >= threshold
                model["hits"][i] += score >= threshold
        for i in range(len(THRESHOLDS)):
            share = len(cves) * data["above"][i] / data["total"]
            flagged[i] += share
            model["flagged"][i] += share
    print()

    total = scored + len(unscored)
    if total == 0:
        raise SystemExit("No EPSS files found for the requested dates.")
    return {
        "lead_days": lead_days,
        "total": total,
        "unscored": len(unscored),
        "unscored_entries": unscored,
        "scores": found,
        "skipped": skipped,
        "rows": rows_of(hits, flagged, scored, total),
        "models": {
            name: {"total": m["total"], "scored": m["scored"],
                   "rows": rows_of(m["hits"], m["flagged"], m["scored"], m["total"])}
            for name, m in sorted(models.items())
        },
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


def load_nvd(wanted, cache, get=fetch):
    """CVSS score and publication date per CVE, fetched again when one is missing."""
    path = cache / "nvd.json"
    if path.exists():
        saved = json.loads(path.read_text(encoding="utf-8"))
        if set(wanted) <= set(saved):
            return saved
    records, start = {}, 0
    while True:
        page = json.loads(get(NVD_URL.format(start=start)))
        for item in page["vulnerabilities"]:
            cve = item["cve"]
            records[cve["id"]] = {"cvss": cvss_score(cve),
                                  "published": cve.get("published", "")[:10] or None}
        start += len(page["vulnerabilities"])
        if not page["vulnerabilities"] or start >= page["totalResults"]:
            break
        time.sleep(6)
    write_json(path, records)
    return records


def explain_unscored(unscored, lead_days, nvd):
    """Split entries with no score by whether the CVE was public on that day."""
    counts = {"not_published": 0, "published": 0, "unknown": 0}
    for cve, added in unscored:
        published = nvd.get(cve, {}).get("published")
        if published is None:
            counts["unknown"] += 1
        elif date.fromisoformat(published) > added - timedelta(days=lead_days):
            counts["not_published"] += 1
        else:
            counts["published"] += 1
    return counts


def severity_groups(entries, nvd, ransomware):
    """Named sets of KEV CVEs, split by how bad exploitation is likely to be."""
    ids = [cve for cve, _ in entries]
    critical = {c for c in ids if (nvd.get(c, {}).get("cvss") or 0) >= 9.0}
    rated = {c for c in ids if nvd.get(c, {}).get("cvss") is not None}
    return {
        "CVSS 9.0 or higher": critical,
        "CVSS below 9.0": rated - critical,
        "Used by ransomware": {c for c in ids if c in ransomware},
        "Not known to be used by ransomware": {c for c in ids if c not in ransomware},
    }


def breakdown(result, group):
    """How many entries of a group had a score, and what each threshold caught."""
    scores = [score for cve, score in result["scores"].items() if cve in group]
    caught = [sum(s >= t for s in scores) / len(scores) if scores else None
              for t in THRESHOLDS]
    return len(scores), caught


def cvss_base_rates(cache, get=fetch):
    """Share of CVEs at CVSS v3 >= 9.0 and >= 7.0, counted two ways.

    "all CVEs" counts CVEs without a v3 score as not flagged, which favours CVSS.
    "rated CVEs" leaves them out, as if they were distributed like the rated ones.
    """
    names = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    path = cache / "cvss_base.json"
    counts = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if not set(counts) >= {"ALL", *names}:
        counts = {}
        for name in ("ALL", *names):
            url = NVD_COUNT_URL
            if name != "ALL":
                url += f"&cvssV3Severity={name}"
                time.sleep(6)
            counts[name] = json.loads(get(url))["totalResults"]
        write_json(path, counts)
    bases = {"all CVEs": counts["ALL"], "rated CVEs": sum(counts[n] for n in names)}
    return {(level, basis): sum(counts[n] for n in flagged) / total
            for level, flagged in CVSS_LEVELS.items()
            for basis, total in bases.items()}


def epss_at_workload(rows, share):
    """EPSS catch rate when flagging `share` of all CVEs, or None outside the data.

    Interpolates on a straight line between the two nearest measured thresholds.
    """
    points = sorted((r["flagged"], r["caught_of_scored"]) for r in rows)
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if x0 <= share <= x1:
            return y0 if x1 == x0 else y0 + (y1 - y0) * (share - x0) / (x1 - x0)
    return None


def same_workload(result, nvd, rates):
    """CVSS and EPSS on the same entries (those with an EPSS score) at equal workload."""
    rows = []
    for (level, basis), share in rates.items():
        scores = [nvd.get(cve, {}).get("cvss") or 0 for cve in result["scores"]]
        rows.append({
            "level": level,
            "basis": basis,
            "flagged": share,
            "cvss": sum(s >= level for s in scores) / len(scores) if scores else 0.0,
            "epss": epss_at_workload(result["rows"], share),
        })
    return rows


def wilson(share, n, z=1.96):
    """95% confidence interval of a share measured on n entries."""
    centre = (share + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(share * (1 - share) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def difference(first, n_first, second, n_second, z=1.96):
    """Gap between two shares with its 95% interval (normal approximation)."""
    half = z * math.sqrt(first * (1 - first) / n_first + second * (1 - second) / n_second)
    return first - second, first - second - half, first - second + half


def common_scored(results):
    """The CVEs that had a score at every lead time, so lead times compare fairly."""
    return set.intersection(*(set(r["scores"]) for r in results))


def draw_chance_line(axis):
    """What flagging CVEs at random would catch: the share flagged equals the share caught."""
    axis.plot([0, 100], [0, 100], linestyle="--", color="gray", linewidth=1,
              label="Flagging at random", zorder=1)


def plot_lead_times(results, path):
    common = common_scored(results)
    figure, axis = plt.subplots(figsize=(8, 5))
    for result in results:
        scored, caught = breakdown(result, common)
        if scored:
            axis.plot([r["flagged"] * 100 for r in result["rows"]], [c * 100 for c in caught],
                      marker="o", label=f"{result['lead_days']} days before")
    axis.set_xlabel("All CVEs flagged (%)")
    axis.set_ylabel("KEV entries caught (%)")
    axis.set_title(f"The same {len(common)} entries at each lead time")
    axis.grid(alpha=0.3)
    draw_chance_line(axis)
    if axis.get_legend_handles_labels()[0]:
        axis.legend()
    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)


def model_table(result):
    """Markdown lines: what each EPSS model version caught, and how many CVEs it flagged."""
    lines = [
        "By EPSS model version (from the file's header). Each cell is the share of KEV "
        "entries caught, then in brackets the share of all CVEs flagged:", "",
        "| Model | Entries | Had a score | "
        + " | ".join(f">= {t}" for t in CHART_THRESHOLDS) + " |",
        "|---" * (3 + len(CHART_THRESHOLDS)) + "|",
    ]
    for name, model in result["models"].items():
        cells = [f"{caught['caught_of_scored']:.1%} ({caught['flagged']:.1%})"
                 for caught in chart_columns(model["rows"])] if model["scored"] else \
            ["-"] * len(CHART_THRESHOLDS)
        lines.append(f"| {name} | {model['total']} | {model['scored']} | " + " | ".join(cells) + " |")
    lines.append("")
    return lines


def age_groups(entries, nvd):
    """KEV CVEs by age on the day they were added, and how many have no publication date.

    A CVE added before its NVD publication date counts as the youngest group.
    """
    groups = {name: set() for name, _ in AGE_BUCKETS}
    unknown = 0
    for cve, added in entries:
        published = nvd.get(cve, {}).get("published")
        if published is None:
            unknown += 1
            continue
        age = (added - date.fromisoformat(published)).days
        name = next(name for name, limit in AGE_BUCKETS if limit is None or age <= limit)
        groups[name].add(cve)
    return groups, unknown


def age_table(result, nvd, entries):
    """Markdown lines: how old the CVEs were when added, and how often EPSS caught each age."""
    groups, unknown = age_groups(entries, nvd)
    known = sum(len(group) for group in groups.values())
    columns = [THRESHOLDS.index(t) for t in AGE_THRESHOLDS]
    lines = [
        "Age of the CVE on the day it was added to KEV, from its NVD publication date. "
        "The last columns are the share of the entries that had a score caught at each "
        "threshold:", "",
        "| Age | Entries | Share of entries | Had a score | "
        + " | ".join(f"EPSS >= {t}" for t in AGE_THRESHOLDS) + " |",
        "|---" * (4 + len(AGE_THRESHOLDS)) + "|",
    ]
    for name, group in groups.items():
        scored, caught = breakdown(result, group)
        cells = ["-" if caught[i] is None else f"{caught[i]:.1%}" for i in columns]
        share = len(group) / known if known else 0.0
        lines.append(f"| {name} | {len(group)} | {share:.1%} | {scored} | " + " | ".join(cells) + " |")
    if unknown:
        lines.append("")
        lines.append(f"Entries with no publication date, left out: {unknown}.")
    lines.append("")
    return lines


def report(results, nvd, entries, ransomware=frozenset(), rates=None):
    lines = ["# Results", "", f"KEV entries analysed: {len(entries)}", ""]
    for result in results:
        lines += [
            f"## EPSS {result['lead_days']} days before the KEV addition", "",
            f"Entries with a file: {result['total']}. No score yet on that day: "
            f"{result['unscored']}. Skipped (file missing): {result['skipped']}.", "",
            "Why there was no score: {not_published} not yet published on that day, "
            "{published} published but not scored, {unknown} without a publication date."
            .format(**explain_unscored(result["unscored_entries"], result["lead_days"], nvd)),
            "",
            "| EPSS at least | Caught (scored only) | Caught (all) | All CVEs flagged |",
            "|---|---|---|---|",
        ]
        lines += [
            f"| {r['threshold']} | {r['caught_of_scored']:.1%} | {r['caught_of_all']:.1%} "
            f"| {r['flagged']:.1%} |"
            for r in result["rows"]
        ]
        lines.append("")
        lines += [
            "Share caught among entries that had a score, by severity:", "",
            "| Group | Entries | Had a score | "
            + " | ".join(f">= {t}" for t in THRESHOLDS) + " |",
            "|---" * (3 + len(THRESHOLDS)) + "|",
        ]
        for name, group in severity_groups(entries, nvd, ransomware).items():
            scored, caught = breakdown(result, group)
            cells = ["-" if c is None else f"{c:.1%}" for c in caught]
            lines.append(f"| {name} | {len(group)} | {scored} | " + " | ".join(cells) + " |")
        lines.append("")
        groups = list(severity_groups(entries, nvd, ransomware).items())
        lines += [
            "Gap between the two groups in percentage points, with a 95% interval. "
            "An interval that includes 0 is not a clear difference.", "",
            "| Comparison | " + " | ".join(f">= {t}" for t in THRESHOLDS) + " |",
            "|---" * (1 + len(THRESHOLDS)) + "|",
        ]
        for (name, group), (other_name, other) in (groups[:2], groups[2:]):
            n, caught = breakdown(result, group)
            m, other_caught = breakdown(result, other)
            if not n or not m:
                continue
            cells = []
            for a, b in zip(caught, other_caught):
                gap, low, high = (100 * v for v in difference(a, n, b, m))
                cells.append(f"{gap:+.0f} ({low:+.0f} to {high:+.0f})")
            lines.append(f"| {name} minus {other_name[0].lower() if other_name.startswith('Not') else other_name[0]}{other_name[1:]} | " + " | ".join(cells) + " |")
        lines.append("")
        lines += model_table(result)
        lines += age_table(result, nvd, entries)
        if rates:
            lines += [
                "Same workload, entries that had an EPSS score:", "",
                "| Flag | Share counted among | Share flagged | CVSS catches "
                "| EPSS catches (interpolated) |",
                "|---|---|---|---|---|",
            ]
            for row in same_workload(result, nvd, rates):
                epss = "outside measured thresholds" if row["epss"] is None else f"{row['epss']:.1%}"
                lines.append(f"| As many as CVSS >= {row['level']} | {row['basis']} "
                             f"| {row['flagged']:.1%} | {row['cvss']:.1%} | {epss} |")
            lines.append("")
    if len(results) > 1:
        common = common_scored(results)
        lines += [
            f"## The same {len(common)} entries at each lead time", "",
            "| Days before | " + " | ".join(f">= {t}" for t in THRESHOLDS) + " |",
            "|---" * (1 + len(THRESHOLDS)) + "|",
        ]
        for result in results:
            _, caught = breakdown(result, common)
            cells = ["-" if c is None else f"{c:.1%}" for c in caught]
            lines.append(f"| {result['lead_days']} | " + " | ".join(cells) + " |")
        lines.append("")
    known = [nvd[cve]["cvss"] for cve, _ in entries
             if nvd.get(cve, {}).get("cvss") is not None]
    if known:
        lines += ["## CVSS of the same CVEs (today's score, not historical)", ""]
        lines += [f"- CVSS at least {t}: {sum(s >= t for s in known) / len(known):.1%}"
                  for t in (7.0, 9.0)]
        lines.append(f"- CVEs with a CVSS score: {len(known)} of {len(entries)}")
    return "\n".join(lines) + "\n"


def plot(results, nvd, path, rates=None):
    figure, (curve, bars) = plt.subplots(1, 2, figsize=(13, 5))
    for result in results[:1]:
        x = [r["flagged"] * 100 for r in result["rows"]]
        y = [r["caught_of_scored"] * 100 for r in result["rows"]]
        curve.plot(x, y, marker="o", label=f"{result['lead_days']} days before")
        for r, px, py in zip(result["rows"], x, y):
            curve.annotate(str(r["threshold"]), (px, py), textcoords="offset points",
                           xytext=(4, -10), fontsize=8)
    markers = {9.0: "*", 7.0: "D"}
    for row in same_workload(results[0], nvd, rates) if rates else []:
        curve.scatter(row["flagged"] * 100, row["cvss"] * 100, marker=markers[row["level"]],
                      s=110, edgecolors="black", zorder=3,
                      facecolors="black" if row["basis"] == "all CVEs" else "none",
                      label=f"CVSS >= {row['level']}, share of {row['basis']}")
    curve.set_xlabel("All CVEs flagged (%)")
    curve.set_ylabel("KEV entries caught (%)")
    curve.set_title(f"Entries with an EPSS score {results[0]['lead_days']} days before")
    curve.grid(alpha=0.3)
    draw_chance_line(curve)
    curve.legend()

    labels = [f"{r['lead_days']} days before" for r in results]
    reasons = [explain_unscored(r["unscored_entries"], r["lead_days"], nvd) for r in results]
    parts = [
        ("Had a score", [r["total"] - r["unscored"] for r in results]),
        ("Not yet published", [c["not_published"] for c in reasons]),
        ("Published, no score", [c["published"] for c in reasons]),
        ("No publication date", [c["unknown"] for c in reasons]),
    ]
    bottom = [0] * len(results)
    for name, values in parts:
        if any(values):
            drawn = bars.bar(labels, values, bottom=bottom, label=name)
            bars.bar_label(drawn, labels=[v or "" for v in values], label_type="center")
            bottom = [low + value for low, value in zip(bottom, values)]
    bars.set_ylabel("KEV entries")
    bars.set_title("All KEV entries analysed")
    bars.legend(loc="upper center", bbox_to_anchor=(0.5, -0.08), ncol=2)

    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)


def plot_models(result, path):
    """One curve per EPSS model version, for the models with enough scored entries."""
    figure, axis = plt.subplots(figsize=(8, 5))
    for name, model in result["models"].items():
        if model["scored"] < MIN_MODEL_ENTRIES:
            continue
        axis.plot([r["flagged"] * 100 for r in model["rows"]],
                  [r["caught_of_scored"] * 100 for r in model["rows"]],
                  marker="o", label=f"{name} ({model['scored']} entries)")
    axis.set_xlabel("All CVEs flagged (%)")
    axis.set_ylabel("KEV entries caught (%)")
    axis.set_title(f"By EPSS model version, {result['lead_days']} days before")
    axis.grid(alpha=0.3)
    draw_chance_line(axis)
    if axis.get_legend_handles_labels()[0]:
        axis.legend()
    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)


def plot_age(result, nvd, entries, path):
    """Left: how old the CVEs were when added to KEV. Right: how often EPSS caught each age."""
    groups, _ = age_groups(entries, nvd)
    names = [name for name, _ in AGE_BUCKETS]
    known = sum(len(group) for group in groups.values())
    column = THRESHOLDS.index(AGE_THRESHOLDS[-1])
    figure, (share_axis, caught_axis) = plt.subplots(1, 2, figsize=(13, 5))

    shares = [len(groups[name]) / known * 100 if known else 0.0 for name in names]
    drawn = share_axis.bar(range(len(names)), shares)
    share_axis.bar_label(drawn, labels=[str(len(groups[name])) for name in names])
    share_axis.set_ylabel("KEV entries (%)")
    share_axis.set_title("Age of the CVE on the day it was added to KEV")

    heights, errors, labels = [], [[], []], []
    for name in names:
        scored, caught = breakdown(result, groups[name])
        share = caught[column] if scored else 0.0
        low, high = wilson(share, scored) if scored else (0.0, 0.0)
        heights.append(share * 100)
        errors[0].append(max(0.0, 100 * (share - low)))
        errors[1].append(max(0.0, 100 * (high - share)))
        labels.append(f"{name}\n({scored} with a score)")
    caught_axis.bar(range(len(names)), heights, yerr=errors, capsize=3, color="tab:orange")
    caught_axis.set_ylabel("KEV entries caught (%)")
    caught_axis.set_title(f"EPSS >= {AGE_THRESHOLDS[-1]}, {result['lead_days']} days before "
                          "(lines: 95% interval)")
    for axis in (share_axis, caught_axis):
        axis.set_xticks(range(len(names)), names if axis is share_axis else labels, fontsize=8)
        axis.grid(axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)


def share_within_a_month(groups):
    """Share of the entries with a publication date that were added within 30 days of it."""
    known = sum(len(group) for group in groups.values())
    recent = [name for name, limit in AGE_BUCKETS if limit is not None and limit <= 30]
    return sum(len(groups[name]) for name in recent) / known if known else 0.0


def plot_age_share(entries, nvd, path):
    """Only the ages, with no EPSS in it, so the chart can stand alone in another README."""
    groups, _ = age_groups(entries, nvd)
    names = [name for name, _ in AGE_BUCKETS]
    known = sum(len(group) for group in groups.values())
    shares = [len(groups[name]) / known * 100 if known else 0.0 for name in names]
    colours = ["tab:orange" if limit is not None and limit <= 30 else "tab:blue"
               for _, limit in AGE_BUCKETS]
    figure, axis = plt.subplots(figsize=(7, 4.5))
    drawn = axis.bar(range(len(names)), shares, color=colours)
    axis.bar_label(drawn, labels=[f"{share:.0f}%" for share in shares])
    axis.set_xticks(range(len(names)), names, fontsize=9)
    axis.set_ylabel("KEV entries (%)")
    axis.set_title("How old a CVE was when CISA added it to KEV")
    axis.set_ylim(0, max(shares, default=0) * 1.15 or 1)
    axis.text(0.98, 0.95, f"{share_within_a_month(groups):.0%} within a month of publication\n"
                          f"{known:,} KEV entries", transform=axis.transAxes,
              ha="right", va="top")
    axis.grid(axis="y", alpha=0.3)
    figure.tight_layout()
    figure.savefig(path, dpi=150)
    plt.close(figure)


def chart_columns(values):
    """The values at CHART_THRESHOLDS, from a list that has one per threshold."""
    return [values[THRESHOLDS.index(t)] for t in CHART_THRESHOLDS]


def plot_severity(result, nvd, ransomware, entries, path):
    """Bars per threshold, one panel for CVSS severity and one for ransomware use."""
    groups = list(severity_groups(entries, nvd, ransomware).items())
    figure, axes = plt.subplots(1, 2, figsize=(13, 5), sharey=True)
    width = 0.4
    for axis, pair, title in zip(axes, (groups[:2], groups[2:]),
                                 ("By CVSS score", "By known ransomware use")):
        for offset, (name, group) in zip((-width / 2, width / 2), pair):
            scored, caught = breakdown(result, group)
            if not scored:
                continue
            caught = chart_columns(caught)
            bounds = [wilson(c, scored) for c in caught]
            errors = [[max(0.0, 100 * (c - low)) for c, (low, _) in zip(caught, bounds)],
                      [max(0.0, 100 * (high - c)) for c, (_, high) in zip(caught, bounds)]]
            axis.bar([i + offset for i in range(len(CHART_THRESHOLDS))],
                     [c * 100 for c in caught], width, yerr=errors, capsize=3,
                     label=f"{name} ({scored} with a score)")
        axis.set_xticks(range(len(CHART_THRESHOLDS)), [str(t) for t in CHART_THRESHOLDS])
        axis.set_xlabel("EPSS threshold")
        axis.set_title(title)
        axis.grid(axis="y", alpha=0.3)
        if axis.get_legend_handles_labels()[0]:
            axis.legend(fontsize=8)
    axes[0].set_ylabel("KEV entries caught (%)")
    figure.suptitle(f"EPSS {result['lead_days']} days before the KEV addition, "
                    "entries that had a score (lines: 95% interval)")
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
    ransomware = {v["cveID"] for v in catalog["vulnerabilities"]
                  if v.get("knownRansomwareCampaignUse") == "Known"}
    results = [evaluate(entries, lead, cache, get) for lead in leads]
    nvd = load_nvd([cve for cve, _ in entries], cache, get)
    rates = cvss_base_rates(cache, get)
    (out / "results.md").write_text(report(results, nvd, entries, ransomware, rates), encoding="utf-8")
    plot(results, nvd, out / "coverage.png", rates)
    plot_severity(results[0], nvd, ransomware, entries, out / "severity.png")
    plot_lead_times(results, out / "lead_times.png")
    plot_models(results[0], out / "models.png")
    plot_age(results[0], nvd, entries, out / "age.png")
    plot_age_share(entries, nvd, out / "age_share.png")
    print(f"Wrote results.md and the charts to {out}")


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
