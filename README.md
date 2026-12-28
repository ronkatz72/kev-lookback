# kev-lookback

How well did EPSS flag vulnerabilities **before** CISA added them to the
Known Exploited Vulnerabilities (KEV) catalog?

For every KEV entry, the script reads the EPSS score published 7 and 30 days
before the addition, and compares how many of those CVEs each threshold would
have caught with how many of all CVEs it would have flagged.

**In short.** EPSS ranks far better than chance: at 0.1 it flagged 6% of CVEs and
caught 31% of the entries that had a score a week before. It did best on old CVEs
(56% of those older than three years had 0.1 or higher) and worst on recent ones:
of the 466 entries added within a week of publication, only 3 had a score a week
before, because the CVE was usually not yet public, and of the 130 added 8 to 30
days after publication, 10% of those with a score had 0.1 or higher. CVSS >= 7.0
caught more (86%), only by flagging a quarter of all CVEs. Watching KEV itself is
the advice that holds however you count.

A [write-up with the charts](https://www.linkedin.com/pulse/how-much-warning-does-epss-give-before-cve-reaches-kev-ron-katz-xay8e)
is on LinkedIn.

## Findings

KEV entries added from June 2022, 1,130 in total, data as of 2026-12-24.

**Watch KEV at least daily.** About 40% of the entries were added within a week
of publication, and over half within a month. EPSS had little to say about them:
of the 466 entries added within a week of publication, only 3 had a score a week
before, because the CVE was usually not yet public, and of the 130 added 8 to 30
days after publication, 10% of those with a score had 0.1 or higher. A monthly
patch cycle is too slow for them.
Check new KEV entries against what you run, and handle open matches first.

- **A low EPSS score is not an all-clear.** Of the entries that had a score a
  week before, only 52% were at 0.01 or higher.
- **Critical CVEs were caught better.** At EPSS 0.1: 40% of those with CVSS 9.0
  or higher, against 26% of the rest.
- **CVSS >= 9.0 against EPSS at the same workload depends on how CVEs without a
  CVSS score are counted.** CVSS caught 40%, EPSS about 33% or 41%. Either way
  about 60% were missed.
- **CVSS >= 7.0 beat EPSS at the same workload.** CVSS caught 86%, EPSS about
  48% or 67%, depending on how CVEs without a CVSS score are counted. CVSS >= 7.0
  flags 25% of all CVEs, or 55% of the rated ones.
- **EPSS did best on old CVEs and worst on recent ones.** A quarter of the
  entries (288) were more than a year old on the day they were added. Of those
  older than three years, 56% had 0.1 or higher a week before, and 84% had 0.01
  or higher. Of the entries added 8 to 30 days after publication, 10% and 24%.
  Of those added within a week, 3 of 466 had a score at all.
- **An earlier score is almost as good.** On the 534 entries that had a score at
  both dates, EPSS >= 0.01 caught 59% 7 days before and 56% 30 days before.
- **EPSS model versions behave very differently, and the data cannot say why.**
  At thresholds that flag about 5% to 7% of all CVEs, v2022.01.01 caught 42% of
  its entries, v2025.03.14 40%, v2023.03.01 26% and v2026.06.15 19%. Each entry
  is scored with the model of its day, so model version and period go together.

The first four points cover entries that had an EPSS score 7 days before. The age
point covers every entry, split by the age of the CVE when it was added, and uses
the score of 7 days before. The lead-time point covers the 534 entries that had a
score at both dates, and the model point each version's own entries. See the
limitations below.

![Coverage against workload](docs/coverage.png)

*Left: KEV entries caught 7 days ahead against the share of all CVEs flagged.
The dashed line is what flagging CVEs at random would catch. Right: how many
entries had an EPSS score at all.*

![The same entries at two lead times](docs/lead_times.png)

*The 534 entries that had an EPSS score at both dates.*

![Coverage by EPSS model version](docs/models.png)

*7 days before, one curve per model version with at least 30 scored entries.
Compare the curves at the same position on the horizontal axis, not at the same
threshold.*

![Age of the CVE when it was added to KEV](docs/age.png)

*Left: how old the CVEs were on the day they were added, with the number of
entries. Right: the share caught at EPSS >= 0.1, 7 days before, with 95%
intervals. The first group had only 3 entries with a score, so its bar says
almost nothing.*

![Breakdown by severity](docs/severity.png)

*7 days before the KEV addition, with 95% intervals. Critical CVEs were caught
more often. Ransomware-linked ones were caught less often, but the group is small
and the gap is clear only at the higher thresholds.*

### Acting on it

[fix-first](https://github.com/ronkatz72/fix-first) ranks findings from security
scanners by KEV and EPSS. Scheduled daily, its GitHub Action reads KEV again on
every run and moves a finding your scanners report up the list once it is listed.

The age split suggests that the two signals fit together. For CVEs added within
weeks of publication, the KEV listing is the first sign there is, and EPSS has
almost none. For CVEs that have been public for years, EPSS ranked best, but
about 16% of those added were still under 0.01 a week before, and the listing is
what would raise them.

## Run

    python -m venv .venv
    .venv\Scripts\activate        # Linux/macOS: source .venv/bin/activate
    pip install -r requirements.txt
    python lookback.py

The first run downloads several hundred daily EPSS files and takes a while.
Results are cached in `cache/`, so a run that stops can be started again.
Output: `out/results.md` and `out/coverage.png`. Entries with no EPSS score are
split into CVEs not yet published on that day and published CVEs without a score.
The curve in the plot covers only entries that had a score.
`out/severity.png` compares CVSS and ransomware groups for the first lead time.
`out/lead_times.png` compares lead times on the entries that had a score at all
of them. `out/models.png` and a table in `out/results.md` give the numbers for each
EPSS model version, read from the header of each daily file. `out/age.png` and a
table in `out/results.md` show how old each CVE was on the day it was added to
KEV, and how often EPSS caught each age group. `out/age_share.png` is the age
chart alone, without EPSS, for use in another README or a post.

Tests: `python -m unittest`

## Limitations

- KEV is not a complete list of exploited vulnerabilities.
- This is a catalog-level study. It does not show how many of the missed CVEs
  were exposed, or even running, in any real environment.
- A KEV addition can come long after exploitation started, so an early score
  may already reflect observed activity.
- Four EPSS model versions were in use during the period. The same threshold
  flags a different share of CVEs under each (>= 0.01 flags 64% under v2022.01.01
  and 17% under v2023.03.01), so thresholds are not comparable across dates, and
  model version cannot be separated from time period. Each version has 114 to 237
  scored entries, and its curve is shown without intervals.
- The age of the entries also differs between periods, and EPSS catches old CVEs
  better, so part of the difference between model versions may be a difference in
  age. This has not been tested.
- EPSS estimates the chance of exploitation in the next 30 days, not the chance
  that CISA lists a CVE. This study measures EPSS against a proxy for what it was
  built to predict.
- The severity tables use today's CVSS score and today's KEV ransomware flag.
  Severity is not the damage in a particular environment.
- Publication dates come from NVD.
- CVSS values are today's NVD scores, not the ones known at the time.
- Many CVEs in NVD have no v3 score, so the equal-workload table gives the CVSS
  share both ways: among all CVEs and among rated ones only. A result that holds
  only one way is not a conclusion.
- CVSS in that table is counted on the same entries as the EPSS curve, those that
  had a score 7 days before, and an entry without a v3 score counts as missed.
- EPSS in that table is interpolated on a straight line between measured
  thresholds, which probably understates it slightly. The thresholds go down to
  0.0005 so that the curve reaches the workload of CVSS >= 7.0 among rated CVEs.

## Data

EPSS by FIRST (https://www.first.org/epss), the CISA KEV catalog, and NVD.
This product uses data from the NVD API but is not endorsed or certified by
the NVD.
