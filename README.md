# kev-lookback

How well did EPSS flag vulnerabilities **before** CISA added them to the
Known Exploited Vulnerabilities (KEV) catalog?

For every KEV entry, the script reads the EPSS score published 7 and 30 days
before the addition, and compares how many of those CVEs each threshold would
have caught with how many of all CVEs it would have flagged.

## Findings

KEV entries added from June 2022, 1,130 in total, data as of 2026-12-24.

**Watch KEV at least daily.** About 40% of the entries were added within a week
of publication, and over half within a month. A monthly patch cycle is too slow
for those, and no score can rank them far in advance. Check new KEV entries
against what you run, and handle open matches first.

- **A low EPSS score is not an all-clear.** Of the entries that had a score a
  week before, only 52% were at 0.01 or higher.
- **Critical CVEs were caught better.** At EPSS 0.1: 40% of those with CVSS 9.0
  or higher, against 26% of the rest.
- **CVSS >= 9.0 against EPSS at the same workload depends on how CVEs without a
  CVSS score are counted.** CVSS caught 40%, EPSS about 33% or 41%. Either way
  about 60% were missed.
- **CVSS >= 7.0 caught 86%**, but flags between 25% and 55% of all CVEs.

The last four points cover entries that had an EPSS score 7 days before. See
the limitations below.

![Coverage against workload](docs/coverage.png)

*Left: KEV entries caught 7 days ahead against the share of all CVEs flagged.
Right: how many entries had an EPSS score at all.*

![Breakdown by severity](docs/severity.png)

*7 days before the KEV addition, with 95% intervals. Critical CVEs were caught
more often. Ransomware-linked ones were caught less often, but the group is small
and the gap is clear only at the higher thresholds.*

### Acting on it

[fix-first](https://github.com/ronkatz72/fix-first) ranks findings from security
scanners by KEV and EPSS. Scheduled daily, its GitHub Action reads KEV again on
every run and moves a finding your scanners report up the list once it is listed.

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
EPSS model version, read from the header of each daily file.

Tests: `python -m unittest`

## Limitations

- KEV is not a complete list of exploited vulnerabilities.
- This is a catalog-level study. It does not show how many of the missed CVEs
  were exposed, or even running, in any real environment.
- A KEV addition can come long after exploitation started, so an early score
  may already reflect observed activity.
- The EPSS model changed during the period, so scores from different dates
  are not fully comparable.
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
