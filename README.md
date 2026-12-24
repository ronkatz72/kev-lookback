# kev-lookback

How well did EPSS flag vulnerabilities **before** CISA added them to the
Known Exploited Vulnerabilities (KEV) catalog?

For every KEV entry, the script reads the EPSS score published 7 and 30 days
before the addition, and compares how many of those CVEs each threshold would
have caught with how many of all CVEs it would have flagged.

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

Tests: `python -m unittest`

## Limitations

- KEV is not a complete list of exploited vulnerabilities.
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
- EPSS in that table is interpolated on a straight line between measured
  thresholds, which probably understates it slightly.

## Data

EPSS by FIRST (https://www.first.org/epss), the CISA KEV catalog, and NVD.
This product uses data from the NVD API but is not endorsed or certified by
the NVD.
