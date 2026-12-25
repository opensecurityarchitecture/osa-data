"""
Tests for scripts/build_threat_extract.py. They run the collector on recorded
answers that this file makes up, so no test reads the web.

    python3 -m unittest discover -s tests -v

To write the expected figures again after a change that is meant to move them:

    UPDATE_EXPECTED=1 python3 -m unittest discover -s tests
"""

import contextlib
import copy
import datetime as dt
import io
import json
import os
import statistics
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import build_threat_extract as t  # noqa: E402

EXPECTED = Path(__file__).resolve().parent / "threat_extract" / "expected-signals.json"
TODAY = dt.date(2026, 12, 13)
NOW = "2026-12-13T06:40:00Z"

# Words that appear in the recorded answers and must never reach a file.
SOURCE_WORDS = ("Example Victim", "script", "alert(", "onion", "alphalocker", "betacrew", "stolen payroll",
                "Hacking", "Ransomware", "Phishing", "Betrug")

PRODUCTS = (
    ("Fortinet", "FortiOS", "edge"), ("Microsoft", "Windows", "os"), ("JetBrains", "TeamCity", "devai"),
    ("WordPress", "Plugin", "web"), ("SAP", "NetWeaver", "enterprise"), ("Siemens", "SIMATIC", "ot"),
    ("Acme", "Widget", "other"),
)


def days(first, last):
    d = first
    while d <= last:
        yield d
        d += dt.timedelta(days=1)


def cve_zip(until, thin_2024=False):
    """The CVE list as the CVE Program ships it: a zip that holds one zip of records."""
    inner = io.BytesIO()
    stamp = (2026, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z:
        n = 1000

        def add(state, published):
            nonlocal n
            n += 1
            name = "cves/%d/%dxxx/CVE-%d-%d.json" % (published.year, n // 1000, published.year, n)
            body = {"cveMetadata": {"cveId": "CVE-%d-%d" % (published.year, n), "state": state,
                                    "datePublished": published.isoformat() + "T10:00:00.000Z"},
                    "containers": {"cna": {"title": "<script>alert(1)</script> in Example Victim product"}}}
            z.writestr(zipfile.ZipInfo(name, stamp), json.dumps(body))

        for d in days(dt.date(2022, 12, 30), until):
            if thin_2024 and d.year == 2024 and d.month > 3:
                continue
            for _ in range(1 + (d.toordinal() % 3) + (4 if d >= dt.date(2026, 6, 1) else 0)):
                add("PUBLISHED", d)
        add("REJECTED", dt.date(2025, 5, 5))
        z.writestr(zipfile.ZipInfo("cves/2025/0xxx/CVE-2025-0999.json", stamp), "{not json")
        z.writestr(zipfile.ZipInfo("cves/deltaLog.json", stamp), "[]")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_STORED) as z:
        z.writestr(zipfile.ZipInfo("cves.zip", stamp), inner.getvalue())
    return outer.getvalue()


def kev_catalogue(until):
    rows = []
    for i, d in enumerate(days(dt.date(2022, 11, 1), until)):
        if d.toordinal() % 5 and not (d >= dt.date(2026, 9, 1) and d.toordinal() % 2):
            continue
        vendor, product, _ = PRODUCTS[i % len(PRODUCTS)]
        late = d >= dt.date(2026, 6, 10)
        rows.append({
            "cveID": "CVE-%d-%d" % (d.year, 20000 + i), "vendorProject": vendor, "product": product,
            "vulnerabilityName": "%s %s <script>alert(2)</script> Vulnerability" % (vendor, product),
            "dateAdded": d.isoformat(), "shortDescription": "Example Victim text", "requiredAction": "Apply mitigations.",
            "dueDate": (d + dt.timedelta(days=3 if late else 21)).isoformat(),
            "knownRansomwareCampaignUse": "Unknown", "forensicTriage": "Yes" if late and i % 3 else "No", "notes": "", "cwes": [],
        })
    rows.append({"cveID": "not an id", "dateAdded": "2025-01-01"})
    return json.dumps({"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.11",
                       "dateReleased": "2026-12-11T20:18:40.5654Z", "count": len(rows), "vulnerabilities": rows}).encode()


def leak_posts(first, last):
    """Two groups from 2021, one that starts on 1 May 2024, and one with markup for a name that starts on 1 October 2026."""
    rows = []
    for d in days(first, last):
        names = ["alphalocker"] * (1 + d.toordinal() % 2) + ["betacrew"]
        if d >= dt.date(2024, 5, 1):
            names += ["gammagang"] * 2
        if d >= dt.date(2026, 10, 1):
            names += ["<script>alert(3)</script>"] * 5
        for i, name in enumerate(names):
            rows.append({"post_title": "Example Victim GmbH %d" % i, "discovered": "%s 0%d:15:59.000000" % (d.isoformat(), i % 10),
                         "description": "stolen payroll <script>alert(4)</script>", "link": "http://example.onion/x", "magnet": "None",
                         "group_name": name})
    return json.dumps(rows).encode()


def bacs_week(year, week, change=None):
    """One week as the BACS's file gives it: a line for each category, named in four
    languages, with a count for each status."""
    n = year * 53 + week
    late = (year, week) >= (2026, 40)
    lines = [
        ("Phishing", "Phishing <script>alert(5)</script>", {"done": 100 + 10 * (n % 7), "duplicate": 5}),
        ("Spam", "Example Victim text", {"done": 40, "open": 999}),
        ("Hacking", "Hacking (other)", {"done": 3 + n % 4 + (20 if late else 0)}),
        ("Malware", "Ransomware", {"done": 2, "duplicate": 1}),
    ]
    if change:
        lines = change(year, week, lines)
    names = lambda en: {"de": "Betrug " + en, "fr": en, "it": en, "en": en}
    return {"date": names("Week %d/%d" % (week, year)),
            "data": [{"main": names(main), "statistic": names(statistic), "status": status} for main, statistic, status in lines]}


def bacs_reports(year, week):
    """What the script should count for a made-up week: its reports, and those that are attacks."""
    n = year * 53 + week
    attack = 3 + n % 4 + (20 if (year, week) >= (2026, 40) else 0) + 3
    return 145 + 10 * (n % 7) + attack, attack


def bacs_file(until, change=None):
    """Every week from the first of 2024 to the one that holds a day, the newest first as the BACS lists none in particular."""
    weeks, d = [], dt.date(2024, 1, 1)
    while d <= until:
        year, week, _ = d.isocalendar()
        weeks.append(bacs_week(year, week, change))
        d += dt.timedelta(days=7)
    return json.dumps(weeks[::-1]).encode()


class Answers:
    """A folder of recorded answers for one run. The BACS answers unless a test says otherwise."""

    def __init__(self, folder, today=TODAY):
        self.folder, self.today, self.index = Path(folder), today, {}
        self.folder.mkdir(parents=True, exist_ok=True)
        self.bacs()

    def put(self, url, body=None, **entry):
        if body is not None:
            name = "answer-%d" % len(self.index)
            (self.folder / name).write_bytes(body)
            entry = {"file": name}
        self.index[url] = entry
        return self

    def cve(self, asset_day=None, **kw):
        asset_day = asset_day or self.today
        asset = t.CVE_ASSET.format(day=asset_day.isoformat())
        return self.put(t.CVE_URL.format(asset=asset), cve_zip(asset_day - dt.timedelta(days=1), **kw))

    def kev(self, url=t.KEV_URLS[0]):
        return self.put(url, kev_catalogue(self.today - dt.timedelta(days=1)))

    def bacs(self, body=None, **entry):
        if entry:
            return self.put(t.BACS_URL, **entry)
        return self.put(t.BACS_URL, body if body is not None else bacs_file(self.today))

    def leak(self, start, body=None):
        end = self.today - dt.timedelta(days=1)
        for first, last in t.months(start, end):
            self.put(t.LEAK_URL.format(start=first.isoformat(), end=last.isoformat()), body if body is not None else leak_posts(first, last))
        return self

    def web(self):
        (self.folder / "index.json").write_text(json.dumps(self.index))
        return t.Recorded(self.folder)


class Extract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.floors = (t.CVE_MIN_PUBLISHED, t.KEV_MIN_ENTRIES)
        t.CVE_MIN_PUBLISHED, t.KEV_MIN_ENTRIES = 1000, 100
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        answers = Answers(cls.root / "first-answers").cve().kev().leak(t.LEAK_HISTORY_START)
        cls.first_web = answers.web()
        cls.files, cls.problems, cls.failed = t.run(cls.first_web, TODAY, NOW, None, cls.root)
        t.write_files(cls.files, cls.root / "first")

    @classmethod
    def tearDownClass(cls):
        t.CVE_MIN_PUBLISHED, t.KEV_MIN_ENTRIES = cls.floors
        cls.tmp.cleanup()

    def next_day(self, name, prepare):
        """A run on the day after the first one, with the first run as the last run."""
        today = TODAY + dt.timedelta(days=1)
        answers = Answers(self.root / (name + "-answers"), today)
        prepare(answers)
        web = answers.web()
        previous = t.load_previous(self.root / "first")
        self.assertIsNotNone(previous)
        files, problems, failed = t.run(web, today, "2026-12-14T06:40:00Z", previous, self.root)
        t.write_files(files, self.root / name)
        self.assertEqual(t.check(self.root / name), [])
        return files, problems, failed, web

    def refresh_start(self, today):
        return today - dt.timedelta(days=t.LEAK_REFRESH_DAYS)

    # ---- the first run

    def test_first_run_is_clean(self):
        self.assertEqual(self.problems, [])
        self.assertFalse(self.failed)
        self.assertEqual(t.check(self.root / "first"), [])

    def test_figures_are_the_expected_ones(self):
        signals = self.files["signals.json"]
        if os.environ.get("UPDATE_EXPECTED"):
            EXPECTED.parent.mkdir(exist_ok=True)
            EXPECTED.write_text(json.dumps(signals, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        self.assertEqual(signals, json.loads(EXPECTED.read_text(encoding="utf-8")))

    def test_nothing_a_source_wrote_reaches_a_file(self):
        for name in ("signals.json", "series.json", "leak-groups.json"):
            text = (self.root / "first" / name).read_text(encoding="utf-8")
            for word in SOURCE_WORDS:
                self.assertNotIn(word.lower(), text.lower().replace("scripts/build_threat_extract.py", ""), "%s holds %r" % (name, word))
            self.assertNotIn("<", text)

    def test_counts(self):
        series = {s["id"]: s for s in self.files["series.json"]["series"]}
        end = TODAY - dt.timedelta(days=1)
        for s in series.values():
            if s["source"] != "bacs":
                self.assertEqual(s["end"], end.isoformat())
            self.assertEqual(len(s["values"]), (dt.date.fromisoformat(s["end"]) - t.SERIES_START).days + 1)
        # 1 January 2023 has two published records in the made-up list; the rejected and the broken one are left out
        self.assertEqual(series["cve_published"]["values"][0], 1 + dt.date(2023, 1, 1).toordinal() % 3)
        cve = next(s for s in self.files["signals.json"]["sources"] if s["id"] == "cve_list")
        self.assertEqual(cve["records"] - cve["records_published"], 2)
        # every catalogue entry lands in exactly one kind of system
        kinds = [series["kev_" + c]["values"] for c in t.EXPOSURE_CLASSES + ("other",)]
        self.assertEqual([sum(v) for v in zip(*kinds)], series["kev_added"]["values"])
        self.assertGreater(sum(series["kev_other"]["values"]), 0)

    def test_young_groups(self):
        series = {s["id"]: s["values"] for s in self.files["series.json"]["series"]}
        at = lambda d: (d - t.SERIES_START).days
        # the group that starts on 1 May 2024 posts twice a day and is young for 180 days
        self.assertEqual(series["leak_posts_young"][at(dt.date(2024, 4, 30))], 0)
        self.assertEqual(series["leak_posts_young"][at(dt.date(2024, 5, 1))], 2)
        self.assertEqual(series["leak_posts_young"][at(dt.date(2024, 5, 1) + dt.timedelta(days=179))], 2)
        self.assertEqual(series["leak_posts_young"][at(dt.date(2024, 5, 1) + dt.timedelta(days=180))], 0)
        # the group with markup for a name is counted, under a hash
        self.assertEqual(series["leak_posts_young"][at(dt.date(2026, 10, 1))], 5)
        self.assertEqual(len(self.files["leak-groups.json"]["first_seen"]), 4)
        self.assertEqual(self.files["leak-groups.json"]["first_seen"][t.group_key("GammaGang ")], "2024-05-01")

    def test_due_days_and_triage(self):
        kev = self.files["signals.json"]["kev"]
        by_year = {y["year"]: y for y in kev["due_days"]["by_year"]}
        self.assertEqual(by_year[2025]["median"], 21)
        self.assertEqual(by_year[2025]["share_three_days_or_less"], 0)
        self.assertEqual(kev["due_days"]["median"], 3)
        self.assertEqual(kev["triage"]["first_flagged"][:7], "2026-06")
        self.assertLessEqual(kev["triage"]["window_28"]["flagged"], kev["triage"]["window_28"]["entries"])

    def test_status_follows_the_reference(self):
        for m in self.files["signals.json"]["metrics"]:
            if "reference" not in m:
                self.assertEqual(m["status"], "none")
                continue
            ref = m["reference"]
            self.assertEqual(ref["windows"], 1069)
            self.assertEqual(m["status"], t.status(m["value"], ref))
        cve = self.files["signals.json"]["metrics"][0]
        self.assertEqual(cve["status"], "above_max")   # the made-up list grows by four records a day from June 2026
        self.assertTrue(cve["monthly"][-1]["partial"])
        self.assertNotIn("partial", cve["monthly"][-2])

    # ---- the next day

    def test_next_day_reads_only_the_last_weeks(self):
        def prepare(a):
            a.cve().kev().leak(self.refresh_start(a.today))
        files, problems, failed, web = self.next_day("second", prepare)
        self.assertEqual((problems, failed), ([], False))
        self.assertEqual(sum(1 for url in web.asked if "ransomlook" in url), 2)
        old = {s["id"]: s["values"] for s in self.files["series.json"]["series"]}
        new = {s["id"]: s["values"] for s in files["series.json"]["series"]}
        for key in old:
            self.assertEqual(new[key][:len(old[key])], old[key], key)
            # a day more for the daily counts, and the same weeks on a Monday for the weekly ones
            self.assertEqual(len(new[key]), len(old[key]) + (0 if key.startswith("ch_") else 1))

    def test_error_page_keeps_the_last_figures(self):
        def prepare(a):
            a.cve().kev().leak(self.refresh_start(a.today), b"<html><body><h1>502 Bad Gateway</h1></body></html>")
        files, problems, failed, _ = self.next_day("error-page", prepare)
        self.assertEqual(len(problems), 1)
        self.assertFalse(failed)
        source = next(s for s in files["signals.json"]["sources"] if s["id"] == "ransomlook")
        self.assertEqual((source["status"], source["stale_since"], source["latest_data"]), ("stale", "2026-12-14", "2026-12-12"))
        old = next(m for m in self.files["signals.json"]["metrics"] if m["id"] == "leak_posts")
        new = next(m for m in files["signals.json"]["metrics"] if m["id"] == "leak_posts")
        self.assertEqual(new, old)
        fresh = next(m for m in files["signals.json"]["metrics"] if m["id"] == "cve_published")
        self.assertEqual(fresh["window"]["end"], "2026-12-13")
        self.assertEqual(files["leak-groups.json"]["first_seen"], self.files["leak-groups.json"]["first_seen"])

    def test_empty_list_is_not_a_count_of_zero(self):
        def prepare(a):
            a.cve().kev().leak(self.refresh_start(a.today), b"[]")
        files, problems, failed, _ = self.next_day("empty", prepare)
        self.assertIn("empty answer", problems[0])
        new = next(m for m in files["signals.json"]["metrics"] if m["id"] == "leak_posts")
        self.assertGreater(new["value"], 0)

    def test_a_source_that_does_not_answer(self):
        def prepare(a):
            a.cve().leak(self.refresh_start(a.today))
            for url in t.KEV_URLS:
                a.put(url, error="timeout")
        files, problems, failed, _ = self.next_day("no-kev", prepare)
        self.assertIn("cisa_kev", problems[0])
        self.assertEqual(files["signals.json"]["kev"], self.files["signals.json"]["kev"])
        self.assertEqual(files["signals.json"]["exposure"], self.files["signals.json"]["exposure"])

    def test_the_mirror_answers_when_cisa_does_not(self):
        def prepare(a):
            a.cve().leak(self.refresh_start(a.today)).put(t.KEV_URLS[0], status=403).kev(t.KEV_URLS[1])
        files, problems, failed, _ = self.next_day("mirror", prepare)
        self.assertEqual(problems, [])

    def test_yesterdays_cve_file_while_todays_is_not_out(self):
        def prepare(a):
            a.cve(a.today - dt.timedelta(days=1)).kev().leak(self.refresh_start(a.today))
        files, problems, failed, _ = self.next_day("yesterday", prepare)
        self.assertEqual(problems, [])
        source = next(s for s in files["signals.json"]["sources"] if s["id"] == "cve_list")
        self.assertEqual((source["status"], source["latest_data"]), ("fresh", "2026-12-12"))

    def test_changed_history_fails_the_run_and_keeps_the_last_figures(self):
        def prepare(a):
            a.cve(thin_2024=True).kev().leak(self.refresh_start(a.today))
        files, problems, failed, _ = self.next_day("thin", prepare)
        self.assertTrue(failed)
        self.assertIn("2023 to 2025", problems[0])
        old = next(m for m in self.files["signals.json"]["metrics"] if m["id"] == "cve_published")
        new = next(m for m in files["signals.json"]["metrics"] if m["id"] == "cve_published")
        self.assertEqual(new, old)

    def test_a_maintainer_can_accept_changed_history(self):
        today = TODAY + dt.timedelta(days=1)
        answers = Answers(self.root / "accept-answers", today).cve(thin_2024=True).kev().leak(self.refresh_start(today))
        previous = t.load_previous(self.root / "first")
        files, problems, failed = t.run(answers.web(), today, NOW, previous, self.root, accept_changed_history=True)
        self.assertEqual((problems, failed), ([], False))
        old = next(m for m in self.files["signals.json"]["metrics"] if m["id"] == "cve_published")
        new = next(m for m in files["signals.json"]["metrics"] if m["id"] == "cve_published")
        self.assertLess(new["reference"]["median"], old["reference"]["median"])

    def test_three_days_stale_fails_the_run(self):
        folder = self.root / "stale-three"
        files = copy.deepcopy(self.files)
        source = next(s for s in files["signals.json"]["sources"] if s["id"] == "ransomlook")
        source.update(status="stale", stale_since="2026-12-11")
        t.write_files(files, folder)
        previous = t.load_previous(folder)
        answers = Answers(self.root / "stale-three-answers", TODAY + dt.timedelta(days=1)).cve().kev()
        _, problems, failed = t.run(answers.web(), TODAY + dt.timedelta(days=1), NOW, previous, self.root)
        self.assertTrue(failed)
        self.assertEqual(len(problems), 1)

    def test_first_run_needs_every_source(self):
        web = Answers(self.root / "no-leak-answers").cve().kev().web()
        with self.assertRaises(SystemExit):
            t.run(web, TODAY, NOW, None, self.root)

    # ---- the BACS's weekly reports

    def national(self, files):
        return {m["id"]: m for m in files["signals.json"]["national"][0]["metrics"]}

    def test_weekly_counts_stand_on_the_last_day_of_their_week(self):
        series = {s["id"]: s for s in self.files["series.json"]["series"]}
        at = lambda d: (d - t.SERIES_START).days
        # The run is on Sunday 13 December 2026. Week 50 ends that day and week 49 on 6 December.
        self.assertEqual(series["ch_reports"]["end"], "2026-12-06")
        self.assertEqual(sum(series["ch_reports"]["values"][:at(dt.date(2024, 1, 7))]), 0)
        for year, week in ((2024, 1), (2025, 52), (2026, 1), (2026, 49)):
            last = dt.date.fromisocalendar(year, week, 7)
            reports, attack = bacs_reports(year, week)
            self.assertEqual(series["ch_reports"]["values"][at(last)], reports, (year, week))
            self.assertEqual(series["ch_attack_reports"]["values"][at(last)], attack, (year, week))
            self.assertEqual(sum(series["ch_reports"]["values"][at(last) - 6:at(last)]), 0)

    def test_four_weeks_against_the_years_the_file_covers(self):
        national = self.files["signals.json"]["national"]
        self.assertEqual([(n["country"], n["source"], n["unlisted"]) for n in national], [("CH", "bacs", 0)])
        self.assertEqual(national[0]["reference_period"], {"start": "2024-01-01", "end": "2025-12-31"})
        weeks = [bacs_reports(2026, w) for w in (46, 47, 48, 49)]
        for mid, part in (("ch_reports", 0), ("ch_attack_reports", 1)):
            m = self.national(self.files)[mid]
            self.assertEqual(m["window"], {"days": 28, "start": "2026-11-09", "end": "2026-12-06"})
            self.assertEqual(m["value"], sum(w[part] for w in weeks))
            # every run of four full weeks inside 2024 and 2025: 49 of them end in 2024 and 52 in 2025
            self.assertEqual(m["reference"]["windows"], 101)
            self.assertEqual(m["status"], t.status(m["value"], m["reference"]))
            self.assertEqual((m["four_weeks"][0]["end"], m["four_weeks"][-1]), ("2024-01-28", {"end": "2026-12-06", "value": m["value"]}))
        # the made-up file has twenty more attack reports a week from week 40 of 2026
        self.assertEqual(self.national(self.files)["ch_attack_reports"]["status"], "above_max")
        source = next(s for s in self.files["signals.json"]["sources"] if s["id"] == "bacs")
        self.assertEqual((source["class"], source["status"], source["latest_data"]), ("confirmed", "fresh", "2026-12-06"))

    def test_a_week_counts_from_the_tuesday_after_it_ends(self):
        ends = {}
        for today in (dt.date(2026, 12, 13), dt.date(2026, 12, 14), dt.date(2026, 12, 15), dt.date(2026, 12, 21), dt.date(2026, 12, 22)):
            web = Answers(self.root / ("settle-%s" % today), today).web()
            ends[today.isoformat()] = t.collect_bacs(web, today)["source"]["latest_data"]
        self.assertEqual(ends, {"2026-12-13": "2026-12-06", "2026-12-14": "2026-12-06", "2026-12-15": "2026-12-13",
                                "2026-12-21": "2026-12-13", "2026-12-22": "2026-12-20"})

    def test_the_bacs_does_not_answer_and_keeps_its_last_figures(self):
        def prepare(a):
            a.cve().kev().leak(self.refresh_start(a.today)).bacs(b"<html><body>Wartungsarbeiten</body></html>")
        files, problems, failed, _ = self.next_day("no-bacs", prepare)
        self.assertEqual((len(problems), failed), (1, False))
        self.assertIn("bacs", problems[0])
        source = next(s for s in files["signals.json"]["sources"] if s["id"] == "bacs")
        self.assertEqual((source["status"], source["stale_since"], source["latest_data"]), ("stale", "2026-12-14", "2026-12-06"))
        self.assertEqual(files["signals.json"]["national"], self.files["signals.json"]["national"])

    def test_a_first_run_without_the_bacs_leaves_switzerland_out(self):
        answers = Answers(self.root / "never-answers").cve().kev().leak(t.LEAK_HISTORY_START).bacs(error="timeout")
        files, problems, failed = t.run(answers.web(), TODAY, NOW, None, self.root)
        self.assertTrue(failed)
        self.assertEqual(len(problems), 1)
        self.assertIn("left out", problems[0])
        self.assertEqual([s["id"] for s in files["signals.json"]["sources"]], ["cve_list", "cisa_kev", "ransomlook"])
        self.assertEqual(files["signals.json"]["national"], [])
        self.assertEqual(len(files["series.json"]["series"]), 12)
        self.assertEqual(files["signals.json"]["metrics"], self.files["signals.json"]["metrics"])
        t.write_files(files, self.root / "never")
        self.assertEqual(t.check(self.root / "never"), [])

    def test_a_run_from_before_the_bacs_was_read_is_taken_as_the_last_run(self):
        # The files as the script wrote them before it read the BACS: three sources and no national figures.
        files = copy.deepcopy(self.files)
        signals = files["signals.json"]
        signals["schema_version"] = files["series.json"]["schema_version"] = files["leak-groups.json"]["schema_version"] = "1.0.0"
        signals["sources"] = [s for s in signals["sources"] if s["id"] != "bacs"]
        del signals["national"]
        files["series.json"]["series"] = [s for s in files["series.json"]["series"] if s["source"] != "bacs"]
        t.write_files(files, self.root / "before")
        previous = t.load_previous(self.root / "before")
        self.assertIsNotNone(previous)
        today = TODAY + dt.timedelta(days=1)
        answers = Answers(self.root / "before-answers", today).cve().kev().leak(self.refresh_start(today))
        files, problems, failed = t.run(answers.web(), today, NOW, previous, self.root)
        self.assertEqual((problems, failed), ([], False))
        self.assertEqual(self.national(files)["ch_reports"], self.national(self.files)["ch_reports"])

    def test_a_week_that_cannot_be_read_is_not_a_count(self):
        def no_count(year, week, lines):
            return [(m, s, {"done": "many"}) if (year, week, m) == (2025, 10, "Spam") else (m, s, c) for m, s, c in lines]

        def renamed(year, week, lines):
            return [("Phishing attempts" if m == "Phishing" and year == 2026 else m, s, c) for m, s, c in lines]

        whole = json.loads(bacs_file(TODAY))
        cases = {
            "an error page": b"<html><body><h1>503</h1></body></html>",
            "an empty list": b"[]",
            "a count that is no number": bacs_file(TODAY, no_count),
            "a week left out": json.dumps(whole[:30] + whole[31:]).encode(),
            "a week named twice": json.dumps(whole + whole[:1]).encode(),
            "a week named in another form": json.dumps([dict(w, date={"en": "KW 1/2024"}) if i == 0 else w for i, w in enumerate(whole)]).encode(),
            "a file that starts in 2025": json.dumps(whole[:-60]).encode(),
            "a category the lists do not have": bacs_file(TODAY, renamed),
            "no week for a month": bacs_file(TODAY - dt.timedelta(days=35)),
        }
        for name, body in cases.items():
            web = Answers(self.root / ("bad-bacs-" + name.replace(" ", "-"))).bacs(body).web()
            with self.assertRaises(t.SourceError, msg=name):
                t.collect_bacs(web, TODAY)

    def test_a_few_reports_in_a_new_category_are_counted_and_shown(self):
        def new_category(year, week, lines):
            return lines + [("Quantum fraud", "new in 2026", {"done": 1})] if year == 2026 else lines
        got = t.collect_bacs(Answers(self.root / "new-category").bacs(bacs_file(TODAY, new_category)).web(), TODAY)
        self.assertEqual(got["national"], {"CH": {"unlisted": 4}})
        self.assertEqual(got["series"]["ch_reports"]["values"][-1], bacs_reports(2026, 49)[0] + 1)
        self.assertEqual(got["series"]["ch_attack_reports"]["values"][-1], bacs_reports(2026, 49)[1])

    # ---- the check the publishing job runs

    def tampered(self, name, change):
        folder = self.root / name
        files = copy.deepcopy(self.files)
        change(files)
        t.write_files(files, folder)
        return t.check(folder)

    def test_check_finds_a_changed_figure(self):
        def change(files):
            files["signals.json"]["metrics"][0]["value"] += 1
        self.assertTrue(any("differ" in p for p in self.tampered("changed", change)))

    def test_check_finds_markup_and_fields_the_schema_does_not_name(self):
        def markup(files):
            files["signals.json"]["sources"][2]["name"] = "RansomLook <img src=x>"
        self.assertTrue(self.tampered("markup", markup))

        def field(files):
            files["signals.json"]["metrics"][3]["top_group"] = "alphalocker"
        self.assertTrue(any("top_group" in p for p in self.tampered("field", field)))

        def name(files):
            files["leak-groups.json"]["first_seen"]["alphalocker"] = "2021-01-01"
        self.assertTrue(self.tampered("name", name))

    def test_check_finds_changed_national_figures(self):
        def figure(files):
            files["signals.json"]["national"][0]["metrics"][0]["value"] += 1
        self.assertTrue(any("national" in p for p in self.tampered("national-figure", figure)))

        def weekday(files):
            series = next(s for s in files["series.json"]["series"] if s["id"] == "ch_reports")
            series["values"][-2] = 1
        self.assertTrue(any("last of a week" in p for p in self.tampered("national-weekday", weekday)))

        def half(files):
            files["series.json"]["series"].pop()
        self.assertTrue(self.tampered("national-half", half))

        def unnamed(files):
            files["signals.json"]["sources"].pop()
        self.assertTrue(self.tampered("national-unnamed", unnamed))

    def test_check_finds_a_series_cut_short(self):
        def change(files):
            files["series.json"]["series"][0]["values"].pop()
        self.assertTrue(self.tampered("short", change))

    def test_check_refuses_a_number_json_does_not_have(self):
        folder = self.root / "nan"
        t.write_files(self.files, folder)
        path = folder / "signals.json"
        path.write_text(path.read_text().replace('"ratio_to_median": ', '"ratio_to_median": NaN, "x": ', 1))
        self.assertTrue(t.check(folder))


class CommandLine(unittest.TestCase):
    """The script as the workflow runs it, in a folder of its own."""

    def setUp(self):
        self.floors = (t.CVE_MIN_PUBLISHED, t.KEV_MIN_ENTRIES)
        t.CVE_MIN_PUBLISHED, t.KEV_MIN_ENTRIES = 1000, 100
        self.tmp = tempfile.TemporaryDirectory()
        self.before = os.getcwd()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.before)
        t.CVE_MIN_PUBLISHED, t.KEV_MIN_ENTRIES = self.floors
        self.tmp.cleanup()

    def test_collect_then_check(self):
        Answers(Path("answers")).cve().kev().leak(t.LEAK_HISTORY_START).web()
        run = ["collect", "--out", "out", "--recorded", "answers", "--today", TODAY.isoformat(), "--now", NOW]
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(t.main(run), 0)
            self.assertEqual(t.main(["check", "out"]), 0)
        self.assertIn("cve_published", said.getvalue())
        self.assertEqual(json.loads(Path("out", "signals.json").read_text(encoding="utf-8")), json.loads(EXPECTED.read_text(encoding="utf-8")))

    def test_a_run_falls_back_on_the_folder_of_the_last_run(self):
        Answers(Path("answers")).cve().kev().leak(t.LEAK_HISTORY_START).web()
        first = ["collect", "--out", "previous", "--recorded", "answers", "--today", TODAY.isoformat(), "--now", NOW]
        tomorrow = TODAY + dt.timedelta(days=1)
        Answers(Path("answers-2"), tomorrow).cve().kev().web()
        second = ["collect", "--out", "out", "--previous", "previous", "--recorded", "answers-2", "--today", tomorrow.isoformat(), "--now", NOW]
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(t.main(first), 0)
            self.assertEqual(t.main(second), 0)
        self.assertIn("STALE: ransomlook", said.getvalue())

    def test_a_folder_outside_the_working_folder_is_refused(self):
        inside = os.path.join(os.path.realpath(self.tmp.name), "out")
        self.assertEqual(t.working_path("out"), inside)
        self.assertEqual(t.working_path("./a/../out"), inside)
        self.assertIsNone(t.working_path(None))
        os.symlink(os.path.dirname(os.path.realpath(self.tmp.name)), "way-out")
        for outside in ("..", "../elsewhere", "/etc", os.path.dirname(os.path.realpath(self.tmp.name)), "way-out/elsewhere", "."):
            with self.assertRaises(SystemExit, msg=outside):
                t.working_path(outside)
        for arguments in (["check", "/etc"], ["collect", "--out", "../out", "--recorded", "answers"]):
            with self.assertRaises(SystemExit, msg=str(arguments)):
                t.main(arguments)


class Parts(unittest.TestCase):
    def test_quantile_is_the_inclusive_method(self):
        for values in ([1, 2, 3, 4], [5, 1, 9, 9, 2, 7, 3], list(range(1, 1070)), [4, 4, 4]):
            ordered = sorted(values)
            cuts = statistics.quantiles(ordered, n=4, method="inclusive")
            for q, want in zip((0.25, 0.5, 0.75), cuts):
                self.assertAlmostEqual(t.quantile(ordered, q), want)

    def test_status(self):
        ref = {"p25": 10, "median": 15, "p75": 20, "max": 30}
        self.assertEqual([t.status(v, ref) for v in (9, 10, 20, 21, 30, 31)], ["below", "within", "within", "above", "above", "above_max"])

    def test_months(self):
        got = t.months(dt.date(2026, 11, 9), dt.date(2026, 12, 13))
        self.assertEqual(got, [(dt.date(2026, 11, 9), dt.date(2026, 11, 30)), (dt.date(2026, 12, 1), dt.date(2026, 12, 13))])

    def test_day(self):
        self.assertEqual(t.day("2026-02-28"), dt.date(2026, 2, 28))
        for bad in ("2026-02-30", "2026-2-3", "26-02-03", "", None, 20260203, "2026-02-03T00:00:00"):
            self.assertIsNone(t.day(bad))

    def test_validate_knows_its_limits(self):
        with self.assertRaises(ValueError):
            t.validate({}, {"type": "object", "patternProperties": {}})
        schema = {"type": "object", "additionalProperties": False, "required": ["a"],
                  "properties": {"a": {"$ref": "#/$defs/n", "maximum": 5}}, "$defs": {"n": {"type": "integer", "minimum": 1}}}
        self.assertEqual(t.validate({"a": 3}, schema), [])
        for bad in ({"a": 0}, {"a": 6}, {"a": True}, {"a": 1.5}, {"a": 3, "b": 1}, {}, []):
            self.assertTrue(t.validate(bad, schema), bad)

    def test_rules_sort_known_products(self):
        rules = t.load_exposure_rules()
        examples = {
            ("Fortinet", "FortiOS"): "edge", ("Ivanti", "Connect Secure"): "edge", ("Citrix", "NetScaler ADC"): "edge",
            ("Microsoft", "Exchange Server"): "edge", ("Cisco", "IOS XE"): "edge",
            ("WordPress", "Plugin"): "web", ("Adobe", "ColdFusion"): "web", ("Apache", "Tomcat"): "web",
            ("JetBrains", "TeamCity"): "devai", ("Vite", "Vite"): "devai", ("Langflow", "Langflow"): "devai",
            ("SAP", "NetWeaver"): "enterprise", ("VMware", "vCenter Server"): "enterprise", ("Microsoft", "SharePoint"): "enterprise",
            ("Microsoft", "Windows"): "os", ("Apple", "Multiple Products"): "os", ("Google", "Chromium V8"): "os",
            ("Siemens", "SIMATIC"): "ot", ("Hikvision", "Multiple Cameras"): "ot",
            ("Apple", "iOS and iPadOS"): "os", ("Cisco", "IOS and IOS XE"): "edge", ("Samba", "Samba"): "os",
            ("SolarWinds", "Web Help Desk"): "enterprise", ("SolarView", "Compact"): "ot", ("Samsung", "MagicINFO 9 Server"): "enterprise",
            ("Edimax", "IC-7100 IP Camera"): "ot", ("D-Link", "DIR-859 Router"): "edge", ("Aviatrix", "Controllers"): "edge",
            ("Wing FTP Server", "Wing FTP Server"): "enterprise", ("Craft CMS", "Craft CMS"): "web",
            ("Acme", "Widget"): "other",
        }
        for (vendor, product), want in examples.items():
            self.assertEqual(t.exposure_class(rules, vendor, product), want, "%s %s" % (vendor, product))

    def test_keywords_match_whole_words(self):
        """A keyword found inside another word sorted these wrongly until 25 December 2026:
        'ics' in Graphics and Analytics, 'ray' in Liferay, 'ios' in Nagios, 'solar' in Solaris."""
        rules = t.load_exposure_rules()
        for (vendor, product), want in {
            ("Arm", "Mali Graphics Processing Unit (GPU)"): "os", ("Hitachi Vantara", "Pentaho Business Analytics (BA) Server"): "enterprise",
            ("Liferay", "Portal and DXP"): "web", ("Nagios", "Nagios XI"): "web", ("Oracle", "Solaris"): "enterprise", ("MariaDB", "MariaDB"): "devai",
        }.items():
            self.assertEqual(t.exposure_class(rules, vendor, product), want, "%s %s" % (vendor, product))

    def test_industry_keywords(self):
        """Hospitality is not a hospital, a tool is not a utility, and finance is also written 'financial, energy'."""
        rules = json.loads((t.CURATED / "sector-rules.json").read_text(encoding="utf-8"))
        described = {
            "G0001": "Targeted the hospitality and retail sectors.", "G0002": "Encrypted the files of hospitals.",
            "G0003": "Known for novel malware families and utilities.", "G0004": "Targeted companies in the utilities industries.",
            "G0005": "Targeted the financial, energy and mining sectors.", "G0006": "Acts for financial gain.",
        }
        found = {s["id"]: [g["id"] for g in s["groups"]] for s in t.groups_by_sector(rules, described)}
        self.assertEqual(found, {"fs": ["G0005"], "energy": ["G0004", "G0005"], "health": ["G0002"], "retail": ["G0001"]})


if __name__ == "__main__":
    unittest.main()
