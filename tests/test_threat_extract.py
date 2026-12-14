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
SOURCE_WORDS = ("Example Victim", "script", "alert(", "onion", "alphalocker", "betacrew", "stolen payroll")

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


class Answers:
    """A folder of recorded answers for one run."""

    def __init__(self, folder, today=TODAY):
        self.folder, self.today, self.index = Path(folder), today, {}
        self.folder.mkdir(parents=True, exist_ok=True)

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
            self.assertEqual(s["end"], end.isoformat())
            self.assertEqual(len(s["values"]), (end - t.SERIES_START).days + 1)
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
            self.assertEqual(len(new[key]), len(old[key]) + 1)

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
            ("Acme", "Widget"): "other",
        }
        for (vendor, product), want in examples.items():
            self.assertEqual(t.exposure_class(rules, vendor, product), want, "%s %s" % (vendor, product))


if __name__ == "__main__":
    unittest.main()
