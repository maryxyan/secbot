from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

import secbot

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
WEBHOOK = "https://hooks.slack.test/services/T000/B000/SECRETTOKEN"


def fixture_json(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def advisory(identifier: str = "CVE-2026-0001", **overrides) -> secbot.Advisory:
    base = secbot.Advisory(
        identifier=identifier,
        title="Example vulnerability",
        product="PHP",
        cvss=8.1,
        published=datetime(2026, 1, 1, tzinfo=timezone.utc),
        summary="Example summary.",
        url=f"https://example.test/{identifier}",
        source="NVD",
        verify_installed_package=True,
    )
    return replace(base, **overrides)


def product(name: str = "PHP", **overrides) -> secbot.Product:
    defaults = dict(
        name=name,
        cpe_prefixes=("cpe:2.3:a:php:php:",),
        keywords=("PHP",),
    )
    defaults.update(overrides)
    return secbot.Product(**defaults)


class FakeResponse:
    def __init__(self, payload=None, content=b"", status=200, headers=None):
        self._payload = payload
        self.content = content
        self.status_code = status
        self.headers = headers or {}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class VersionTests(unittest.TestCase):
    def test_partial_range_inside_branch_overlaps(self) -> None:
        self.assertTrue(
            secbot.branch_overlaps(
                "8.3", start_including="8.3.5", end_including="8.3.12"
            )
        )

    def test_range_fixed_before_branch_does_not_overlap(self) -> None:
        self.assertFalse(secbot.branch_overlaps("8.3", end_excluding="8.3.0"))
        self.assertFalse(secbot.branch_overlaps("8.3", end_excluding="8.2.30"))

    def test_range_starting_after_branch_does_not_overlap(self) -> None:
        self.assertFalse(secbot.branch_overlaps("8.3", start_including="8.4.0"))

    def test_exact_version_in_branch(self) -> None:
        self.assertTrue(secbot.version_in_branch("8.3.4", "8.3"))
        self.assertFalse(secbot.version_in_branch("8.4.0", "8.3"))
        self.assertTrue(secbot.version_in_branch("10.11.6", "10.11"))
        self.assertFalse(secbot.version_in_branch("10.1.6", "10.11"))


class ProductMatchingTests(unittest.TestCase):
    def test_repository_config_loads_expected_products(self) -> None:
        names = {p.name for p in secbot.load_products(Path("products.yaml"))}
        for expected in ("Plesk", "DirectAdmin", "Exim", "Dovecot", "SolusVM", "Cisco NX-OS"):
            self.assertIn(expected, names)

    def test_cpe_match_is_preferred_and_branch_range_is_checked(self) -> None:
        config = [
            {
                "cpeMatch": [
                    {
                        "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "8.1",
                        "versionEndExcluding": "8.4",
                    }
                ]
            }
        ]
        match = secbot.match_product(product(branches=("8.2", "8.3")), "unrelated", config)
        self.assertTrue(match.affected)

    def test_branch_outside_range_is_rejected(self) -> None:
        config = [
            {
                "cpeMatch": [
                    {
                        "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "8.5",
                    }
                ]
            }
        ]
        self.assertFalse(
            secbot.match_product(product(branches=("8.5",)), "PHP", config).affected
        )

    def test_partial_range_inside_branch_is_a_match_with_fixed_version(self) -> None:
        config = [
            {
                "cpeMatch": [
                    {
                        "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "8.3.5",
                        "versionEndExcluding": "8.3.12",
                    }
                ]
            }
        ]
        match = secbot.match_product(product(branches=("8.3",)), "", config)
        self.assertTrue(match.affected)
        self.assertEqual(match.fixed_in, ("8.3.12",))

    def test_non_vulnerable_cpe_entries_are_ignored(self) -> None:
        config = [
            {
                "cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*"},
                    {"vulnerable": False, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"},
                ]
            }
        ]
        self.assertFalse(secbot.match_product(product(), "PHP app", config).affected)

    def test_keyword_fallback_matches_unanalyzed_cve(self) -> None:
        whmcs = secbot.Product("WHMCS", ("cpe:2.3:a:whmcs:whmcs:",), ("WHMCS",))
        self.assertTrue(secbot.match_product(whmcs, "WHMCS security update", []).affected)

    def test_keyword_is_ignored_once_nvd_lists_other_products(self) -> None:
        config = [{"cpeMatch": [{"criteria": "cpe:2.3:a:acme:gallery:*:*:*:*:*:*:*:*"}]}]
        text = "Acme Gallery plugin allows PHP object injection"
        self.assertFalse(secbot.match_product(product(), text, config).affected)

    def test_keywords_match_whole_words_only(self) -> None:
        cpanel = secbot.Product("cPanel/WHM", ("cpe:2.3:a:cpanel:cpanel:",), ("WHM",))
        self.assertFalse(secbot.match_product(cpanel, "WHMCS billing flaw", []).affected)
        self.assertTrue(secbot.match_product(cpanel, "cPanel & WHM flaw", []).affected)
        self.assertFalse(secbot.match_product(product(), "phpMyAdmin flaw", []).affected)

    def test_require_cpe_disables_keyword_fallback_in_nvd_path(self) -> None:
        match = secbot.match_product(product(), "PHP flaw", [], allow_keywords=False)
        self.assertFalse(match.affected)


class ConfigValidationTests(unittest.TestCase):
    def load(self, text: str):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "products.yaml"
            config.write_text(text, encoding="utf-8")
            return secbot.load_products(config)

    def test_rejects_malformed_cpe_values(self) -> None:
        with self.assertRaisesRegex(ValueError, "cpe must be a list of strings"):
            self.load("products:\n  - name: PHP\n    cpe:\n      - cpe:2.3:a:php:php:\n")

    def test_rejects_unknown_fields(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown field"):
            self.load('products:\n  - name: PHP\n    keywords: [PHP]\n    branchs: ["8.3"]\n')

    def test_rejects_duplicate_names(self) -> None:
        text = "products:\n  - name: PHP\n    keywords: [PHP]\n  - name: php\n    keywords: [PHP]\n"
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.load(text)

    def test_rejects_bad_cpe_prefix_and_branch_and_feed(self) -> None:
        with self.assertRaisesRegex(ValueError, "cpe prefix"):
            self.load('products:\n  - name: A\n    cpe: ["php:php"]\n')
        with self.assertRaisesRegex(ValueError, "branch"):
            self.load('products:\n  - name: A\n    keywords: [A]\n    branches: ["8.x"]\n')
        with self.assertRaisesRegex(ValueError, "https"):
            self.load('products:\n  - name: A\n    keywords: [A]\n    feeds: ["http://x.test/f"]\n')

    def test_rejects_non_boolean_flags_and_empty_matchers(self) -> None:
        with self.assertRaisesRegex(ValueError, "true or false"):
            self.load('products:\n  - name: A\n    keywords: [A]\n    kev_only: "yes"\n')
        with self.assertRaisesRegex(ValueError, "at least one"):
            self.load("products:\n  - name: A\n")


class CvssTests(unittest.TestCase):
    def test_prefers_v4_then_v31(self) -> None:
        cve = fixture_json("nvd_page.json")["vulnerabilities"][2]["cve"]
        score, vector = secbot.cvss_info(cve)
        self.assertEqual(score, 8.7)
        self.assertTrue(vector.startswith("CVSS:4.0/"))

    def test_unscored_returns_none(self) -> None:
        self.assertEqual(secbot.cvss_info({"metrics": {}}), (None, ""))

    def test_attack_summary(self) -> None:
        text = secbot.attack_summary("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(
            text, "Remotely exploitable, no authentication, no user interaction"
        )
        self.assertEqual(secbot.attack_summary("CVSS:3.1/AV:L/PR:H/UI:R"), "")


class QualifiesTests(unittest.TestCase):
    def test_rules(self) -> None:
        self.assertTrue(secbot.qualifies(advisory(cvss=7.0)))
        self.assertFalse(secbot.qualifies(advisory(cvss=6.9)))
        self.assertFalse(secbot.qualifies(advisory(cvss=None)))
        self.assertTrue(secbot.qualifies(advisory(cvss=None, in_kev=True)))
        self.assertTrue(secbot.qualifies(advisory(cvss=None, vendor_security=True)))

    def test_epss_rescues_mid_severity_only_with_high_probability(self) -> None:
        self.assertTrue(secbot.qualifies(advisory(cvss=5.3, epss=0.6)))
        self.assertFalse(secbot.qualifies(advisory(cvss=5.3, epss=0.1)))
        self.assertFalse(secbot.qualifies(advisory(cvss=3.0, epss=0.9)))


class FetcherTests(unittest.TestCase):
    def test_nvd_fixture_matches_only_real_product_hits(self) -> None:
        products = secbot.load_products(Path("products.yaml"))
        with patch.object(
            secbot.SESSION, "get", return_value=FakeResponse(fixture_json("nvd_page.json"))
        ):
            found = secbot.fetch_nvd(products, NOW - timedelta(days=1), NOW, None)
        by_id = {a.identifier: a for a in found}

        self.assertIn("CVE-2026-1001", by_id)  # PHP 8.3 range
        self.assertEqual(by_id["CVE-2026-1001"].fixed_in, ("8.3.15",))
        self.assertEqual(by_id["CVE-2026-1001"].service, "Web stack")
        self.assertNotIn("CVE-2026-1002", by_id)  # plugin that only mentions PHP
        self.assertEqual(by_id["CVE-2026-1003"].cvss, 8.7)
        self.assertEqual(by_id["CVE-2026-1003"].product, "cPanel/WHM")
        self.assertIsNone(by_id["CVE-2026-1004"].cvss)  # keyword match, unanalyzed
        self.assertEqual(by_id["CVE-2026-1004"].product, "Plesk")
        self.assertIn("CVE-2026-1005", by_id)  # 5.3 stays a candidate for EPSS

    def test_nvd_ignores_old_cves_and_rejected(self) -> None:
        page = fixture_json("nvd_page.json")
        page["vulnerabilities"][0]["cve"]["published"] = "2025-01-01T00:00:00.000"
        page["vulnerabilities"][2]["cve"]["vulnStatus"] = "Rejected"
        with patch.object(secbot.SESSION, "get", return_value=FakeResponse(page)):
            found = secbot.fetch_nvd(
                secbot.load_products(Path("products.yaml")), NOW - timedelta(days=1), NOW, None
            )
        ids = {a.identifier for a in found}
        self.assertNotIn("CVE-2026-1001", ids)
        self.assertNotIn("CVE-2026-1003", ids)

    def test_nvd_paginates_and_clamps_window(self) -> None:
        first = {"totalResults": 3, "vulnerabilities": [{"cve": {"id": "CVE-1"}}, {"cve": {"id": "CVE-2"}}]}
        second = {"totalResults": 3, "vulnerabilities": [{"cve": {"id": "CVE-3"}}]}
        get = MagicMock(side_effect=[FakeResponse(first), FakeResponse(second)])
        with patch.object(secbot.SESSION, "get", get), patch.object(secbot, "_sleep") as sleep:
            secbot.fetch_nvd([product()], NOW - timedelta(days=400), NOW, "key")
        self.assertEqual(get.call_count, 2)
        self.assertEqual(get.call_args_list[1].kwargs["params"]["startIndex"], 2)
        window = get.call_args_list[0].kwargs["params"]
        self.assertEqual(window["lastModStartDate"], secbot.nvd_timestamp(NOW - secbot.NVD_MAX_WINDOW))
        self.assertEqual(get.call_args_list[0].kwargs["headers"]["apiKey"], "key")
        sleep.assert_called_once_with(0.7)

    def test_kev_matches_vendor_and_product_names_not_descriptions(self) -> None:
        products = secbot.load_products(Path("products.yaml"))
        with patch.object(
            secbot.SESSION, "get", return_value=FakeResponse(fixture_json("kev.json"))
        ):
            found = secbot.fetch_kev(products, NOW - timedelta(days=2))
        by_id = {a.identifier: a for a in found}
        self.assertIn("CVE-2026-2001", by_id)
        self.assertTrue(by_id["CVE-2026-2001"].in_kev)
        self.assertEqual(by_id["CVE-2026-2004"].product, "Linux kernel")
        self.assertNotIn("CVE-2026-2002", by_id)  # Juniper
        self.assertNotIn("CVE-2026-2003", by_id)  # description mentions PHP and cPanel
        self.assertNotIn("CVE-2020-0001", by_id)  # outside window

    def test_kev_catches_entries_added_later_on_the_same_day_as_last_run(self) -> None:
        products = [product()]
        last_run = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)  # 08:00 on dateAdded
        with patch.object(
            secbot.SESSION, "get", return_value=FakeResponse(fixture_json("kev.json"))
        ):
            found = secbot.fetch_kev(products, last_run)
        self.assertIn("CVE-2026-2001", {a.identifier for a in found})

    def test_vendor_feed_filters_security_entries_and_old_posts(self) -> None:
        feed = (FIXTURES / "php_feed.atom").read_bytes()
        with patch.object(secbot.SESSION, "get", return_value=FakeResponse(content=feed)):
            found = secbot.fetch_vendor_feed(
                product(feeds=("https://www.php.net/feed.atom",)),
                "https://www.php.net/feed.atom",
                NOW - timedelta(days=7),
            )
        self.assertEqual([a.title for a in found], ["PHP 8.3.15 Released!"])
        self.assertTrue(found[0].vendor_security)
        self.assertEqual(found[0].published, datetime(2026, 12, 10, 8, 0, tzinfo=timezone.utc))

    def test_vendor_feed_http_error_is_a_source_error(self) -> None:
        with patch.object(secbot.SESSION, "get", return_value=FakeResponse(status=503)):
            with self.assertRaises(secbot.SourceError):
                secbot.fetch_vendor_feed(product(), "https://x.test/f", NOW)

    def test_epss_failure_is_not_fatal(self) -> None:
        with patch.object(secbot.SESSION, "get", return_value=FakeResponse(status=500)):
            self.assertEqual(secbot.fetch_epss(["CVE-2026-1"]), {})

    def test_epss_scores_are_parsed(self) -> None:
        payload = {"data": [{"cve": "CVE-2026-1", "epss": "0.73", "percentile": "0.98"}]}
        with patch.object(secbot.SESSION, "get", return_value=FakeResponse(payload)):
            self.assertEqual(secbot.fetch_epss(["cve-2026-1", "not-a-cve"]), {"CVE-2026-1": 0.73})


class MergeTests(unittest.TestCase):
    def test_nvd_and_kev_records_combine(self) -> None:
        nvd = advisory(cvss=8.1, source="NVD", vector="AV:N", fixed_in=("8.3.15",))
        kev = advisory(cvss=None, source="CISA KEV", in_kev=True, title="PHP-CGI flaw")
        (merged,) = secbot.merge_advisories([nvd, kev])
        self.assertEqual(merged.cvss, 8.1)
        self.assertTrue(merged.in_kev)
        self.assertEqual(merged.source, "NVD + CISA KEV")
        self.assertEqual(merged.fixed_in, ("8.3.15",))


class DedupStoreTests(unittest.TestCase):
    def test_deduplicates_by_identifier_and_product(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.assertFalse(store.has_seen(advisory()))
                store.mark_seen(advisory())
                self.assertTrue(store.has_seen(advisory()))
                self.assertFalse(store.has_seen(advisory(product="MySQL")))
            finally:
                store.close()

    def test_kev_listing_after_first_alert_is_an_update(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                store.mark_seen(advisory(cvss=8.1))
                status, reason = store.classify(advisory(cvss=None, in_kev=True))
                self.assertEqual(status, "update")
                self.assertIn("KEV", reason)
                store.mark_seen(advisory(cvss=None, in_kev=True))
                self.assertEqual(store.classify(advisory(cvss=None, in_kev=True))[0], "seen")
            finally:
                store.close()

    def test_rescore_to_critical_is_an_update(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                store.mark_seen(advisory(cvss=7.5))
                self.assertEqual(store.classify(advisory(cvss=8.0))[0], "seen")
                status, reason = store.classify(advisory(cvss=9.8))
                self.assertEqual(status, "update")
                self.assertIn("7.5 to 9.8", reason)
            finally:
                store.close()

    def test_old_database_is_migrated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "seen.db"
            connection = sqlite3.connect(path)
            connection.executescript(
                "CREATE TABLE seen (key TEXT PRIMARY KEY, seen_at TEXT NOT NULL);"
                "INSERT INTO seen VALUES ('cve-2026-0001:php', '2026-01-01');"
            )
            connection.commit()
            connection.close()
            store = secbot.DedupStore(path)
            try:
                self.assertTrue(store.has_seen(advisory()))
            finally:
                store.close()

    def test_read_only_store_never_modifies_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "seen.db"
            store = secbot.DedupStore(path)
            store.mark_seen(advisory())
            store.commit()
            store.close()
            before = path.read_bytes()

            preview = secbot.DedupStore(path, read_only=True)
            try:
                preview.mark_seen(advisory("CVE-2026-9999"))
                preview.source_succeeded("NVD")
                preview.commit()
                self.assertTrue(preview.has_seen(advisory()))
            finally:
                preview.close()
            self.assertEqual(path.read_bytes(), before)

    def test_read_only_store_does_not_create_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.db"
            secbot.DedupStore(path, read_only=True).close()
            self.assertFalse(path.exists())


class RunTests(unittest.TestCase):
    def run_once(self, store, *, nvd=(), kev=(), feeds=(), dry_run=False, webhook=WEBHOOK, **kw):
        prod = product(feeds=("https://x.test/feed",) if feeds is not None else ())
        with patch.object(secbot, "fetch_nvd", return_value=list(nvd)), patch.object(
            secbot, "fetch_kev", return_value=list(kev)
        ), patch.object(secbot, "fetch_vendor_feed", return_value=list(feeds)), patch.object(
            secbot, "fetch_epss", return_value=kw.pop("epss", {})
        ), patch.object(secbot, "post_to_slack") as post:
            result = secbot.run(
                (prod,), store, webhook_url=webhook, nvd_api_key=None,
                dry_run=dry_run, now=NOW, **kw,
            )
        return result, post

    def test_first_run_is_seeded_without_posting_then_new_items_alert(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                (count, failures), post = self.run_once(store, nvd=[advisory()])
                self.assertEqual((count, failures), (0, 0))
                post.assert_not_called()
                self.assertTrue(store.has_seen(advisory()))

                (count, _), post = self.run_once(store, nvd=[advisory("CVE-2026-0002")])
                self.assertEqual(count, 1)
                post.assert_called_once()
                self.assertTrue(store.has_seen(advisory("CVE-2026-0002")))
            finally:
                store.close()

    def test_failed_slack_post_loses_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.run_once(store)  # seed all sources
                start_before, _ = store.source_start("NVD")
                new = advisory("CVE-2026-0003")

                with patch.object(secbot, "fetch_nvd", return_value=[new]), patch.object(
                    secbot, "fetch_kev", return_value=[]
                ), patch.object(secbot, "fetch_vendor_feed", return_value=[]), patch.object(
                    secbot, "fetch_epss", return_value={}
                ), patch.object(
                    secbot, "post_to_slack", side_effect=RuntimeError("Slack webhook failed")
                ):
                    with self.assertRaises(RuntimeError):
                        secbot.run((product(feeds=("https://x.test/feed",)),), store,
                                   WEBHOOK, None, False, now=NOW + timedelta(hours=2))

                self.assertFalse(store.has_seen(new))
                self.assertEqual(store.source_start("NVD")[0], start_before)

                (count, _), post = self.run_once(store, nvd=[new])
                self.assertEqual(count, 1)
                post.assert_called_once()
            finally:
                store.close()

    def test_unscored_cve_is_held_then_alerts_once_scored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.run_once(store)
                unscored = advisory("CVE-2026-0004", cvss=None)
                (count, _), _ = self.run_once(store, nvd=[unscored])
                self.assertEqual(count, 0)
                self.assertFalse(store.has_seen(unscored))

                (count, _), post = self.run_once(store, nvd=[replace(unscored, cvss=8.8)])
                self.assertEqual(count, 1)
                post.assert_called_once()
            finally:
                store.close()

    def test_kev_after_nvd_alert_posts_an_update(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.run_once(store)
                self.run_once(store, nvd=[advisory("CVE-2026-0005")])
                kev = advisory("CVE-2026-0005", cvss=None, in_kev=True, source="CISA KEV")
                (count, _), post = self.run_once(store, kev=[kev])
                self.assertEqual(count, 1)
                payload = post.call_args.args[1]
                self.assertIn("UPDATE:", payload["blocks"][0]["text"]["text"])
            finally:
                store.close()

    def test_epss_rescues_mid_severity_cve(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.run_once(store)
                mid = advisory("CVE-2026-0006", cvss=5.5)
                (count, _), post = self.run_once(store, nvd=[mid], epss={"CVE-2026-0006": 0.8})
                self.assertEqual(count, 1)
                self.assertIn("EPSS 80%", post.call_args.args[1]["blocks"][0]["text"]["text"])
            finally:
                store.close()

    def test_one_cve_across_products_is_one_message(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.run_once(store)
                both = [advisory("CVE-2026-0007"), advisory("CVE-2026-0007", product="Apache HTTP Server")]
                (count, _), post = self.run_once(store, nvd=both)
                self.assertEqual(count, 2)
                blocks = post.call_args.args[1]["blocks"]
                self.assertEqual(len(blocks), 1)
                self.assertIn("PHP, Apache HTTP Server", blocks[0]["text"]["text"])
                self.assertTrue(store.has_seen(advisory("CVE-2026-0007", product="Apache HTTP Server")))
            finally:
                store.close()

    def test_dry_run_never_writes_state_and_can_preview_seed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "seen.db"
            store = secbot.DedupStore(path, read_only=True)
            try:
                output = io.StringIO()
                with redirect_stdout(output):
                    (count, _), post = self.run_once(
                        store, nvd=[advisory()], dry_run=True, include_seed=True
                    )
                post.assert_not_called()
                self.assertEqual(count, 1)
                self.assertIn("CVE-2026-0001", output.getvalue())
            finally:
                store.close()
            self.assertFalse(path.exists())

    def test_one_failing_feed_does_not_hide_other_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.run_once(store)
                with patch.object(
                    secbot, "fetch_vendor_feed", side_effect=secbot.SourceError("boom")
                ), patch.object(secbot, "fetch_kev", return_value=[]), patch.object(
                    secbot, "fetch_nvd", return_value=[advisory("CVE-2026-0008")]
                ), patch.object(secbot, "fetch_epss", return_value={}), patch.object(
                    secbot, "post_to_slack"
                ) as post:
                    count, failures = secbot.run(
                        (product(feeds=("https://x.test/feed",)),), store,
                        WEBHOOK, None, False, now=NOW + timedelta(hours=2),
                    )
                self.assertEqual((count, failures), (1, 1))
                post.assert_called_once()
            finally:
                store.close()

    def test_three_consecutive_failures_notify_once(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                posts = []
                for _ in range(4):
                    with patch.object(secbot, "fetch_nvd", side_effect=secbot.SourceError("down")), \
                         patch.object(secbot, "fetch_kev", return_value=[]), \
                         patch.object(secbot, "fetch_epss", return_value={}), \
                         patch.object(secbot, "post_to_slack", side_effect=lambda *a: posts.append(a)):
                        secbot.run((product(),), store, WEBHOOK, None, False, now=NOW)
                self.assertEqual(len(posts), 1)
                self.assertIn("NVD has failed 3 consecutive runs", posts[0][1]["text"])
            finally:
                store.close()


class InventoryFallbackAckTests(unittest.TestCase):
    def test_load_inventory_validates_server_products(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.yaml"
            path.write_text(
                "servers:\n"
                "  - name: web-01\n"
                "    products:\n"
                "      PHP: [\"8.3\", \"8.4\"]\n",
                encoding="utf-8",
            )
            inventory = secbot.load_inventory(path)
            self.assertEqual(inventory.servers[0].name, "web-01")
            self.assertEqual(inventory.servers[0].products["PHP"], ("8.3", "8.4"))

    def test_inventory_filters_nvd_versions_and_labels_servers(self) -> None:
        inventory = secbot.Inventory(
            servers=(
                secbot.Server("web-01", {"PHP": ("8.3",)}),
                secbot.Server("web-02", {"PHP": ("8.5",)}),
            )
        )
        item = {
            "cve": {
                "id": "CVE-2026-1001",
                "published": "2026-12-10T00:00:00Z",
                "descriptions": [{"lang": "en", "value": "PHP vulnerability"}],
                "metrics": {},
                "configurations": [
                    {
                        "cpeMatch": [
                            {
                                "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                                "vulnerable": True,
                                "versionEndExcluding": "8.4",
                            }
                        ]
                    }
                ],
            }
        }
        advisories = secbot.nvd_advisories(
            item,
            (product(),),
            datetime(2025, 1, 1, tzinfo=timezone.utc),
            inventory,
        )
        self.assertEqual(len(advisories), 1)
        self.assertEqual(advisories[0].servers, ("web-01",))

    def test_acknowledge_button_is_opt_in(self) -> None:
        plain = secbot.slack_payload([advisory()])
        self.assertFalse(any(block["type"] == "actions" for block in plain["blocks"]))
        interactive = secbot.slack_payload([advisory()], acknowledge_buttons=True)
        action = next(block for block in interactive["blocks"] if block["type"] == "actions")
        self.assertEqual(action["elements"][0]["action_id"], "secbot_acknowledge")

    def test_cli_acknowledge_updates_seen_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                store.mark_seen(advisory())
                self.assertEqual(store.acknowledge("CVE-2026-0001", "alice"), 1)
                row = store.connection.execute(
                    "SELECT acknowledged_by FROM seen WHERE key = ?",
                    (secbot.advisory_key(advisory()),),
                ).fetchone()
                self.assertEqual(row[0], "alice")
            finally:
                store.close()

    def test_cveorg_fallback_parses_record(self) -> None:
        payload = {
            "cveMetadata": {
                "cveId": "CVE-2026-1001",
                "datePublished": "2026-12-10T00:00:00Z",
            },
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "PHP remote code execution"}],
                    "affected": [{"vendor": "PHP", "product": "PHP"}],
                    "metrics": [
                        {"cvssV31": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"}}
                    ],
                }
            },
        }
        with patch.object(secbot, "request_json", return_value=payload):
            result = secbot.fetch_cveorg_fallback(["CVE-2026-1001"], (product(),))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].source, "CVE.org")
        self.assertEqual(result[0].cvss, 9.8)

    def test_cveorg_fallback_filters_inventory_by_affected_version(self) -> None:
        inventory = secbot.Inventory(
            servers=(
                secbot.Server("web-83", {"PHP": ("8.3",)}),
                secbot.Server("web-85", {"PHP": ("8.5",)}),
            )
        )
        payload = {
            "cveMetadata": {"datePublished": "2026-12-10T00:00:00Z"},
            "containers": {
                "cna": {
                    "affected": [
                        {
                            "vendor": "PHP",
                            "product": "PHP",
                            "versions": [
                                {
                                    "version": "8.3.0",
                                    "lessThan": "8.4.0",
                                    "status": "affected",
                                }
                            ],
                        }
                    ]
                }
            },
        }
        with patch.object(secbot, "request_json", return_value=payload):
            result = secbot.fetch_cveorg_fallback(
                ["CVE-2026-1001"], (product(),), inventory
            )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].servers, ("web-83",))

    def test_cveorg_fallback_skips_unknown_inventory_versions(self) -> None:
        inventory = secbot.Inventory(
            servers=(secbot.Server("web-83", {"PHP": ("8.3",)}),)
        )
        payload = {
            "cveMetadata": {"datePublished": "2026-12-10T00:00:00Z"},
            "containers": {
                "cna": {
                    "affected": [
                        {"vendor": "PHP", "product": "PHP", "versions": []}
                    ]
                }
            },
        }
        with patch.object(secbot, "request_json", return_value=payload):
            result = secbot.fetch_cveorg_fallback(
                ["CVE-2026-1001"], (product(),), inventory
            )
        self.assertEqual(result, [])

    def test_source_plugins_are_discoverable(self) -> None:
        import sources

        self.assertEqual(
            {item["name"] for item in sources.PLUGINS},
            {"NVD", "CISA KEV", "vendor feeds", "CVE.org"},
        )


class SlackTests(unittest.TestCase):
    def test_caps_posts_and_adds_overflow_summary(self) -> None:
        advisories = [advisory(f"CVE-2026-{n:04d}") for n in range(12)]
        payload = secbot.slack_payload(advisories)
        self.assertEqual(len(payload["blocks"]), 11)
        self.assertIn("2 additional", payload["blocks"][-1]["text"]["text"])

    def test_most_urgent_alerts_survive_the_cap(self) -> None:
        low = [advisory(f"CVE-2026-{n:04d}", cvss=7.0) for n in range(10)]
        kev = advisory("CVE-2026-9999", cvss=None, in_kev=True)
        payload = secbot.slack_payload(low + [kev])
        self.assertIn("CVE-2026-9999", payload["blocks"][0]["text"]["text"])

    def test_verify_note_and_metadata(self) -> None:
        text = secbot.format_advisory(
            advisory(service="Web stack", epss=0.42, fixed_in=("8.3.15",),
                     vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        )
        self.assertIn("Verify against your installed package", text)
        self.assertIn("Service: Web stack", text)
        self.assertIn("EPSS 42%", text)
        self.assertIn("Fixed in (per NVD ranges): 8.3.15", text)
        self.assertIn("Attack profile: Remotely exploitable", text)

    def test_untrusted_text_cannot_ping_or_inject_links(self) -> None:
        evil = advisory(
            title="<!channel> hi", summary="see <https://evil.test|click> & <!here>",
            url="https://x.test/a|b>c",
        )
        text = secbot.format_advisory(evil)
        self.assertNotIn("<!channel>", text)
        self.assertNotIn("<!here>", text)
        self.assertNotIn("<https://evil.test", text)
        self.assertIn("&lt;!channel&gt;", text)
        self.assertIn("<https://x.test/a%7Cb%3Ec|Source>", text)

    def test_long_summaries_are_truncated_under_slack_limits(self) -> None:
        text = secbot.format_advisory(advisory(summary="x" * 5000))
        self.assertLess(len(text), 1500)

    def test_kev_label_is_not_duplicated_and_unscored_kev_hides_cvss(self) -> None:
        text = secbot.format_advisory(
            advisory(cvss=None, in_kev=True, source="CISA KEV", verify_installed_package=False)
        )
        self.assertEqual(text.count("CISA KEV"), 1)
        self.assertNotIn("not scored", text)
        merged = secbot.format_advisory(advisory(cvss=8.0, in_kev=True, source="NVD"))
        self.assertIn("NVD | CISA KEV", merged)

    def test_post_retries_on_429_then_succeeds(self) -> None:
        responses = [FakeResponse(status=429, headers={"Retry-After": "3"}), FakeResponse(status=200)]
        with patch.object(secbot.SESSION, "post", side_effect=responses) as post, \
             patch.object(secbot, "_sleep") as sleep:
            secbot.post_to_slack(WEBHOOK, {"text": "x"})
        self.assertEqual(post.call_count, 2)
        sleep.assert_called_once_with(3.0)

    def test_post_does_not_retry_client_errors_and_hides_the_webhook(self) -> None:
        with patch.object(secbot.SESSION, "post", return_value=FakeResponse(status=404)) as post:
            with self.assertRaises(RuntimeError) as context:
                secbot.post_to_slack(WEBHOOK, {"text": "x"})
        self.assertEqual(post.call_count, 1)
        self.assertNotIn("SECRETTOKEN", str(context.exception))

    def test_connection_errors_never_leak_the_webhook(self) -> None:
        error = requests.ConnectionError(f"failed to reach {WEBHOOK}")
        with patch.object(secbot.SESSION, "post", side_effect=error), patch.object(secbot, "_sleep"):
            with self.assertRaises(RuntimeError) as context:
                secbot.post_to_slack(WEBHOOK, {"text": "x"})
        self.assertNotIn("SECRETTOKEN", str(context.exception))


class EntryPointTests(unittest.TestCase):
    def test_safe_print_replaces_unencodable_terminal_characters(self) -> None:
        class AsciiStream(io.StringIO):
            encoding = "ascii"

            def write(self, value: str) -> int:
                try:
                    value.encode(self.encoding)
                except UnicodeEncodeError:
                    raise UnicodeEncodeError(
                        self.encoding, value, 0, 1, "character not encodable"
                    )
                return super().write(value)

        stream = AsciiStream()
        secbot.print_safe("🔴 alert", stream)
        self.assertIn(r"\U0001f534", stream.getvalue())

    def test_second_instance_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / "secbot.lock"
            with secbot.single_instance(lock):
                with self.assertRaises(secbot.AlreadyRunning):
                    with secbot.single_instance(lock):
                        pass
            with secbot.single_instance(lock):  # released afterwards
                pass

    def test_heartbeat_pings_success_and_failure_urls(self) -> None:
        with patch.object(secbot.SESSION, "get") as get:
            secbot.ping_heartbeat("https://hc.test/abc", True)
            secbot.ping_heartbeat("https://hc.test/abc/", False)
        self.assertEqual(get.call_args_list[0].args[0], "https://hc.test/abc")
        self.assertEqual(get.call_args_list[1].args[0], "https://hc.test/abc/fail")

    def test_heartbeat_failure_is_not_fatal(self) -> None:
        with patch.object(secbot.SESSION, "get", side_effect=requests.ConnectionError("x")):
            secbot.ping_heartbeat("https://hc.test/abc", True)

    def test_main_returns_zero_when_locked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            args = ["--lock", str(base / "l"), "--db", str(base / "d"), "--log", str(base / "g"),
                    "--env-file", str(base / "e"), "--config", "products.yaml"]
            with secbot.single_instance(base / "l"):
                self.assertEqual(secbot.main(args), 0)


if __name__ == "__main__":
    unittest.main()
