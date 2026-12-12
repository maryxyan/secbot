from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import secbot


def advisory(identifier: str = "CVE-2026-0001") -> secbot.Advisory:
    return secbot.Advisory(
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


class ProductMatchingTests(unittest.TestCase):
    def test_plesk_and_directadmin_are_configured(self) -> None:
        products = secbot.load_products(Path("products.yaml"))

        names = {product.name for product in products}

        self.assertIn("Plesk", names)
        self.assertIn("DirectAdmin", names)

    def test_load_products_rejects_malformed_cpe_values(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "products.yaml"
            config.write_text(
                "products:\n  - name: PHP\n    cpe:\n      - cpe:2.3:a:php:php:\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "cpe must be a list of strings"):
                secbot.load_products(config)

    def test_cpe_match_is_preferred_and_branch_range_is_checked(self) -> None:
        product = secbot.Product(
            name="PHP",
            cpe_prefixes=("cpe:2.3:a:php:php:",),
            keywords=("PHP",),
            branches=("8.2", "8.3"),
        )
        configurations = [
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

        match = secbot.match_product(product, "unrelated", configurations)

        self.assertTrue(match.affected)

    def test_branch_outside_range_is_rejected(self) -> None:
        product = secbot.Product(
            name="PHP",
            cpe_prefixes=("cpe:2.3:a:php:php:",),
            keywords=("PHP",),
            branches=("8.5",),
        )
        configurations = [
            {
                "cpeMatch": [
                    {
                        "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "8.5",
                    }
                ]
            }
        ]

        self.assertFalse(secbot.match_product(product, "PHP", configurations).affected)

    def test_keyword_fallback_matches(self) -> None:
        product = secbot.Product(
            name="WHMCS",
            cpe_prefixes=("cpe:2.3:a:whmcs:whmcs:",),
            keywords=("WHMCS",),
        )

        self.assertTrue(secbot.match_product(product, "WHMCS security update", []).affected)


class DedupStoreTests(unittest.TestCase):
    def test_deduplicates_by_identifier_and_product(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                self.assertFalse(store.has_seen(advisory()))
                store.mark_seen(advisory())
                self.assertTrue(store.has_seen(advisory()))
            finally:
                store.close()

    def test_first_run_is_seeded_without_posting(self) -> None:
        product = secbot.Product("PHP", ("cpe:2.3:a:php:php:",), ("PHP",))
        with tempfile.TemporaryDirectory() as directory:
            store = secbot.DedupStore(Path(directory) / "seen.db")
            try:
                with patch.object(secbot, "fetch_nvd", return_value=[advisory()]), patch.object(
                    secbot, "fetch_kev", return_value=[]
                ), patch.object(secbot, "fetch_vendor_feeds", return_value=[]):
                    count, failures = secbot.run(
                        (product,),
                        store,
                        webhook_url="https://hooks.example.test",
                        nvd_api_key=None,
                        dry_run=False,
                    )
                self.assertEqual((count, failures), (0, 0))
                self.assertTrue(store.has_seen(advisory()))
            finally:
                store.close()


class SlackPayloadTests(unittest.TestCase):
    def test_caps_posts_and_adds_overflow_summary(self) -> None:
        advisories = [advisory(f"CVE-2026-{number:04d}") for number in range(12)]

        payload = secbot.slack_payload(advisories)

        self.assertEqual(len(payload["blocks"]), 11)
        self.assertIn("2 additional", payload["blocks"][-1]["text"]["text"])

    def test_verify_note_is_present_for_package_managers(self) -> None:
        text = secbot.format_advisory(advisory())

        self.assertIn("Verify against your installed package", text)


if __name__ == "__main__":
    unittest.main()
