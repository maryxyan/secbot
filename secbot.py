#!/usr/bin/env python3
"""Monitor security advisories and post actionable alerts to Slack."""

from __future__ import annotations

import argparse
import hashlib
import html
import logging
import os
import re
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

import feedparser
import requests
import yaml


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
USER_AGENT = "secbot/1.0 (+security-advisory-monitor)"
MAX_POSTS = 10
SOURCE_FAILURE_THRESHOLD = 3
DEFAULT_LOOKBACK_DAYS = 30


@dataclass(frozen=True)
class Product:
    name: str
    cpe_prefixes: tuple[str, ...]
    keywords: tuple[str, ...]
    branches: tuple[str, ...] = ()
    feeds: tuple[str, ...] = ()


@dataclass(frozen=True)
class Advisory:
    identifier: str
    title: str
    product: str
    cvss: float | None
    published: datetime
    summary: str
    url: str
    source: str
    in_kev: bool = False
    vendor_security: bool = False
    verify_installed_package: bool = False


@dataclass(frozen=True)
class Match:
    product: Product
    affected: bool


class SourceError(RuntimeError):
    """A source could not be fetched or parsed."""


def load_env(path: Path) -> None:
    """Load simple KEY=VALUE entries without overriding the process environment."""
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        os.environ.setdefault(key, value)


def load_products(path: Path) -> tuple[Product, ...]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    raw_products = data.get("products")
    if not isinstance(raw_products, list) or not raw_products:
        raise ValueError("products.yaml must contain a non-empty products list")

    products: list[Product] = []
    for item in raw_products:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ValueError("each product requires a name")
        for field in ("cpe", "keywords", "branches", "feeds"):
            values = item.get(field, []) or []
            if not isinstance(values, list) or not all(
                isinstance(value, str) for value in values
            ):
                raise ValueError(f"{item['name']}: {field} must be a list of strings")
        products.append(
            Product(
                name=item["name"],
                cpe_prefixes=tuple(item.get("cpe", []) or []),
                keywords=tuple(item.get("keywords", []) or []),
                branches=tuple(item.get("branches", []) or []),
                feeds=tuple(item.get("feeds", []) or []),
            )
        )
    return tuple(products)


def parse_timestamp(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    normalized = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def nvd_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def version_key(value: str) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", value)
    return tuple(int(number) for number in numbers) or (0,)


def compare_versions(left: str, right: str) -> int:
    left_parts = version_key(left)
    right_parts = version_key(right)
    width = max(len(left_parts), len(right_parts))
    left_parts += (0,) * (width - len(left_parts))
    right_parts += (0,) * (width - len(right_parts))
    return (left_parts > right_parts) - (left_parts < right_parts)


def version_in_range(
    branch: str,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    if start_including and compare_versions(branch, start_including) < 0:
        return False
    if start_excluding and compare_versions(branch, start_excluding) <= 0:
        return False
    if end_including and compare_versions(branch, end_including) > 0:
        return False
    if end_excluding and compare_versions(branch, end_excluding) >= 0:
        return False
    return True


def cpe_matches_prefix(criteria: str, prefixes: Sequence[str]) -> bool:
    normalized = criteria.lower()
    return any(normalized.startswith(prefix.lower()) for prefix in prefixes)


def collect_cpe_matches(node: Any) -> Iterable[dict[str, Any]]:
    if isinstance(node, dict):
        match = node.get("cpeMatch")
        if isinstance(match, list):
            for item in match:
                if isinstance(item, dict):
                    yield item
        for value in node.values():
            yield from collect_cpe_matches(value)
    elif isinstance(node, list):
        for item in node:
            yield from collect_cpe_matches(item)


def match_product(
    product: Product,
    text: str,
    configurations: Any,
) -> Match:
    lowered = text.lower()
    keyword_match = bool(
        product.keywords and any(keyword.lower() in lowered for keyword in product.keywords)
    )
    cpe_matches = [
        item
        for item in collect_cpe_matches(configurations)
        if cpe_matches_prefix(str(item.get("criteria", "")), product.cpe_prefixes)
    ]
    if not cpe_matches and not keyword_match:
        return Match(product=product, affected=False)

    if not product.branches:
        return Match(product=product, affected=True)

    affected = False
    for item in cpe_matches:
        criteria = str(item.get("criteria", ""))
        criteria_version = criteria.split(":")[5] if len(criteria.split(":")) > 5 else "*"
        if criteria_version not in {"*", "-"}:
            if any(
                version_in_range(branch, start_including=criteria_version)
                and version_in_range(branch, end_including=criteria_version)
                for branch in product.branches
            ):
                affected = True
                break
            continue
        if any(
            version_in_range(
                branch,
                item.get("versionStartIncluding"),
                item.get("versionStartExcluding"),
                item.get("versionEndIncluding"),
                item.get("versionEndExcluding"),
            )
            for branch in product.branches
        ):
            affected = True
            break

    if not cpe_matches:
        affected = True
    return Match(product=product, affected=affected)


def english_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions", [])
    for description in descriptions:
        if description.get("lang") == "en":
            return str(description.get("value", "")).strip()
    return ""


def cvss_score(cve: dict[str, Any]) -> float | None:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            value = data.get("baseScore")
            if value is not None:
                return float(value)
    return None


def cve_url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def request_json(url: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        response = requests.get(
            url,
            params=params,
            headers={"User-Agent": USER_AGENT},
            timeout=(10, 30),
        )
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise SourceError(f"{url}: {exc}") from exc
    if not isinstance(payload, dict):
        raise SourceError(f"{url}: response was not a JSON object")
    return payload


def fetch_nvd(
    products: Sequence[Product],
    start: datetime,
    api_key: str | None,
) -> list[Advisory]:
    params: dict[str, Any] = {
        "pubStartDate": nvd_timestamp(start),
        "pubEndDate": nvd_timestamp(datetime.now(timezone.utc)),
        "resultsPerPage": 2000,
    }
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    try:
        response = requests.get(
            NVD_URL,
            params=params,
            headers=headers,
            timeout=(10, 60),
        )
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise SourceError(f"NVD: {exc}") from exc

    advisories: list[Advisory] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = str(cve.get("id", "")).strip()
        if not cve_id:
            continue
        title = cve_id
        summary = english_description(cve)
        score = cvss_score(cve)
        text = f"{cve_id} {summary}"
        published = parse_timestamp(cve.get("published"))
        for product in products:
            match = match_product(product, text, cve.get("configurations", []))
            if not match.affected:
                continue
            if score is not None and score < 7.0:
                continue
            advisories.append(
                Advisory(
                    identifier=cve_id,
                    title=title,
                    product=product.name,
                    cvss=score,
                    published=published,
                    summary=summary or "No summary supplied by NVD.",
                    url=cve_url(cve_id),
                    source="NVD",
                    verify_installed_package=product.name
                    in {"Apache HTTP Server", "MySQL", "MariaDB", "PHP"},
                )
            )
    return advisories


def fetch_kev(
    products: Sequence[Product],
    start: datetime,
) -> list[Advisory]:
    payload = request_json(KEV_URL)
    advisories: list[Advisory] = []
    for item in payload.get("vulnerabilities", []):
        cve_id = str(item.get("cveID", "")).strip()
        if not cve_id:
            continue
        date_added = parse_timestamp(item.get("dateAdded"))
        if date_added < start:
            continue
        summary = str(item.get("shortDescription", "")).strip()
        text = " ".join(
            (
                cve_id,
                str(item.get("vendorProject", "")),
                str(item.get("product", "")),
                str(item.get("vulnerabilityName", "")),
                summary,
            )
        )
        for product in products:
            match = match_product(product, text, [])
            if not match.affected:
                continue
            advisories.append(
                Advisory(
                    identifier=cve_id,
                    title=str(item.get("vulnerabilityName", cve_id)),
                    product=product.name,
                    cvss=None,
                    published=date_added,
                    summary=summary or "CISA added this vulnerability to KEV.",
                    url=cve_url(cve_id),
                    source="CISA KEV",
                    in_kev=True,
                    verify_installed_package=product.name
                    in {"Apache HTTP Server", "MySQL", "MariaDB", "PHP"},
                )
            )
    return advisories


def entry_timestamp(entry: Any) -> datetime:
    for key in ("published", "updated", "created"):
        value = getattr(entry, key, None)
        if value:
            try:
                parsed = datetime(*value[:6], tzinfo=timezone.utc)
                return parsed
            except (TypeError, ValueError):
                continue
    return datetime.now(timezone.utc)


def stable_identifier(entry: Any, url: str, title: str) -> str:
    raw = str(getattr(entry, "id", "") or getattr(entry, "guid", "") or url or title)
    if raw.startswith("CVE-"):
        return raw.upper()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def fetch_vendor_feeds(
    products: Sequence[Product],
    start: datetime,
) -> list[Advisory]:
    advisories: list[Advisory] = []
    security_words = ("security", "vulnerab", "urgent", "patch", "cve")
    for product in products:
        for feed_url in product.feeds:
            try:
                response = requests.get(
                    feed_url,
                    headers={"User-Agent": USER_AGENT},
                    timeout=(10, 30),
                )
                response.raise_for_status()
                feed = feedparser.parse(response.content)
                if feed.bozo and not feed.entries:
                    raise SourceError(f"{product.name} feed: {feed.bozo_exception}")
            except (requests.RequestException, SourceError) as exc:
                raise SourceError(f"{product.name} feed {feed_url}: {exc}") from exc

            for entry in feed.entries:
                title = html.unescape(str(getattr(entry, "title", "")).strip())
                summary = html.unescape(
                    re.sub(
                        "<[^>]+>",
                        " ",
                        str(getattr(entry, "summary", "") or getattr(entry, "description", "")),
                    )
                )
                summary = re.sub(r"\s+", " ", summary).strip()
                published = entry_timestamp(entry)
                if published < start:
                    continue
                text = f"{title} {summary}".lower()
                if not any(word in text for word in security_words):
                    continue
                url = str(getattr(entry, "link", "") or feed_url)
                identifier = stable_identifier(entry, url, title)
                advisories.append(
                    Advisory(
                        identifier=identifier,
                        title=title or f"{product.name} security advisory",
                        product=product.name,
                        cvss=None,
                        published=published,
                        summary=summary or "Vendor labels this release as security/urgent.",
                        url=url,
                        source=f"{product.name} vendor feed",
                        vendor_security=True,
                        verify_installed_package=product.name
                        in {"Apache HTTP Server", "MySQL", "MariaDB", "PHP"},
                    )
                )
    return advisories


class DedupStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path)
        try:
            self.connection.execute("PRAGMA journal_mode=WAL")
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS seen (
                    key TEXT PRIMARY KEY,
                    seen_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS source_state (
                    source TEXT PRIMARY KEY,
                    last_success TEXT,
                    failures INTEGER NOT NULL DEFAULT 0,
                    failure_notified INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            self.connection.commit()
        except Exception:
            self.connection.close()
            raise

    def close(self) -> None:
        self.connection.close()

    def advisory_key(self, advisory: Advisory) -> str:
        return f"{advisory.identifier}:{advisory.product}".lower()

    def has_seen(self, advisory: Advisory) -> bool:
        row = self.connection.execute(
            "SELECT 1 FROM seen WHERE key = ?", (self.advisory_key(advisory),)
        ).fetchone()
        return row is not None

    def mark_seen(self, advisory: Advisory) -> None:
        self.connection.execute(
            "INSERT OR IGNORE INTO seen(key, seen_at) VALUES (?, ?)",
            (self.advisory_key(advisory), datetime.now(timezone.utc).isoformat()),
        )
        self.connection.commit()

    def source_start(self, source: str) -> tuple[datetime, bool]:
        row = self.connection.execute(
            "SELECT last_success FROM source_state WHERE source = ?", (source,)
        ).fetchone()
        if row is None or row[0] is None:
            return datetime.now(timezone.utc) - timedelta(days=DEFAULT_LOOKBACK_DAYS), True
        return parse_timestamp(row[0]), False

    def source_succeeded(self, source: str) -> None:
        self.connection.execute(
            """
            INSERT INTO source_state(source, last_success, failures, failure_notified)
            VALUES (?, ?, 0, 0)
            ON CONFLICT(source) DO UPDATE SET
                last_success = excluded.last_success,
                failures = 0,
                failure_notified = 0
            """,
            (source, datetime.now(timezone.utc).isoformat()),
        )
        self.connection.commit()

    def source_failed(self, source: str) -> tuple[int, bool]:
        self.connection.execute(
            """
            INSERT INTO source_state(source, failures, failure_notified)
            VALUES (?, 1, 0)
            ON CONFLICT(source) DO UPDATE SET
                failures = failures + 1
            """,
            (source,),
        )
        self.connection.commit()
        row = self.connection.execute(
            "SELECT failures, failure_notified FROM source_state WHERE source = ?",
            (source,),
        ).fetchone()
        failures, notified = row
        should_notify = failures >= SOURCE_FAILURE_THRESHOLD and not notified
        if should_notify:
            self.connection.execute(
                "UPDATE source_state SET failure_notified = 1 WHERE source = ?",
                (source,),
            )
            self.connection.commit()
        return failures, should_notify


def format_advisory(advisory: Advisory) -> str:
    cvss = f"CVSS {advisory.cvss:.1f}" if advisory.cvss is not None else "CVSS not scored"
    kev = " | CISA KEV" if advisory.in_kev else ""
    verify = (
        " | Verify against your installed package before acting."
        if advisory.verify_installed_package
        else ""
    )
    return (
        f"*{advisory.identifier} — {advisory.title}*\n"
        f"{advisory.product} | {cvss} | "
        f"{advisory.published.date().isoformat()} | {advisory.source}{kev}{verify}\n"
        f"{advisory.summary}\n<{advisory.url}|Source>"
    )


def slack_payload(advisories: Sequence[Advisory]) -> dict[str, Any]:
    shown = advisories[:MAX_POSTS]
    overflow = len(advisories) - len(shown)
    blocks: list[dict[str, Any]] = [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": format_advisory(advisory),
            },
        }
        for advisory in shown
    ]
    if overflow:
        ids = ", ".join(advisory.identifier for advisory in advisories[MAX_POSTS:])
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*{overflow} additional advisory/advisories were not posted "
                        f"to keep this alert quiet.*\nIDs: {ids}"
                    ),
                },
            }
        )
    return {
        "text": f"{len(advisories)} security advisory/advisories require review",
        "blocks": blocks,
    }


def post_to_slack(webhook_url: str, payload: dict[str, Any]) -> None:
    try:
        response = requests.post(
            webhook_url,
            json=payload,
            headers={"User-Agent": USER_AGENT},
            timeout=(10, 30),
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise RuntimeError(f"Slack webhook failed: {exc}") from exc


def run(
    products: Sequence[Product],
    store: DedupStore,
    webhook_url: str | None,
    nvd_api_key: str | None,
    dry_run: bool,
) -> tuple[int, int]:
    fetched: list[Advisory] = []
    failures = 0
    source_failing: list[tuple[str, int]] = []

    source_fetchers = (
        ("vendor feeds", lambda start: fetch_vendor_feeds(products, start)),
        ("CISA KEV", lambda start: fetch_kev(products, start)),
        ("NVD", lambda start: fetch_nvd(products, start, nvd_api_key)),
    )
    for source, fetcher in source_fetchers:
        start, is_first_run = store.source_start(source)
        try:
            advisories = fetcher(start)
            store.source_succeeded(source)
            if is_first_run:
                for advisory in advisories:
                    store.mark_seen(advisory)
            else:
                fetched.extend(advisories)
        except SourceError as exc:
            failures += 1
            failure_count, should_notify = store.source_failed(source)
            logging.error("%s", exc)
            source_failing.append((source, failure_count))
            if should_notify and webhook_url and not dry_run:
                post_to_slack(
                    webhook_url,
                    {
                        "text": (
                            f"secbot source alert: {source} has failed "
                            f"{failure_count} consecutive runs."
                        )
                    },
                )

    unique: list[Advisory] = []
    seen_keys: set[str] = set()
    for advisory in fetched:
        key = store.advisory_key(advisory)
        if key in seen_keys or store.has_seen(advisory):
            continue
        seen_keys.add(key)
        unique.append(advisory)

    if dry_run:
        for advisory in unique:
            print(format_advisory(advisory))
        if source_failing:
            print(
                "Source failures: "
                + ", ".join(f"{name} ({count})" for name, count in source_failing),
                file=sys.stderr,
            )
        return len(unique), failures

    if unique:
        if not webhook_url:
            raise RuntimeError("SLACK_WEBHOOK_URL is required for a live run")
        post_to_slack(webhook_url, slack_payload(unique))

    for advisory in unique:
        store.mark_seen(advisory)
    return len(unique), failures


def configure_logging(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(path, encoding="utf-8"),
        ],
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--config", type=Path, default=Path("products.yaml"))
    parser.add_argument("--db", type=Path, default=Path("seen.db"))
    parser.add_argument("--log", type=Path, default=Path("secbot.log"))
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    configure_logging(args.log)
    load_env(args.env_file)
    try:
        products = load_products(args.config)
        store = DedupStore(args.db)
        try:
            count, failures = run(
                products=products,
                store=store,
                webhook_url=os.getenv("SLACK_WEBHOOK_URL"),
                nvd_api_key=os.getenv("NVD_API_KEY"),
                dry_run=args.dry_run,
            )
        finally:
            store.close()
    except (OSError, ValueError, RuntimeError) as exc:
        logging.error("%s", exc)
        return 1

    logging.info(
        "completed: %d new advisory/advisories, %d source failure(s)",
        count,
        failures,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
