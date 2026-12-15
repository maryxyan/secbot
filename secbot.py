#!/usr/bin/env python3
"""Monitor security advisories and post actionable alerts to Slack."""

from __future__ import annotations

import argparse
try:
    import fcntl
except ImportError:
    fcntl = None
    import msvcrt
import hashlib
import hmac
import json
import html
import logging
import os
import re
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

import feedparser
import requests
import yaml
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"
CVEORG_URL = "https://cveawg.mitre.org/api/cve"
USER_AGENT = "secbot/2.0 (+security-advisory-monitor)"

MAX_POSTS = 10
SOURCE_FAILURE_THRESHOLD = 3
DEFAULT_LOOKBACK_DAYS = 30
WINDOW_OVERLAP = timedelta(hours=1)
NVD_MAX_WINDOW = timedelta(days=119)  # NVD rejects ranges over 120 days.
MAX_CVE_AGE_DAYS = 90  # Ignore old CVEs that NVD merely re-analyzed.

CVSS_THRESHOLD = 7.0
CRITICAL_THRESHOLD = 9.0
EPSS_RESCUE_THRESHOLD = 0.5  # Alert on CVSS 4.0-6.9 when exploit odds are high.
EPSS_RESCUE_MIN_CVSS = 4.0

SUMMARY_LIMIT = 500
TITLE_LIMIT = 150
SLACK_ATTEMPTS = 3

SECURITY_PATTERN = re.compile(
    r"security|vulnerab|urgent|\bcve-\d{4}-\d{4,}", re.IGNORECASE
)
PRODUCT_FIELDS = {
    "name",
    "cpe",
    "keywords",
    "branches",
    "feeds",
    "service",
    "verify_package",
    "require_cpe",
    "kev_only",
}
BRANCH_PATTERN = re.compile(r"^\d+(\.\d+)*$")

_sleep = time.sleep


def build_session() -> requests.Session:
    """HTTP session that retries idempotent requests with backoff."""
    retry = Retry(
        total=4,
        connect=4,
        read=3,
        backoff_factor=2,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
        respect_retry_after_header=True,
    )
    session = requests.Session()
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers["User-Agent"] = USER_AGENT
    return session


SESSION = build_session()


@dataclass(frozen=True)
class Product:
    name: str
    cpe_prefixes: tuple[str, ...]
    keywords: tuple[str, ...]
    branches: tuple[str, ...] = ()
    feeds: tuple[str, ...] = ()
    service: str = ""
    verify_package: bool = False
    require_cpe: bool = False
    kev_only: bool = False


@dataclass(frozen=True)
class Server:
    name: str
    products: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class Inventory:
    servers: tuple[Server, ...] = ()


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
    epss: float | None = None
    vector: str = ""
    fixed_in: tuple[str, ...] = ()
    service: str = ""
    update_reason: str = ""
    servers: tuple[str, ...] = ()


@dataclass(frozen=True)
class Match:
    product: Product
    affected: bool
    fixed_in: tuple[str, ...] = ()


@dataclass(frozen=True)
class Source:
    name: str
    fetch: Callable[[datetime, datetime], list[Advisory]]


class SourceError(RuntimeError):
    """A source could not be fetched or parsed."""


class AlreadyRunning(RuntimeError):
    """Another secbot process holds the lock."""


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------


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
    names: set[str] = set()
    for item in raw_products:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ValueError("each product requires a name")
        name = item["name"]
        unknown = sorted(set(item) - PRODUCT_FIELDS)
        if unknown:
            raise ValueError(f"{name}: unknown field(s): {', '.join(unknown)}")
        if name.lower() in names:
            raise ValueError(f"{name}: duplicate product name")
        names.add(name.lower())

        for field in ("cpe", "keywords", "branches", "feeds"):
            values = item.get(field, []) or []
            if not isinstance(values, list) or not all(
                isinstance(value, str) for value in values
            ):
                raise ValueError(f"{name}: {field} must be a list of strings")
        for flag in ("verify_package", "require_cpe", "kev_only"):
            if not isinstance(item.get(flag, False), bool):
                raise ValueError(f"{name}: {flag} must be true or false")
        service = item.get("service", "") or ""
        if not isinstance(service, str):
            raise ValueError(f"{name}: service must be a string")

        cpe = tuple(item.get("cpe", []) or [])
        keywords = tuple(item.get("keywords", []) or [])
        branches = tuple(item.get("branches", []) or [])
        feeds = tuple(item.get("feeds", []) or [])
        for prefix in cpe:
            if not (prefix.startswith("cpe:2.3:") and prefix.endswith(":")):
                raise ValueError(
                    f"{name}: cpe prefix {prefix!r} must start with 'cpe:2.3:' "
                    "and end with ':'"
                )
        for branch in branches:
            if not BRANCH_PATTERN.match(branch):
                raise ValueError(f"{name}: branch {branch!r} must look like 8.3")
        for feed in feeds:
            if not feed.startswith("https://"):
                raise ValueError(f"{name}: feed {feed!r} must use https://")
        if not cpe and not keywords:
            raise ValueError(f"{name}: needs at least one cpe prefix or keyword")

        products.append(
            Product(
                name=name,
                cpe_prefixes=cpe,
                keywords=keywords,
                branches=branches,
                feeds=feeds,
                service=service.strip(),
                verify_package=item.get("verify_package", False),
                require_cpe=item.get("require_cpe", False),
                kev_only=item.get("kev_only", False),
            )
        )
    return tuple(products)


def load_inventory(path: Path) -> Inventory:
    """Load optional per-server product versions.

    Supported shape:
      servers:
        - name: web-01
          products:
            PHP: ["8.3", "8.4"]
    """
    if not path.exists():
        return Inventory()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    raw_servers = data.get("servers")
    if not isinstance(raw_servers, list):
        raise ValueError("inventory.yaml must contain a servers list")

    servers: list[Server] = []
    names: set[str] = set()
    for item in raw_servers:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ValueError("each inventory server requires a name")
        name = item["name"].strip()
        if not name or name.lower() in names:
            raise ValueError(f"inventory server name {name!r} is missing or duplicated")
        names.add(name.lower())
        raw_products = item.get("products")
        if not isinstance(raw_products, dict):
            raise ValueError(f"{name}: products must be a mapping")
        products: dict[str, tuple[str, ...]] = {}
        for product_name, versions in raw_products.items():
            if not isinstance(product_name, str) or not isinstance(versions, list):
                raise ValueError(f"{name}: products must map names to lists of versions")
            if not all(isinstance(version, str) for version in versions):
                raise ValueError(f"{name}: {product_name} versions must be strings")
            for version in versions:
                if not BRANCH_PATTERN.match(version):
                    raise ValueError(
                        f"{name}: {product_name} version {version!r} must look like 8.3"
                    )
            products[product_name] = tuple(versions)
        servers.append(Server(name=name, products=products))
    return Inventory(servers=tuple(servers))


# --------------------------------------------------------------------------
# Time and version helpers
# --------------------------------------------------------------------------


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


def compare_tuples(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    left += (0,) * (width - len(left))
    right += (0,) * (width - len(right))
    return (left > right) - (left < right)


def compare_versions(left: str, right: str) -> int:
    return compare_tuples(version_key(left), version_key(right))


def branch_bounds(branch: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """A branch such as 8.3 covers versions from 8.3.0 up to, not including, 8.4."""
    low = version_key(branch)
    high = low[:-1] + (low[-1] + 1,)
    return low, high


def version_in_branch(version: str, branch: str) -> bool:
    low, high = branch_bounds(branch)
    key = version_key(version)
    return compare_tuples(key, low) >= 0 and compare_tuples(key, high) < 0


def branch_overlaps(
    branch: str,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    """True when any version of the branch can fall inside the affected range."""
    low, high = branch_bounds(branch)
    if end_excluding and compare_tuples(version_key(end_excluding), low) <= 0:
        return False
    if end_including and compare_tuples(version_key(end_including), low) < 0:
        return False
    if start_including and compare_tuples(version_key(start_including), high) >= 0:
        return False
    if start_excluding and compare_tuples(version_key(start_excluding), high) >= 0:
        return False
    return True


# --------------------------------------------------------------------------
# Product matching
# --------------------------------------------------------------------------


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


def keyword_matches(keyword: str, text: str) -> bool:
    """Whole-word match, so WHM does not hit WHMCS and PHP does not hit phpMyAdmin."""
    pattern = r"(?<![A-Za-z0-9])" + re.escape(keyword) + r"(?![A-Za-z0-9])"
    return re.search(pattern, text, re.IGNORECASE) is not None


def item_overlaps_branches(item: dict[str, Any], branches: Sequence[str]) -> bool:
    parts = str(item.get("criteria", "")).split(":")
    version = parts[5] if len(parts) > 5 else "*"
    if version not in {"*", "-"}:
        return any(version_in_branch(version, branch) for branch in branches)
    return any(
        branch_overlaps(
            branch,
            item.get("versionStartIncluding"),
            item.get("versionStartExcluding"),
            item.get("versionEndIncluding"),
            item.get("versionEndExcluding"),
        )
        for branch in branches
    )


def fixed_versions(items: Sequence[dict[str, Any]]) -> tuple[str, ...]:
    found = {
        str(item["versionEndExcluding"])
        for item in items
        if item.get("versionEndExcluding")
    }
    return tuple(sorted(found, key=version_key))


def match_product(
    product: Product,
    text: str,
    configurations: Any,
    allow_keywords: bool = True,
) -> Match:
    """Decide whether a CVE affects a product.

    CPE data wins. Keywords are only a fallback for CVEs that NVD has not
    analyzed yet (no configurations at all). Once NVD lists affected products,
    a CVE that does not name this product is not a match, which keeps plugin
    CVEs that merely mention "PHP" out of the channel.
    """
    all_items = list(collect_cpe_matches(configurations))
    cpe_items = [
        item
        for item in all_items
        if item.get("vulnerable", True)
        and cpe_matches_prefix(str(item.get("criteria", "")), product.cpe_prefixes)
    ]
    if not cpe_items:
        if all_items:
            return Match(product=product, affected=False)
        keyword = allow_keywords and any(
            keyword_matches(word, text) for word in product.keywords
        )
        return Match(product=product, affected=bool(keyword))

    if not product.branches:
        return Match(product=product, affected=True, fixed_in=fixed_versions(cpe_items))

    relevant = [
        item for item in cpe_items if item_overlaps_branches(item, product.branches)
    ]
    if not relevant:
        return Match(product=product, affected=False)
    return Match(product=product, affected=True, fixed_in=fixed_versions(relevant))


# --------------------------------------------------------------------------
# CVSS helpers
# --------------------------------------------------------------------------

CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def english_description(cve: dict[str, Any]) -> str:
    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return str(description.get("value", "")).strip()
    return ""


def cvss_info(cve: dict[str, Any]) -> tuple[float | None, str]:
    """Return (score, vector), preferring v4.0, then v3.1, v3.0, v2."""
    metrics = cve.get("metrics", {})
    for key in CVSS_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        ordered = sorted(entries, key=lambda entry: entry.get("type") != "Primary")
        data = ordered[0].get("cvssData", {})
        score = data.get("baseScore")
        if score is not None:
            return float(score), str(data.get("vectorString", ""))
    return None, ""


def cvss_score(cve: dict[str, Any]) -> float | None:
    return cvss_info(cve)[0]


def attack_summary(vector: str) -> str:
    """Plain-language exploitability hints from a CVSS vector string."""
    parts = dict(piece.split(":", 1) for piece in vector.split("/") if ":" in piece)
    notes: list[str] = []
    if parts.get("AV") == "N":
        notes.append("remotely exploitable")
    if parts.get("PR") == "N" or parts.get("Au") == "N":
        notes.append("no authentication")
    if parts.get("UI") == "N":
        notes.append("no user interaction")
    if not notes:
        return ""
    text = ", ".join(notes)
    return text[0].upper() + text[1:]


def cve_url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------


def request_json(
    url: str,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: tuple[int, int] = (10, 60),
) -> dict[str, Any]:
    try:
        response = SESSION.get(url, params=params, headers=headers, timeout=timeout)
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise SourceError(f"{url}: {exc}") from exc
    if not isinstance(payload, dict):
        raise SourceError(f"{url}: response was not a JSON object")
    return payload


def fetch_cveorg_fallback(
    cve_ids: Iterable[str],
    products: Sequence[Product],
    inventory: Inventory | None = None,
) -> list[Advisory]:
    """Best-effort CVE.org lookup for KEV/NVD identifiers after NVD fails.

    CVE.org provides the CVE record, including CNA summaries and affected
    products. It is an enrichment fallback, not a discovery feed: identifiers
    still come from KEV or from records already known to secbot.
    """
    advisories: list[Advisory] = []
    for cve_id in sorted({value.upper() for value in cve_ids if value.upper().startswith("CVE-")}):
        try:
            payload = request_json(
                f"{CVEORG_URL}/{cve_id}",
                timeout=(10, 30),
            )
        except SourceError as exc:
            logging.warning("CVE.org fallback failed for %s: %s", cve_id, exc)
            continue
        metadata = payload.get("cveMetadata", {}) or {}
        containers = payload.get("containers", {}) or {}
        cna = containers.get("cna", {}) or {}
        descriptions = cna.get("descriptions", []) or []
        summary = next(
            (
                str(description.get("value", "")).strip()
                for description in descriptions
                if description.get("lang") == "en"
            ),
            "",
        )
        published = parse_timestamp(
            metadata.get("datePublished")
            or metadata.get("dateUpdated")
        )
        metrics = cna.get("metrics", []) or []
        score: float | None = None
        vector = ""
        for metric in metrics:
            for key in (
                "cvssV4_0",
                "cvssV3_1",
                "cvssV31",
                "cvssV3_0",
                "cvssV30",
                "cvssV2_0",
                "cvssV2",
            ):
                data = metric.get(key)
                if isinstance(data, dict) and data.get("baseScore") is not None:
                    score = float(data["baseScore"])
                    vector = str(data.get("vectorString", ""))
                    break
            if score is not None:
                break
        affected_entries = [
            affected
            for affected in cna.get("affected", []) or []
            if isinstance(affected, dict)
        ]
        affected_text = " ".join(
            f"{affected.get('vendor', '')} {affected.get('product', '')}"
            for affected in affected_entries
        )
        text = f"{cve_id} {summary} {affected_text}"
        for product in products:
            if inventory is not None and inventory.servers:
                watched = [
                    (replace(product, branches=server.products[product.name]), server.name)
                    for server in inventory.servers
                    if product.name in server.products
                ]
                if not watched:
                    continue
            else:
                watched = [(product, "")]

            matching_servers: list[str] = []
            affected = False
            for watched_product, server_name in watched:
                matching_entries = [
                    entry
                    for entry in affected_entries
                    if match_product(
                        watched_product,
                        f"{entry.get('vendor', '')} {entry.get('product', '')}",
                        [],
                        allow_keywords=True,
                    ).affected
                ]
                if watched_product.branches:
                    if not any(
                        cveorg_versions_overlap(entry, watched_product.branches)
                        for entry in matching_entries
                    ):
                        continue
                elif not match_product(
                    watched_product,
                    text,
                    [],
                    allow_keywords=not watched_product.require_cpe,
                ).affected:
                    continue
                affected = True
                if server_name:
                    matching_servers.append(server_name)
            if not affected:
                continue
            advisories.append(
                Advisory(
                    identifier=cve_id,
                    title=cve_id,
                    product=product.name,
                    cvss=score,
                    published=published,
                    summary=summary or "No summary supplied by CVE.org.",
                    url=f"https://www.cve.org/CVERecord?id={cve_id}",
                    source="CVE.org",
                    verify_installed_package=product.verify_package,
                    vector=vector,
                    service=product.service,
                    servers=tuple(dict.fromkeys(matching_servers)),
                )
            )
    return advisories


def cveorg_versions_overlap(
    affected: dict[str, Any], branches: Sequence[str]
) -> bool:
    """Match inventory branches only when CVE.org supplies an affected range."""
    versions = affected.get("versions", []) or []
    for version_info in versions:
        if not isinstance(version_info, dict) or version_info.get("status") != "affected":
            continue
        version = version_info.get("version")
        if not isinstance(version, str):
            continue
        if version in {"*", "-"}:
            return True
        end_excluding = version_info.get("lessThan")
        end_including = version_info.get("lessThanOrEqual")
        if end_excluding or end_including:
            if any(
                branch_overlaps(
                    branch,
                    start_including=version,
                    end_including=end_including,
                    end_excluding=end_excluding,
                )
                for branch in branches
            ):
                return True
        elif any(version_in_branch(version, branch) for branch in branches):
            return True
    return False


def fetch_cveorg(
    cve_ids: Iterable[str],
    products: Sequence[Product],
    inventory: Inventory | None = None,
) -> list[Advisory]:
    return fetch_cveorg_fallback(cve_ids, products, inventory)


def nvd_advisories(
    item: dict[str, Any],
    products: Sequence[Product],
    cutoff: datetime,
    inventory: Inventory | None = None,
) -> list[Advisory]:
    cve = item.get("cve", {})
    cve_id = str(cve.get("id", "")).strip()
    if not cve_id or cve.get("vulnStatus") == "Rejected":
        return []
    published = parse_timestamp(cve.get("published"))
    if published < cutoff:
        return []
    summary = english_description(cve)
    score, vector = cvss_info(cve)
    if score is not None and score < EPSS_RESCUE_MIN_CVSS:
        return []
    text = f"{cve_id} {summary}"
    advisories: list[Advisory] = []
    for product in products:
        watched = [(product, "")]
        if inventory is not None and inventory.servers:
            watched = []
            for server in inventory.servers:
                versions = server.products.get(product.name)
                if versions is not None:
                    watched.append((replace(product, branches=versions), server.name))
            if not watched:
                continue
        fixed: tuple[str, ...] = ()
        affected = False
        server_names: tuple[str, ...] = ()
        matching_servers: list[str] = []
        for server_product, server_name in watched:
            match = match_product(
                server_product,
                text,
                cve.get("configurations", []),
                allow_keywords=not server_product.require_cpe,
            )
            if match.affected:
                affected = True
                fixed = tuple(dict.fromkeys(fixed + match.fixed_in))
                if server_name:
                    matching_servers.append(server_name)
        server_names = tuple(dict.fromkeys(matching_servers))
        if not affected:
            continue
        advisories.append(
            Advisory(
                identifier=cve_id,
                title=cve_id,
                product=product.name,
                cvss=score,
                published=published,
                summary=summary or "No summary supplied by NVD.",
                url=cve_url(cve_id),
                source="NVD",
                verify_installed_package=product.verify_package,
                vector=vector,
                fixed_in=fixed,
                service=product.service,
                servers=server_names,
            )
        )
    return advisories


def fetch_nvd(
    products: Sequence[Product],
    start: datetime,
    end: datetime,
    api_key: str | None,
    inventory: Inventory | None = None,
) -> list[Advisory]:
    """Fetch CVEs modified in the window, so rescored CVEs are seen again."""
    watched = [product for product in products if not product.kev_only]
    if not watched:
        return []
    if end - start > NVD_MAX_WINDOW:
        logging.warning("NVD window exceeds 119 days; clamping to the most recent 119")
        start = end - NVD_MAX_WINDOW
    headers = {"apiKey": api_key} if api_key else {}
    delay = 0.7 if api_key else 6.5  # NVD: 50 req/30s with a key, 5 without.
    params: dict[str, Any] = {
        "lastModStartDate": nvd_timestamp(start),
        "lastModEndDate": nvd_timestamp(end),
        "resultsPerPage": 2000,
        "startIndex": 0,
    }
    cutoff = end - timedelta(days=MAX_CVE_AGE_DAYS)
    advisories: list[Advisory] = []
    while True:
        payload = request_json(NVD_URL, params=dict(params), headers=headers)
        vulnerabilities = payload.get("vulnerabilities", []) or []
        for item in vulnerabilities:
            advisories.extend(nvd_advisories(item, watched, cutoff, inventory))
        params["startIndex"] += len(vulnerabilities)
        total = int(payload.get("totalResults", 0) or 0)
        if not vulnerabilities or params["startIndex"] >= total:
            break
        _sleep(delay)
    return advisories


def fetch_kev(products: Sequence[Product], start: datetime) -> list[Advisory]:
    payload = request_json(KEV_URL)
    # KEV dates carry no time of day, so look back a full day and let dedup
    # discard repeats. Comparing against the exact last-run time would miss
    # entries added later on the same day.
    earliest = (start - timedelta(days=1)).date()
    advisories: list[Advisory] = []
    for item in payload.get("vulnerabilities", []):
        cve_id = str(item.get("cveID", "")).strip()
        if not cve_id:
            continue
        date_added = parse_timestamp(item.get("dateAdded"))
        if date_added.date() < earliest:
            continue
        summary = str(item.get("shortDescription", "")).strip()
        # Match on vendor and product names only; descriptions mention
        # unrelated products too often.
        names = f"{item.get('vendorProject', '')} {item.get('product', '')}"
        for product in products:
            if not match_product(product, names, []).affected:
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
                    verify_installed_package=product.verify_package,
                    service=product.service,
                )
            )
    return advisories


def entry_timestamp(entry: Any) -> datetime:
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        value = getattr(entry, key, None)
        if value:
            try:
                return datetime(*value[:6], tzinfo=timezone.utc)
            except (TypeError, ValueError):
                continue
    return datetime.now(timezone.utc)


def stable_identifier(entry: Any, url: str, title: str) -> str:
    raw = str(getattr(entry, "id", "") or getattr(entry, "guid", "") or url or title)
    if raw.upper().startswith("CVE-"):
        return raw.upper()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def fetch_vendor_feed(
    product: Product, feed_url: str, start: datetime
) -> list[Advisory]:
    try:
        response = SESSION.get(feed_url, timeout=(10, 30))
        response.raise_for_status()
    except requests.RequestException as exc:
        raise SourceError(f"{product.name} feed {feed_url}: {exc}") from exc
    feed = feedparser.parse(response.content)
    if feed.bozo and not feed.entries:
        raise SourceError(f"{product.name} feed {feed_url}: {feed.bozo_exception}")

    advisories: list[Advisory] = []
    for entry in feed.entries:
        title = html.unescape(str(getattr(entry, "title", "")).strip())
        raw_summary = str(
            getattr(entry, "summary", "") or getattr(entry, "description", "")
        )
        summary = html.unescape(re.sub("<[^>]+>", " ", raw_summary))
        summary = re.sub(r"\s+", " ", summary).strip()
        published = entry_timestamp(entry)
        if published < start:
            continue
        if not SECURITY_PATTERN.search(f"{title} {summary}"):
            continue
        url = str(getattr(entry, "link", "") or feed_url)
        advisories.append(
            Advisory(
                identifier=stable_identifier(entry, url, title),
                title=title or f"{product.name} security advisory",
                product=product.name,
                cvss=None,
                published=published,
                summary=summary or "Vendor labels this release as security/urgent.",
                url=url,
                source=f"{product.name} vendor feed",
                vendor_security=True,
                verify_installed_package=product.verify_package,
                service=product.service,
            )
        )
    return advisories


def build_sources(
    products: Sequence[Product],
    nvd_api_key: str | None,
    inventory: Inventory | None = None,
) -> list[Source]:
    """One source per feed, so a broken feed cannot hide the others."""
    from sources.nvd import plugin as nvd_plugin
    from sources.kev import plugin as kev_plugin

    sources: list[Source] = []
    for product in products:
        for feed_url in product.feeds:
            sources.append(
                Source(
                    f"vendor feed: {product.name} ({feed_url})",
                    lambda start, end, p=product, u=feed_url: fetch_vendor_feed(
                        p, u, start
                    ),
                )
            )
    sources.append(
        Source(
            "CISA KEV",
            lambda start, end: kev_plugin["fetch"](
                products, start, end, inventory=inventory
            ),
        )
    )
    sources.append(
        Source(
            "NVD",
            lambda start, end: nvd_plugin["fetch"](
                products, start, end, nvd_api_key, inventory
            ),
        )
    )
    return sources


# --------------------------------------------------------------------------
# Enrichment and filtering
# --------------------------------------------------------------------------


def fetch_epss(cve_ids: Iterable[str]) -> dict[str, float]:
    """Best-effort exploit-probability lookup; failures never block alerts."""
    ids = sorted({value.upper() for value in cve_ids if value.upper().startswith("CVE-")})
    scores: dict[str, float] = {}
    for offset in range(0, len(ids), 50):
        batch = ids[offset : offset + 50]
        try:
            payload = request_json(
                EPSS_URL, params={"cve": ",".join(batch)}, timeout=(10, 30)
            )
        except SourceError as exc:
            logging.warning("EPSS lookup failed, continuing without it: %s", exc)
            return scores
        for row in payload.get("data", []) or []:
            try:
                scores[str(row["cve"]).upper()] = float(row["epss"])
            except (KeyError, TypeError, ValueError):
                continue
    return scores


def enrich_epss(advisories: Sequence[Advisory]) -> list[Advisory]:
    scores = fetch_epss(advisory.identifier for advisory in advisories)
    return [
        replace(advisory, epss=scores.get(advisory.identifier.upper()))
        for advisory in advisories
    ]


def qualifies(advisory: Advisory) -> bool:
    """The alert rule: KEV, vendor-urgent, CVSS 7+, or likely-exploited CVSS 4+.

    Unscored CVEs are held back. NVD lists them again when it scores them, and
    the KEV and vendor paths cover anything actively exploited in the meantime.
    """
    if advisory.in_kev or advisory.vendor_security:
        return True
    if advisory.cvss is None:
        return False
    if advisory.cvss >= CVSS_THRESHOLD:
        return True
    return (
        advisory.epss is not None
        and advisory.epss >= EPSS_RESCUE_THRESHOLD
        and advisory.cvss >= EPSS_RESCUE_MIN_CVSS
    )


def screen(advisories: Sequence[Advisory]) -> list[Advisory]:
    if not advisories:
        return []
    return [advisory for advisory in enrich_epss(advisories) if qualifies(advisory)]


def advisory_key(advisory: Advisory) -> str:
    return f"{advisory.identifier}:{advisory.product}".lower()


def print_safe(text: str = "", file: Any = None) -> None:
    """Print text without failing on terminals with a legacy encoding."""
    stream = file or sys.stdout
    try:
        stream.write(text + "\n")
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(encoding, "backslashreplace").decode(encoding)
        stream.write(safe + "\n")


def merge_advisories(advisories: Iterable[Advisory]) -> list[Advisory]:
    """Combine NVD and KEV records of the same CVE and product into one."""
    merged: dict[str, Advisory] = {}
    for advisory in advisories:
        key = advisory_key(advisory)
        current = merged.get(key)
        if current is None:
            merged[key] = advisory
            continue
        scores = [s for s in (current.cvss, advisory.cvss) if s is not None]
        epss = [s for s in (current.epss, advisory.epss) if s is not None]
        known = current.source.split(" + ")
        source = (
            current.source
            if advisory.source in known
            else f"{current.source} + {advisory.source}"
        )
        merged[key] = replace(
            current,
            title=advisory.title if current.title == current.identifier else current.title,
            cvss=max(scores) if scores else None,
            epss=max(epss) if epss else None,
            vector=current.vector or advisory.vector,
            in_kev=current.in_kev or advisory.in_kev,
            vendor_security=current.vendor_security or advisory.vendor_security,
            source=source,
            fixed_in=tuple(dict.fromkeys(current.fixed_in + advisory.fixed_in)),
            summary=max(current.summary, advisory.summary, key=len),
            published=min(current.published, advisory.published),
        )
    return list(merged.values())


# --------------------------------------------------------------------------
# State
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS seen (
    key TEXT PRIMARY KEY,
    seen_at TEXT NOT NULL,
    cvss REAL,
    in_kev INTEGER NOT NULL DEFAULT 0,
    acknowledged_at TEXT,
    acknowledged_by TEXT,
    notified INTEGER NOT NULL DEFAULT 0,
    servers TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS source_state (
    source TEXT PRIMARY KEY,
    last_success TEXT,
    failures INTEGER NOT NULL DEFAULT 0,
    failure_notified INTEGER NOT NULL DEFAULT 0
);
"""


class DedupStore:
    """SQLite state. Writes are batched; call commit() once a run has succeeded.

    With read_only=True the database is copied into memory, so a dry run can
    exercise every code path without touching seen.db.
    """

    def __init__(self, path: Path, read_only: bool = False) -> None:
        self.path = path
        self.read_only = read_only
        if read_only:
            self.connection = sqlite3.connect(":memory:")
            if path.exists():
                source = sqlite3.connect(path)
                try:
                    source.backup(self.connection)
                finally:
                    source.close()
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.connection = sqlite3.connect(path)
        try:
            if not read_only:
                self.connection.execute("PRAGMA journal_mode=WAL")
            self.connection.executescript(SCHEMA)
            self._migrate()
            self.connection.commit()
        except Exception:
            self.connection.close()
            raise

    def _migrate(self) -> None:
        columns = {row[1] for row in self.connection.execute("PRAGMA table_info(seen)")}
        if "cvss" not in columns:
            self.connection.execute("ALTER TABLE seen ADD COLUMN cvss REAL")
        if "in_kev" not in columns:
            self.connection.execute(
                "ALTER TABLE seen ADD COLUMN in_kev INTEGER NOT NULL DEFAULT 0"
            )
        if "acknowledged_at" not in columns:
            self.connection.execute("ALTER TABLE seen ADD COLUMN acknowledged_at TEXT")
        if "acknowledged_by" not in columns:
            self.connection.execute("ALTER TABLE seen ADD COLUMN acknowledged_by TEXT")
        if "notified" not in columns:
            self.connection.execute("ALTER TABLE seen ADD COLUMN notified INTEGER NOT NULL DEFAULT 0")
        if "servers" not in columns:
            self.connection.execute("ALTER TABLE seen ADD COLUMN servers TEXT NOT NULL DEFAULT ''")

    def close(self) -> None:
        self.connection.close()

    def commit(self) -> None:
        self.connection.commit()

    def advisory_key(self, advisory: Advisory) -> str:
        return advisory_key(advisory)

    def classify(self, advisory: Advisory) -> tuple[str, str]:
        """Return ('new'|'seen'|'update', reason)."""
        row = self.connection.execute(
            "SELECT cvss, in_kev FROM seen WHERE key = ?", (advisory_key(advisory),)
        ).fetchone()
        if row is None:
            return "new", ""
        previous_cvss, previous_kev = row
        if advisory.in_kev and not previous_kev:
            return "update", "Now listed in CISA KEV (actively exploited)"
        if (
            previous_cvss is not None
            and advisory.cvss is not None
            and previous_cvss < CRITICAL_THRESHOLD <= advisory.cvss
        ):
            return (
                "update",
                f"CVSS raised from {previous_cvss:.1f} to {advisory.cvss:.1f} "
                "(now Critical)",
            )
        return "seen", ""

    def has_seen(self, advisory: Advisory) -> bool:
        return self.classify(advisory)[0] != "new"

    def mark_seen(self, advisory: Advisory, notified: bool = False) -> None:
        self.connection.execute(
            """
            INSERT INTO seen(key, seen_at, cvss, in_kev, notified, servers) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                seen_at = excluded.seen_at,
                cvss = COALESCE(excluded.cvss, seen.cvss),
                in_kev = MAX(seen.in_kev, excluded.in_kev),
                notified = MAX(seen.notified, excluded.notified),
                servers = CASE WHEN excluded.servers = '' THEN seen.servers ELSE excluded.servers END
            """,
            (
                advisory_key(advisory),
                datetime.now(timezone.utc).isoformat(),
                advisory.cvss,
                int(advisory.in_kev),
                int(notified),
                json.dumps(advisory.servers),
            ),
        )

    def acknowledge(self, cve_id: str, by: str = "cli") -> int:
        """Acknowledge all seen product records for a CVE."""
        stamp = datetime.now(timezone.utc).isoformat()
        cursor = self.connection.execute(
            """
            UPDATE seen
            SET acknowledged_at = COALESCE(acknowledged_at, ?),
                acknowledged_by = COALESCE(acknowledged_by, ?)
            WHERE lower(substr(key, 1, instr(key || ':', ':') - 1)) = lower(?)
            """,
            (stamp, by, cve_id),
        )
        self.connection.commit()
        return cursor.rowcount

    def open_alerts(self) -> list[tuple[str, str, float | None, int, str | None, str | None, str]]:
        return list(self.connection.execute(
            "SELECT key, seen_at, cvss, in_kev, acknowledged_at, acknowledged_by, servers "
            "FROM seen WHERE notified = 1 ORDER BY in_kev DESC, cvss DESC, seen_at"
        ))

    def due_reminders(self, age_hours: int) -> list[str]:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=age_hours)).isoformat()
        rows = self.connection.execute(
            "SELECT key FROM seen WHERE notified = 1 AND acknowledged_at IS NULL AND seen_at <= ? "
            "AND (in_kev = 1 OR cvss >= ?) ORDER BY in_kev DESC, cvss DESC",
            (cutoff, CVSS_THRESHOLD),
        )
        return [row[0].split(":", 1)[0].upper() for row in rows]

    def source_start(self, source: str) -> tuple[datetime, bool]:
        row = self.connection.execute(
            "SELECT last_success FROM source_state WHERE source = ?", (source,)
        ).fetchone()
        if row is None or row[0] is None:
            return datetime.now(timezone.utc) - timedelta(days=DEFAULT_LOOKBACK_DAYS), True
        return parse_timestamp(row[0]), False

    def source_succeeded(self, source: str, when: datetime | None = None) -> None:
        stamp = (when or datetime.now(timezone.utc)).isoformat()
        self.connection.execute(
            """
            INSERT INTO source_state(source, last_success, failures, failure_notified)
            VALUES (?, ?, 0, 0)
            ON CONFLICT(source) DO UPDATE SET
                last_success = excluded.last_success,
                failures = 0,
                failure_notified = 0
            """,
            (source, stamp),
        )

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
        failures, notified = self.connection.execute(
            "SELECT failures, failure_notified FROM source_state WHERE source = ?",
            (source,),
        ).fetchone()
        should_notify = failures >= SOURCE_FAILURE_THRESHOLD and not notified
        if should_notify:
            self.connection.execute(
                "UPDATE source_state SET failure_notified = 1 WHERE source = ?",
                (source,),
            )
        self.connection.commit()
        return failures, should_notify


# --------------------------------------------------------------------------
# Slack
# --------------------------------------------------------------------------


def slack_escape(text: str) -> str:
    """Neutralize mrkdwn control characters so feeds cannot inject @channel or links."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def truncate(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def safe_url(url: str) -> str:
    if not url.lower().startswith(("https://", "http://")):
        return ""
    return (
        url.replace("<", "%3C").replace(">", "%3E").replace("|", "%7C").replace(" ", "%20")
    )


def group_advisories(advisories: Sequence[Advisory]) -> list[list[Advisory]]:
    """Group one CVE across products and order by urgency: KEV, then CVSS."""
    groups: dict[str, list[Advisory]] = {}
    for advisory in advisories:
        groups.setdefault(advisory.identifier.lower(), []).append(advisory)

    def priority(group: list[Advisory]) -> tuple[bool, float, str]:
        return (
            not any(item.in_kev for item in group),
            -max((item.cvss or 0.0) for item in group),
            group[0].identifier,
        )

    return sorted(groups.values(), key=priority)


def format_group(group: Sequence[Advisory]) -> str:
    first = group[0]
    products = ", ".join(dict.fromkeys(item.product for item in group))
    services = ", ".join(dict.fromkeys(item.service for item in group if item.service))
    scores = [item.cvss for item in group if item.cvss is not None]
    cvss = max(scores) if scores else None
    epss_values = [item.epss for item in group if item.epss is not None]
    epss = max(epss_values) if epss_values else None
    in_kev = any(item.in_kev for item in group)
    reasons = list(dict.fromkeys(item.update_reason for item in group if item.update_reason))
    sources = ", ".join(
        dict.fromkeys(part for item in group for part in item.source.split(" + "))
    )
    fixed = tuple(dict.fromkeys(value for item in group for value in item.fixed_in))
    vector = next((item.vector for item in group if item.vector), "")
    verify = any(item.verify_installed_package for item in group)
    servers = ", ".join(dict.fromkeys(server for item in group for server in item.servers))

    critical = in_kev or (cvss is not None and cvss >= CRITICAL_THRESHOLD)
    emoji = "🔴" if critical else "🟠"
    if first.title in ("", first.identifier):
        heading = first.identifier
    else:
        heading = f"{first.identifier} — {truncate(first.title, TITLE_LIMIT)}"
    prefix = "UPDATE: " if reasons else ""

    meta = [products]
    if services:
        meta.append(f"Service: {services}")
    if servers:
        meta.append(f"Servers: {servers}")
    if cvss is not None:
        meta.append(f"CVSS {cvss:.1f}")
    elif not in_kev:
        meta.append("CVSS not scored")
    if epss is not None:
        meta.append(f"EPSS {epss * 100:.0f}%")
    meta.append(first.published.date().isoformat())
    meta.append(sources)
    if in_kev and "CISA KEV" not in sources:
        meta.append("CISA KEV")

    lines = [f"{emoji} *{prefix}{slack_escape(heading)}*", slack_escape(" | ".join(meta))]
    if reasons:
        lines.append(f"_{slack_escape('; '.join(reasons))}_")
    profile = attack_summary(vector)
    if profile:
        lines.append(f"Attack profile: {profile}.")
    if fixed:
        lines.append(f"Fixed in (per NVD ranges): {slack_escape(', '.join(fixed))}")
    if fixed:
        lines.append("Action: upgrade to a fixed release, then verify the installed package and service health.")
    else:
        lines.append("Action: review the vendor advisory, confirm exposure, and apply the vendor's mitigation or patch.")
    if verify:
        lines.append("Verify against your installed package before acting.")
    lines.append(slack_escape(truncate(first.summary, SUMMARY_LIMIT)))
    link = safe_url(first.url)
    if link:
        lines.append(f"<{link}|Source>")
    return "\n".join(lines)


def format_advisory(advisory: Advisory) -> str:
    return format_group([advisory])


def slack_payload(
    advisories: Sequence[Advisory],
    acknowledge_buttons: bool = False,
) -> dict[str, Any]:
    groups = group_advisories(advisories)
    shown = groups[:MAX_POSTS]
    hidden = groups[MAX_POSTS:]
    blocks: list[dict[str, Any]] = []
    for group in shown:
        blocks.append(
            {"type": "section", "text": {"type": "mrkdwn", "text": format_group(group)}}
        )
        if acknowledge_buttons:
            cve_id = group[0].identifier
            blocks.append(
                {
                    "type": "actions",
                    "block_id": f"secbot_ack:{cve_id}",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Acknowledge"},
                            "style": "primary",
                            "action_id": "secbot_acknowledge",
                            "value": cve_id,
                        }
                    ],
                }
            )
    if hidden:
        ids = ", ".join(group[0].identifier for group in hidden)
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*{len(hidden)} additional advisory/advisories were not "
                        f"posted to keep this alert quiet.*\nIDs: {slack_escape(ids)}"
                    ),
                },
            }
        )
    return {
        "text": f"{len(groups)} security advisory/advisories require review",
        "blocks": blocks,
    }


def post_to_slack(webhook_url: str, payload: dict[str, Any]) -> None:
    """Post with retries. Errors never include the webhook URL, which is a secret."""
    last_error = "unknown error"
    for attempt in range(SLACK_ATTEMPTS):
        delay = 2.0 * (attempt + 1)
        try:
            response = SESSION.post(webhook_url, json=payload, timeout=(10, 30))
        except requests.RequestException as exc:
            last_error = type(exc).__name__
        else:
            if response.status_code == 200:
                return
            last_error = f"HTTP {response.status_code}"
            if response.status_code == 429:
                try:
                    delay = min(float(response.headers.get("Retry-After", delay)), 60.0)
                except ValueError:
                    pass
            elif response.status_code < 500:
                break  # A client error will not fix itself.
        if attempt < SLACK_ATTEMPTS - 1:
            _sleep(delay)
    raise RuntimeError(f"Slack webhook failed: {last_error}")


def ping_heartbeat(url: str, success: bool) -> None:
    """Tell a dead-man's-switch service (for example Healthchecks.io) we ran."""
    target = url if success else url.rstrip("/") + "/fail"
    try:
        SESSION.get(target, timeout=(5, 10))
    except requests.RequestException as exc:
        logging.warning("heartbeat ping failed: %s", type(exc).__name__)


# --------------------------------------------------------------------------
# Run
# --------------------------------------------------------------------------


def run(
    products: Sequence[Product],
    store: DedupStore,
    webhook_url: str | None,
    nvd_api_key: str | None,
    dry_run: bool,
    include_seed: bool = False,
    now: datetime | None = None,
    inventory: Inventory | None = None,
) -> tuple[int, int]:
    run_started = now or datetime.now(timezone.utc)
    fetched: list[Advisory] = []
    failures = 0
    source_failing: list[tuple[str, int]] = []
    deferred: list[str] = []
    seeded = 0

    for source in build_sources(products, nvd_api_key, inventory):
        start, first_run = store.source_start(source.name)
        window_start = start if first_run else start - WINDOW_OVERLAP
        try:
            advisories = screen(source.fetch(window_start, run_started))
        except SourceError as exc:
            failures += 1
            failure_count, should_notify = store.source_failed(source.name)
            logging.error("%s", exc)
            source_failing.append((source.name, failure_count))
            if should_notify and webhook_url and not dry_run:
                try:
                    post_to_slack(
                        webhook_url,
                        {
                            "text": (
                                f"secbot source alert: {source.name} has failed "
                                f"{failure_count} consecutive runs."
                            )
                        },
                    )
                except RuntimeError as slack_exc:
                    logging.error("%s", slack_exc)
            continue

        if first_run:
            # Seed silently, and record the window now so a later Slack outage
            # cannot cause this source to be seeded a second time.
            if include_seed and dry_run:
                fetched.extend(advisories)
            else:
                for advisory in advisories:
                    store.mark_seen(advisory)
                seeded += len(advisories)
            store.source_succeeded(source.name, run_started)
            store.commit()
        else:
            fetched.extend(advisories)
            deferred.append(source.name)

    nvd_failed = any(name == "NVD" for name, _ in source_failing)
    if nvd_failed:
        known_ids = {
            advisory.identifier
            for advisory in fetched
            if advisory.identifier.upper().startswith("CVE-")
        }
        if known_ids:
            from sources.cveorg import plugin as cveorg_plugin

            fallback = cveorg_plugin["fetch"](
                known_ids,
                products,
                inventory,
            )
            fetched.extend(fallback)

    unique: list[Advisory] = []
    for advisory in merge_advisories(fetched):
        status, reason = store.classify(advisory)
        if status == "seen":
            continue
        if status == "update":
            advisory = replace(advisory, update_reason=reason)
        unique.append(advisory)

    if dry_run:
        for group in group_advisories(unique):
            print_safe(format_group(group))
            print_safe()
        if seeded:
            print_safe(
                f"First run: would silently seed {seeded} existing advisory/advisories."
            )
        if source_failing:
            print_safe(
                "Source failures: "
                + ", ".join(f"{name} ({count})" for name, count in source_failing),
                file=sys.stderr,
            )
        return len(unique), failures

    if unique:
        if not webhook_url:
            raise RuntimeError("SLACK_WEBHOOK_URL is required for a live run")
        acknowledge_buttons = bool(
            os.getenv("SLACK_BOT_TOKEN") and os.getenv("SLACK_SIGNING_SECRET")
        )
        post_to_slack(
            webhook_url,
            slack_payload(unique, acknowledge_buttons=acknowledge_buttons),
        )

    # Only now, with Slack having accepted the message, advance the windows and
    # record what was sent. A failed post above leaves everything to be retried.
        for advisory in unique:
            store.mark_seen(advisory, notified=True)
    for name in deferred:
        store.source_succeeded(name, run_started)
    store.commit()
    return len(unique), failures


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


@contextmanager
def single_instance(path: Path) -> Iterator[None]:
    """Prevent overlapping runs from writing the database at the same time."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "w", encoding="utf-8")
    try:
        try:
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except BlockingIOError as exc:
            raise AlreadyRunning("another secbot run is already in progress") from exc
        except OSError as exc:
            if fcntl is None:
                raise AlreadyRunning("another secbot run is already in progress") from exc
            raise
        yield
    finally:
        handle.close()


def configure_logging(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.StreamHandler(),
            RotatingFileHandler(
                path, maxBytes=1_000_000, backupCount=5, encoding="utf-8"
            ),
        ],
        force=True,
    )


def close_logging() -> None:
    """Close file handlers so temporary log paths can be removed on Windows."""
    for handler in list(logging.root.handlers):
        if isinstance(handler, logging.FileHandler):
            handler.close()
            logging.root.removeHandler(handler)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print alerts without posting; never writes seen.db",
    )
    parser.add_argument(
        "--include-seed",
        action="store_true",
        help="with --dry-run, show first-run advisories as if they were alerts",
    )
    parser.add_argument("--config", type=Path, default=Path("products.yaml"))
    parser.add_argument("--db", type=Path, default=Path("seen.db"))
    parser.add_argument("--log", type=Path, default=Path("secbot.log"))
    parser.add_argument("--lock", type=Path, default=Path("secbot.lock"))
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument(
        "--inventory",
        type=Path,
        default=Path("inventory.yaml"),
        help="optional per-server product inventory",
    )
    parser.add_argument(
        "--acknowledge",
        metavar="CVE-ID",
        help="record acknowledgment for a CVE",
    )
    parser.add_argument(
        "--acknowledged-by",
        default="cli",
        help="name or Slack user recorded for --acknowledge",
    )
    parser.add_argument("--status", action="store_true", help="summarize tracked advisories and acknowledgments")
    parser.add_argument("--coverage", action="store_true", help="report configured product source coverage")
    parser.add_argument("--check-config", action="store_true", help="validate config and explain product match rules")
    parser.add_argument("--ack-server", action="store_true", help="run the Slack Interactivity endpoint")
    parser.add_argument("--remind", action="store_true", help="post due unacknowledged high-priority reminders")
    parser.add_argument("--ack-host", default="127.0.0.1")
    parser.add_argument("--ack-port", type=int, default=8080)
    return parser.parse_args(argv)


def report_coverage(products: Sequence[Product]) -> None:
    print_safe("Product coverage:")
    for product in products:
        methods = []
        if product.cpe_prefixes:
            methods.append("NVD CPE")
        if product.keywords and not product.require_cpe:
            methods.append("keyword fallback")
        if product.feeds:
            methods.append(f"{len(product.feeds)} vendor feed(s)")
        if product.kev_only:
            methods.append("KEV only")
        branch_note = f"; branches: {', '.join(product.branches)}" if product.branches else "; all versions"
        keyword_note = " (unanalyzed CVEs only)" if product.keywords and not product.require_cpe else ""
        if product.require_cpe:
            keyword_note = " (keyword fallback disabled)"
        print_safe(f"- {product.name}: {', '.join(methods) or 'no sources'}{keyword_note}{branch_note}")


def report_status(store: DedupStore) -> None:
    rows = store.open_alerts()
    open_rows = [row for row in rows if not row[4]]
    acknowledged = len(rows) - len(open_rows)
    critical = sum(bool(row[3]) or (row[2] is not None and row[2] >= CRITICAL_THRESHOLD) for row in open_rows)
    print_safe(f"Tracked product advisories: {len(rows)} | unacknowledged: {len(open_rows)} | acknowledged: {acknowledged} | KEV/Critical open: {critical}")
    for key, seen_at, cvss, kev, ack_at, ack_by, servers_json in open_rows:
        score = "KEV" if kev else (f"CVSS {cvss:.1f}" if cvss is not None else "unscored")
        try:
            server_names = ", ".join(json.loads(servers_json))
        except (ValueError, TypeError):
            server_names = ""
        suffix = f" | servers: {server_names}" if server_names else ""
        print_safe(f"- {key.upper()} | {score} | first seen {seen_at}{suffix}")


def send_reminders(store: DedupStore) -> int:
    token = os.getenv("SLACK_BOT_TOKEN", "")
    channel = os.getenv("SLACK_CHANNEL_ID", "")
    if not token or not channel:
        raise ValueError("SLACK_BOT_TOKEN and SLACK_CHANNEL_ID are required for --remind")
    try:
        age_hours = max(1, int(os.getenv("REMINDER_AGE_HOURS", "24")))
    except ValueError as exc:
        raise ValueError("REMINDER_AGE_HOURS must be an integer") from exc
    cves = list(dict.fromkeys(store.due_reminders(age_hours)))
    if not cves:
        print_safe("No unacknowledged high-priority advisories are due for a reminder.")
        return 0
    response = SESSION.post(
        "https://slack.com/api/chat.postMessage",
        headers={"Authorization": f"Bearer {token}"},
        json={"channel": channel, "text": "Reminder: acknowledge or resolve these security alerts: " + ", ".join(cves)},
        timeout=(10, 30),
    )
    response.raise_for_status()
    if not response.json().get("ok"):
        raise RuntimeError("Slack reminder failed")
    return len(cves)


class SlackAckHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/slack/actions":
            self.send_error(404)
            return
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        secret = os.getenv("SLACK_SIGNING_SECRET", "").encode()
        timestamp = self.headers.get("X-Slack-Request-Timestamp", "")
        signature = self.headers.get("X-Slack-Signature", "")
        if not secret or not timestamp.isdigit() or abs(time.time() - int(timestamp)) > 300:
            self.send_error(401)
            return
        expected = "v0=" + hmac.new(secret, b"v0:" + timestamp.encode() + b":" + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            self.send_error(401)
            return
        try:
            payload = json.loads(parse_qs(raw.decode()).get("payload", [""])[0])
            action = payload["actions"][0]
            if action.get("action_id") != "secbot_acknowledge":
                raise ValueError("unsupported action")
            db_path = Path(os.getenv("SECBOT_DB", "seen.db"))
            store = DedupStore(db_path)
            try:
                store.acknowledge(action["value"], payload.get("user", {}).get("id", "slack"))
            finally:
                store.close()
        except (ValueError, KeyError, json.JSONDecodeError):
            self.send_error(400)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Acknowledged")

    def log_message(self, fmt: str, *args: Any) -> None:
        logging.info("Slack action endpoint: " + fmt, *args)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    configure_logging(args.log)
    load_env(args.env_file)
    heartbeat = os.getenv("HEARTBEAT_URL") if not args.dry_run else None
    if args.ack_server:
        if not os.getenv("SLACK_SIGNING_SECRET"):
            logging.error("SLACK_SIGNING_SECRET is required for --ack-server")
            close_logging()
            return 1
        os.environ["SECBOT_DB"] = str(args.db)
        try:
            HTTPServer((args.ack_host, args.ack_port), SlackAckHandler).serve_forever()
        except OSError as exc:
            logging.error("cannot start acknowledgment endpoint: %s", exc)
            close_logging()
            return 1
    try:
        with single_instance(args.lock):
            if args.acknowledge:
                store = DedupStore(args.db)
                try:
                    updated = store.acknowledge(
                        args.acknowledge.upper(),
                        args.acknowledged_by,
                    )
                    logging.info(
                        "acknowledged %s across %d record(s)",
                        args.acknowledge.upper(),
                        updated,
                    )
                finally:
                    store.close()
                close_logging()
                return 0
            products = load_products(args.config)
            if args.coverage or args.check_config:
                report_coverage(products)
                if args.coverage or args.check_config:
                    close_logging()
                    return 0
            if args.remind:
                store = DedupStore(args.db)
                try:
                    sent = send_reminders(store)
                finally:
                    store.close()
                logging.info("reminded about %d advisory/advisories", sent)
                close_logging()
                return 0
            if args.status:
                store = DedupStore(args.db, read_only=True)
                try:
                    report_status(store)
                finally:
                    store.close()
                close_logging()
                return 0
            inventory = load_inventory(args.inventory)
            store = DedupStore(args.db, read_only=args.dry_run)
            try:
                count, failures = run(
                    products=products,
                    store=store,
                    webhook_url=os.getenv("SLACK_WEBHOOK_URL"),
                    nvd_api_key=os.getenv("NVD_API_KEY"),
                    dry_run=args.dry_run,
                    include_seed=args.include_seed,
                    inventory=inventory,
                )
            finally:
                store.close()
    except AlreadyRunning as exc:
        logging.warning("%s; skipping this run", exc)
        close_logging()
        return 0
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        logging.error("%s", exc)
        if heartbeat:
            ping_heartbeat(heartbeat, success=False)
        close_logging()
        return 1

    logging.info(
        "completed: %d new advisory/advisories, %d source failure(s)",
        count,
        failures,
    )
    if heartbeat:
        ping_heartbeat(heartbeat, success=True)
    close_logging()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
