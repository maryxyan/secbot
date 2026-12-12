# secbot

`secbot` watches the NVD, CISA Known Exploited Vulnerabilities catalog, and
optional vendor RSS/Atom feeds for actionable security advisories, then posts
at most 10 new alerts to Slack every two hours.

## Behavior

- Alerts on CVSS 7.0+, CISA KEV entries, or vendor-labeled security/urgent releases.
- Uses CPE matching first and configured keywords as a fallback.
- Filters PHP, Apache, MySQL, and MariaDB advisories to configured branches.
- Silently seeds each source on its first successful run.
- Deduplicates by CVE/product or vendor advisory identifier in SQLite.
- Adds a package-verification note for Apache, PHP, MySQL, and MariaDB.
- Logs source failures and alerts after three consecutive failures.

## Installation

```bash
sudo mkdir -p /opt/secbot
sudo chown "$USER":"$USER" /opt/secbot
cd /opt/secbot
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
chmod 600 .env
```

Set `SLACK_WEBHOOK_URL` and, optionally, `NVD_API_KEY` in `.env`. Never commit
`.env`. Review `products.yaml` and narrow the branch lists to the versions you
run. Add vendor RSS/Atom URLs under each product's `feeds` list.

## Run

```bash
.venv/bin/python secbot.py --dry-run
.venv/bin/python secbot.py
```

The first dry run seeds source state and prints no alerts. The first live run
also posts nothing old. Run the dry run with a fresh database to inspect alerts:

```bash
.venv/bin/python secbot.py --dry-run --db /tmp/secbot-preview.db
```

Schedule a live run every two hours:

```cron
0 */2 * * * cd /opt/secbot && /opt/secbot/.venv/bin/python /opt/secbot/secbot.py >>/opt/secbot/secbot.log 2>&1
```

## Configuration

`products.yaml` contains CPE prefixes, keyword fallbacks, supported branches,
and optional vendor feed URLs. CPE matching is preferred; keywords can produce
false positives, so keep them specific. Vendor feeds are only alerted when an
entry contains `security`, `vulnerab`, `urgent`, `patch`, or `cve`.

The bot stores `seen.db` and source state in SQLite. Back up `seen.db` before
moving the installation, and keep it writable by the service account.
