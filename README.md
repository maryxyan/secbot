# secbot

`secbot` watches the NVD, the CISA Known Exploited Vulnerabilities (KEV) catalog,
FIRST's EPSS scores and optional vendor RSS/Atom feeds for security advisories that
affect the products you run, then posts at most 10 new alerts per run to Slack.
It is built to stay quiet: every post should be something you need to act on.

## What it alerts on

An advisory is posted when it affects a configured product **and** at least one of:

- CVSS 7.0 or higher (v4.0, then v3.1, v3.0, v2 are tried in that order),
- it is in CISA KEV (actively exploited),
- a vendor feed labels the release as security or urgent,
- CVSS is 4.0-6.9 but EPSS says exploitation is likely (50% or more).

CVEs that NVD has not scored yet are held back and alerted once they are scored, so
there is never a "not scored" alert for NVD. KEV and vendor feeds cover anything
actively exploited in the meantime.

Alerts also appear a second time, marked **UPDATE**, when a CVE we already reported
is added to KEV or is rescored up to Critical (9.0+).

## How matching works

- **CPE first.** NVD says which products a CVE affects. If NVD lists products and
  yours is not one of them, it is not a match, even if the text says "PHP".
- **Keywords are a fallback** for CVEs NVD has not analyzed yet, and match whole
  words only (`WHM` does not match `WHMCS`). Products with `require_cpe: true` never
  use the fallback.
- **Branches.** PHP, Apache, MySQL and MariaDB alert only when the affected range
  overlaps a branch you run (`8.3` means any 8.3.x).
- **KEV** is matched on vendor and product names only, not on descriptions.
- One CVE that hits several products is posted once, listing every product.

## Install

Run it as an unprivileged user, scheduled by a systemd timer:

```bash
sudo useradd --system --home /opt/secbot --shell /usr/sbin/nologin secbot
sudo git clone https://github.com/maryxyan/secbot /opt/secbot
sudo chown -R secbot:secbot /opt/secbot
cd /opt/secbot
sudo -u secbot python3 -m venv .venv
sudo -u secbot .venv/bin/pip install -r requirements.txt
sudo -u secbot cp .env.example .env
sudo chmod 600 .env
```

Edit `.env`: set `SLACK_WEBHOOK_URL`, and ideally `NVD_API_KEY` (free; it makes NVD
queries about ten times faster). Set `HEARTBEAT_URL` if you use a monitor such as
Healthchecks.io. **Never commit `.env`**; treat the webhook URL as a password.

Review `products.yaml` and narrow the branch lists to what you actually run, then:

```bash
sudo cp deploy/secbot.service deploy/secbot.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now secbot.timer
```

The timer runs every two hours with a small random delay. Logs go to the journal and
to `secbot.log` (rotated at 1 MB, 5 files kept). If you prefer cron, run the same
command as the `secbot` user, for example
`7 */2 * * * cd /opt/secbot && .venv/bin/python secbot.py`.

## Run by hand

```bash
.venv/bin/python secbot.py --dry-run                  # preview, posts nothing
.venv/bin/python secbot.py --dry-run --include-seed   # also show first-run items
.venv/bin/python secbot.py --status                   # tracked and unacknowledged alerts
.venv/bin/python secbot.py --coverage                 # product source coverage
.venv/bin/python secbot.py --check-config             # validate config and explain coverage
.venv/bin/python secbot.py                            # live run
```

**A dry run never writes `seen.db`.** It works on an in-memory copy, so you can run it
as often as you like. On the very first run each source is seeded silently (nothing old
is posted); `--include-seed` shows what would have been seeded.

Alerts include a direct source link, affected servers (when inventory is configured),
fixed versions where known, and a suggested response step. `--status` lists unacknowledged
records by urgency. The local DB tracks acknowledgments, not remediation; close out
retired records by archiving/re-seeding state according to the runbook.

## Configuration

`products.yaml` documents every field at the top of the file. The ones worth knowing:

| Field | Purpose |
|---|---|
| `cpe` | CPE 2.3 prefixes (preferred match) |
| `keywords` | Whole-word fallback for unanalyzed CVEs |
| `branches` | Versions you run; alerts must overlap one |
| `feeds` | Vendor RSS/Atom URLs (https only); each feed is its own source |
| `service` | Label shown in Slack (which service line is affected) |
| `verify_package` | Adds the "verify against your installed package" note |
| `require_cpe` | Disable the keyword fallback for ambiguous names |
| `kev_only` | Alert only for KEV (for example the Linux kernel, whose CVE volume is too high to watch by CVSS) |

The file is validated on startup: unknown fields, duplicate names, malformed CPE
prefixes and non-https feeds stop the run with a clear message instead of silently
matching nothing. Thresholds (`CVSS_THRESHOLD`, `EPSS_RESCUE_THRESHOLD`,
`MAX_POSTS`, `MAX_CVE_AGE_DAYS`) are constants at the top of `secbot.py`.
`--coverage` identifies configured CPE, keyword, KEV-only and vendor-feed methods; it
does not certify that a vendor feed is complete. Add only vendor URLs that the vendor
documents as security advisory feeds, then review them with `--dry-run`.

### Slack acknowledgments and reminders

Set `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`, and `SLACK_CHANNEL_ID` in `.env`.
Enable Interactivity in the Slack app and point its Request URL to
`https://your-host/slack/actions` (terminate HTTPS at a reverse proxy). Run the handler
as a separate service with access to the same database:

```bash
.venv/bin/python secbot.py --ack-server --ack-host 127.0.0.1 --ack-port 8080
```

Schedule `.venv/bin/python secbot.py --remind` daily. It posts KEV or CVSS 7+ alerts
that remain unacknowledged after `REMINDER_AGE_HOURS` (default 24) to
`SLACK_CHANNEL_ID`. Slack app scopes need `chat:write` and the bot must be in the channel.

## Reliability

- **No lost alerts.** A source's time window only advances after Slack accepts the
  message. If a post fails, the next run retries the same advisories.
- **No overlapping runs.** A lock file stops two runs writing `seen.db` at once.
- **Retries.** HTTP requests retry with backoff; Slack posts honour `Retry-After`.
  NVD results are paged and rate-limited.
- **Isolated sources.** Every vendor feed, KEV and NVD fail independently. After three
  failed runs in a row a source posts one Slack alert (once per outage).
- **Best-effort EPSS.** If FIRST is down, alerts still go out without it.
- **Heartbeat.** With `HEARTBEAT_URL` set, each completed run pings it. Alert on a
  *missing* ping and you will know if cron, the timer or the server dies.
- **Safe text.** Feed and CVE text is escaped, so it cannot `@channel` your team or
  inject links. Error messages never contain the webhook URL.
- **Back up `seen.db`.** If it is lost, sources re-seed silently, and anything
  published in the gap is missed.

## Tests

```bash
python -m unittest discover -s tests -v
```

The fixtures in `tests/fixtures/` are hand-written to match the NVD 2.0, KEV and Atom
formats. After deploying, replace them with real captures so format changes are
caught:

```bash
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:a:php:php:8.3.14:*:*:*:*:*:*:*&resultsPerPage=3" > tests/fixtures/nvd_page.json
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json > tests/fixtures/kev.json
```

(Real captures will contain different CVEs, so update the expected IDs in
`tests/test_secbot.py` when you swap them in.)

## Known limits

- **Slack webhooks cannot thread.** UPDATE alerts are separate messages. Threads need a
  Slack app with a bot token (`chat.postMessage`), which is a possible future change.
- **Backports.** CloudLinux, cPanel EasyApache and distro packages are often patched
  without a version bump, so "Fixed in" is a hint and not proof. Check the package
  changelog.
- **Cisco IOS XE and NX-OS** have a high CVE volume and many CVEs are for features
  you may not use. Watch the noise for a week and tune.

## Per-server inventory

Copy `inventory.yaml.example` to `inventory.yaml` and list the products and versions
installed on each server. When inventory is present, NVD and vendor data is filtered
to those exact product entries and Slack reports the matching server names. The
CVE.org fallback only labels servers when its affected-version data overlaps their
installed versions.

```bash
cp inventory.yaml.example inventory.yaml
.venv/bin/python secbot.py --dry-run --inventory inventory.yaml
```

## Acknowledgments

When `SLACK_BOT_TOKEN` is configured, Slack alerts include an **Acknowledge** button.
The button requires a Slack app Interactivity endpoint to call
`secbot.py --acknowledge CVE-ID --acknowledged-by USER-ID`. Acknowledgments can also
be recorded directly from the command line.

## Roadmap

Remaining roadmap: verified security feeds for WHMCS, CloudLinux/Imunify360,
Softaculous and Cisco PSIRT; richer alert lifecycle tracking (resolve/close as well as
acknowledge); and notifier adapters for email or PagerDuty. cPanel/WHM and LiteSpeed
RSS feeds, Slack callbacks and scheduled reminders are now supported. See
`docs/RUNBOOK.md` for operations.
