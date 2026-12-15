# secbot runbook

Short answers to "what do I do when...". Anything marked **(proposed)** is a
suggested team policy, not something the code enforces. Agree on it with your
team and edit it here.

## Reading an alert

```
🔴 *CVE-2026-1001*
PHP | Service: Web stack | CVSS 9.8 | EPSS 71% | 2026-12-01 | NVD
Attack profile: Remotely exploitable, no authentication, no user interaction.
Fixed in (per NVD ranges): 8.3.15
Verify against your installed package before acting.
```

- 🔴 means CISA KEV (actively exploited) or CVSS 9.0+. 🟠 means CVSS 7.0-8.9, or a
  lower score with a high EPSS (exploit probability).
- **UPDATE:** in the title means we already alerted on this CVE and something got
  worse: it was added to KEV, or its score rose to Critical.
- **Service** is a label from `products.yaml` that says which service line is affected.
- **Fixed in** comes from NVD version ranges. Distro packages (CloudLinux, cPanel's
  EasyApache) are often patched without a version bump, so check the package changelog
  before assuming you are exposed or safe.

## Response targets (proposed)

| Alert | Act within |
|---|---|
| 🔴 KEV / actively exploited | 24 hours |
| 🔴 CVSS 9.0+ | 72 hours |
| 🟠 CVSS 7.0-8.9 | 7 days |

Acknowledge an alert with the Slack **Acknowledge** button when a Slack app is
configured, or record it with:

```bash
.venv/bin/python secbot.py --acknowledge CVE-2026-1001 --acknowledged-by alice
```

The button records acknowledgment when the Slack app's Interactivity Request URL is
configured to the secbot endpoint below. Replies and threads remain manual.

## Review exposure and source coverage

Run `.venv/bin/python secbot.py --status` for tracked unacknowledged alerts, ordered
with KEV/Critical items first. The list is an acknowledgment queue; it does not prove
that a host is still exposed or that remediation is complete. Use
`.venv/bin/python secbot.py --coverage` to review which matching methods and vendor
feeds are configured per product.

## Reminders and Slack button callbacks

The optional Slack callback listener uses Slack request signing verification. Keep it
behind an HTTPS reverse proxy and expose only `/slack/actions`. Run it as a separate
service using the same `.env` and `seen.db` as the scheduled job. Schedule
`.venv/bin/python secbot.py --remind` daily; it posts unacknowledged KEV/CVSS 7+ CVEs
older than `REMINDER_AGE_HOURS` (default 24) to `SLACK_CHANNEL_ID`.

## Per-server inventory

Copy `inventory.yaml.example` to `inventory.yaml`, then list installed product
branches for each server. Without an inventory file, secbot retains the
`products.yaml` branch configuration.

## Add or change a product

1. Edit `products.yaml` (see the field list at the top of the file).
2. Run `.venv/bin/python secbot.py --dry-run --include-seed` and read what it would send.
3. Commit. New products are seeded silently on their next run, so they will not
   flood the channel with old CVEs.

Check CPE names against NVD's CPE dictionary: a wrong prefix silently matches nothing.

## A source keeps failing

The bot posts to Slack after 3 failed runs in a row, once per outage. Check
`secbot.log` (or `journalctl -u secbot`). Typical causes: the NVD API key expired, a
vendor changed its feed URL, or outbound HTTPS is blocked. Fix the cause; the next
successful run clears the counter.

## No alerts for a long time

Silence is normal, but verify the bot is alive: the heartbeat monitor should show
recent pings. If `HEARTBEAT_URL` is not set, check `systemctl list-timers secbot.timer`
and the last lines of `secbot.log`.

## Re-seed or reset state

`seen.db` holds what was already alerted. **Deleting it makes every source seed itself
again silently**, which is safe (nothing old is posted), but anything published during
the gap since the last run is lost. Prefer restoring from backup:

```bash
sudo systemctl stop secbot.timer
cp /backups/secbot/seen.db /opt/secbot/seen.db
sudo systemctl start secbot.timer
```

## Rotate the Slack webhook

1. Slack app settings → Incoming Webhooks → add a new webhook, then revoke the old one.
2. Update `SLACK_WEBHOOK_URL` in `/opt/secbot/.env` (mode 600, owned by `secbot`).
3. Run `sudo systemctl start secbot.service` and watch for errors.

## Update the bot

```bash
cd /opt/secbot && git pull
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests
.venv/bin/python secbot.py --dry-run
```

`seen.db` migrates automatically. Dry runs never write to it.

## Review (proposed: quarterly)

- Does `products.yaml` still match what you run? Remove what you retired.
- Was the channel too noisy or too quiet? Tune `CVSS_THRESHOLD`, `EPSS_RESCUE_THRESHOLD`,
  or mark a noisy product `kev_only: true` in `products.yaml`.
- Did anything slip through that you only learned about elsewhere? Add its source.
