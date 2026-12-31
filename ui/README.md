# vorwatch-ui

A small local web dashboard for [Vorwatch](https://github.com/Vektor-Memory/Vorwatch). It reads Vorwatch's data folder
and changes nothing that Vorwatch watches. It can write three files for you: `decisions.json` (a finding set
aside), `ui-work.json` (team work notes) and, for a team admin, which add-on checks are on.

| Page | Shows |
|---|---|
| Overview | open issues, dormant, new in 7 days, fixed; then all findings, running, reachable, tried; recommended next actions; severity counts that open the matching findings |
| CVEs | sortable, filterable CVE rows with known exploited, EPSS, fixed version, first seen, the upgrade command to copy, running or installed only, OpenVEX and CycloneDX VEX, CSV, and the found-and-gone history as CSV or JSON |
| Licences | the licence report `vorwatch sbom` saved in the data folder; the saved SBOM downloads from Reports (operator) |
| Findings | search and filters (including known exploited), EPSS and fixed version, sorting, filters kept in the address, grouping by package or file, "Exploitable now / All", a side panel with why, fix, evidence, reachability, timeline; bulk set-aside and undo |
| Components | the packages in the saved SBOM |
| Checks | add-on checks (needs `vorwatch-checks`) |
| Coverage | each area with counts, marked checked, partly checked, not checked or alerts only |
| Projects | grade, merge gate and trend for each project folder |
| Attack paths | internet, port, service, weakness, with unknown links shown as not known |
| History, Alerts | findings per scan, alerts per day, found and fixed per week, open age and time to fix, a comparison of two dates (CVEs only), the alert list |
| Servers | this server and, with `--fleet FOLDER`, the reports made by `vorwatch fleet export` |
| Team work | open findings merged across those servers, with status, assignee and comment (operator or admin; kept in `ui-work.json`), filters and a CSV export; campaigns (a named set of findings with an owner and due date) |
| Reports | a formatted evidence report with download as a document (HTML), Markdown or text, findings as CSV or JSON, and the commands to schedule it. It is not a certification, audit or penetration test |

Keys on Findings: up and down move, Enter opens, Escape closes, `/` searches. Black and white themes; severity colours
always come with a shape and a word. Library, software and host items are not assessed for reachability.

## Run

A preview build for Linux: `sudo bash install.sh --with-dashboard` in the folder above (see `docs/GUI.md`). The preview build was pinned before the newer features (known exploited and EPSS on Findings, sorting and filter links, grouping, next actions, licences and components, SBOM download, age and compare, bulk set-aside and undo, campaigns, SLA targets and path owners) and before the latest fleet fixes; build from the `ui` folder to get them. To build it:

```
cargo build --release -j 4
./target/release/vorwatch-ui --demo                      # sample data
sudo ./target/release/vorwatch-ui --data /root/.vorwatch # your server
```

Open the address it prints. From another computer use an SSH tunnel: `ssh -L 7878:127.0.0.1:7878 you@server`
(for a different local port add `--allow-host localhost:PORT`).

It needs read access to the data folder, which is usually owned by root. Full exposure detail comes from
`app-scan.json` and `app-history.jsonl`, written by the `vorwatch-appscan` helper of this 0.17.0 tree. Without them the
dashboard reads `app-findings.txt` and shows exposure as "not assessed".

## Second factor (off by default)

```
sudo ./target/release/vorwatch-ui --data /root/.vorwatch --totp-enable
```

Add the printed key to any authenticator app. Signing in then asks for the token and a 6 digit code. Each code works
once; five wrong codes pause sign-in for five minutes. Lost the phone? Delete `ui-totp.secret` in the data folder
on the server. Nothing is sent anywhere. The server clock must be roughly right.

## Team sign-in and roles (off by default)

```
sudo ./target/release/vorwatch-ui user add ada --role admin --data /root/.vorwatch
sudo ./target/release/vorwatch-ui --data /root/.vorwatch --totp-enable --user ada   # optional
```

The password (12 or more characters) is read from the terminal or stdin. Once a team exists the shared token no longer
opens pages.

| Role | Can |
|---|---|
| viewer | read pages |
| operator | also set findings aside (reason and 1 to 365 days), undo that, update team work and campaigns, and download reports and exports |
| admin | also switch add-on checks on and off; users are managed with `vorwatch-ui user` on the server |

Setting aside writes a decision (accepted risk, false positive or not affected, which needs a justification) that `vorwatch triage` and alerts also follow. It ends on its date or when undone.
A damaged team file lets nobody in. To go back to the token, delete `ui-team.json`.

## Sign-in through a proxy

With proxy sign-in the proxy is the only check of who a person is. The dashboard asks for no password and no
authenticator code, even for a user who has one here. Turn on multi-factor sign-in in the proxy.

## Forwarding (off by default)

New CRITICAL and HIGH findings, and new critical alerts, can be sent on. Set environment variables, or put the same
`KEY=VALUE` lines in a file and pass `--config FILE` (keep it readable only by you).

| Setting | Meaning |
|---|---|
| `VORWATCH_UI_WEBHOOK_URL` | https address that receives `{"text", "content"}` |
| `VORWATCH_UI_SLACK_URL` | Slack incoming webhook |
| `VORWATCH_UI_TELEGRAM_TOKEN`, `VORWATCH_UI_TELEGRAM_CHAT_ID` | Telegram bot |
| `VORWATCH_UI_INTERVAL` | seconds between checks (default 300) |
| `VORWATCH_UI_STATE` | record of what was sent (default `ui-forwarded.txt` in the data folder) |

Messages contain finding titles and file paths, so these leave your server. The first pass only records what already
exists. It forwards only while the dashboard is running. The record file is all that forwarding writes.

## Security

- Listens on loopback only. A new random access token at each start (or `VORWATCH_UI_TOKEN`).
- Sign-in gives the browser a separate session cookie for 12 hours; a restart ends all sessions.
- Requests are limited in size and time, and links inside the data folder are not followed.
- The Host header must match, the cookie is HttpOnly and SameSite=Strict, and a strict content policy is set.
- No route changes the server. Setting aside needs a named user, the role, and a per-session CSRF value. Finding text is escaped, and values that look like secrets are masked
  (a safety net: Vorwatch already leaves secret values out).
- Plain http on loopback. Cookies are shared between ports on one host name, so do not run untrusted local web
  servers on the computer you browse it from.

## Not yet

- Editor and CI links inside the dashboard, managing users from the web.
- Operating system package (apt) issues are on the CVEs page and in alerts, not on Findings.

Licence: Apache-2.0, as Vorwatch.

## Outside calls

Forwarding obeys `vorwatch cloud` (service `ui-forward`) and offline mode, and each send is recorded. It needs the
`vorwatch-cloud` helper in /usr/local/bin (or set VORWATCH_CLOUD_BIN); without it nothing is sent.

## Fleet reports

`--fleet FOLDER` reads the files `vorwatch fleet pull` or `fleet export` wrote (up to 200). Signatures are checked as `fleet view` does: `FOLDER/keys/NAME.key`, else `VORWATCH_FLEET_KEY_FILE`; with neither, a report is shown with an "unsigned" note. A report or source older than 36 hours is noted. A failed pull, or a report that has gone, is shown as a problem. A server with no findings listed is not proven clean.

## SLA targets and path owners

Both are off unless set, in the `--config` file or the environment.

- `VORWATCH_UI_SLA=CRITICAL=7,HIGH=30,MEDIUM=90`: days allowed from first seen. Findings show within, at risk (last fifth of the time), breached, no date or no target, and can be filtered by it. The report counts them.
- `VORWATCH_UI_OWNERS=/srv/app=ada,/srv/app/web=oli`: suggests an assignee on Team work by the longest matching path. A saved assignment wins.
