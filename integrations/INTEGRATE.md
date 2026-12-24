# Integrations: wiring and status

Alert only. Nothing here is published, uploaded or hosted. Test: `python tests/test_integrations.py` (18 tests).

## Status

| Item | Path | Checked | Not tested |
|---|---|---|---|
| GitHub composite action | `github-action/` | scan script run locally, YAML parses, syntax against GitHub docs | real runner, SARIF upload |
| GitLab CI component | `gitlab-component/templates/vorwatch.yml` | YAML parses, inputs match, format against GitLab docs | real pipeline |
| Docker and compose | `docker/` | YAML settings only | image build, container run (Docker daemon was off) |
| Ansible role | `ansible/` | YAML parses | any Ansible run |
| cloud-init | `cloud-init/vorwatch.yaml` | `cloud-init schema` (WSL) | a real first boot |
| deb | `packaging/build-deb.sh` | built, listed, extracted, `version` run (WSL Ubuntu 24.04) | `dpkg -i`, upgrade, removal |
| rpm | `packaging/build-rpm.sh` | `--spec-only` | `rpmbuild` (not installed) |
| Installer | `installer/` | checksum, unsafe archive and http refusal, unpack | root install, https download |
| Prometheus exporter | `monitoring/vorwatch-exporter` | output format | node_exporter, promtool |
| Grafana dashboard | `monitoring/grafana-dashboard.json` | metric names match | import into Grafana |
| Nagios / Zabbix | `monitoring/vorwatch-check`, `zabbix-vorwatch.conf` | exit codes, output | real Nagios or Zabbix |
| Discord, Teams, ntfy, PagerDuty | `notify/vorwatch-notify-chat` | local fake server: off by default, offline, redaction, ledger, no redirects | real services |
| systemd units, logrotate | `systemd/`, `logrotate/` | `systemd-analyze verify`, forced rotation (WSL) | a running timer |

## Wiring needed in shared files

1. Notifications
   - Copy `notify/vorwatch-notify-chat` to `bin/`; add it to `package.json` `files` and the `install.sh` list.
   - In `vorwatch` `notify_more()`, pipe `$RUN_ALERTS` to it the same way as `vorwatch-notify`.
   - In `vorwatch-cloud` `SERVICES`, add `discord`, `teams`, `ntfy`, `pagerduty` as `(False, True, ...)`. Until then `vorwatch cloud list|on` does not show them; use `vorwatch-notify-chat on NAME`.
   - Add the settings named in the script's help to `vorwatch.conf.example` and `docs/CONFIG.md`.
   - The existing `VORWATCH_WEBHOOK_URL` also works with Discord: do not point both at one channel.
2. Last check time: at the end of `cmd_check`, add `touch "$DIR/last-check"`. Without it, cron installs rely on state-file times.
3. Monitoring tools: install `vorwatch-check`, `vorwatch-exporter` and `vorwatch_state.py` in one folder (`/usr/local/bin`). They need read access to the data folder (`--dir`, else `VORWATCH_DIR`, else the config file's `VORWATCH_DIR`, else `~/.vorwatch`, else `/var/lib/vorwatch`; a monitoring user usually needs `--dir`). Exporter schedule: run it after each check with `--out`.
4. `build-deb.sh` / `build-rpm.sh` do not include notify or monitoring until step 1 and 3 put them in `bin`.

## Found in shared files (not edited)

- `install.sh --defaults` copies `vorwatch.conf.example` without `chmod 600`, so the file that later holds keys can be world-readable. The new installer and packages set 600.
- `ci-templates/github-actions.yml` uses `codeql-action/upload-sarif@v3`; v4 is current.

## Before anyone publishes

- Action and component need their own repository layout (`action.yml` at a path users can reference; `templates/` at the GitLab project root).
- Set `VORWATCH_MAINTAINER` for the deb.
- Replace the `REPLACE_` values in cloud-init.
