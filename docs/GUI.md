# Dashboard (vorwatch-ui)

A small web page for reading Vorwatch results. It changes nothing Vorwatch watches. It can save a finding set aside (`decisions.json`), team work notes (`ui-work.json`) and, for a team admin, which add-on checks are on. `install.sh` downloads it only with `--with-dashboard`; you can also build it from the `ui` folder. A program named `vorwatch-ui` put next to `install.sh` (your own build) is installed as it is, without a checksum, and `install.sh` says so.

## Pages

Overview, Findings, CVEs, Licences, Components, Projects, Attack paths, Coverage, Checks, History, Reports, Alerts, Servers, Team work. The Checks page needs `vorwatch-checks` installed. Licences and Components, and the SBOM download on Reports, show what `vorwatch sbom --out DATAFOLDER/sbom.cdx.json` last saved. History links to a comparison of two dates. What each page holds is listed in [ui/README.md](../ui/README.md).

The Coverage page also shows the last backup check (`vorwatch backup`), read only. It starts nothing. A result older than two days is shown as not current. The preview build does not have this part yet.

`vorwatch-ui --help` lists all options and user commands. Set `VORWATCH_UI_TOKEN` (24 or more letters and digits) to keep the same token across restarts.

## Install the preview

```bash
sudo bash install.sh --with-dashboard      # add --defaults for no questions
sudo vorwatch-ui --data /var/lib/vorwatch  # your data folder (VORWATCH_DIR)
```

This downloads one file from the [dashboard-preview-0.17.0](https://github.com/Vektor-Memory/Vorwatch/releases/tag/dashboard-preview-0.17.0) pre-release on GitHub, for Linux x86_64 or aarch64. The installer holds its size and SHA-256, and installs nothing if they differ. The file is not signed. It is a preview: Vorwatch 0.17.0 is not released yet. `vorwatch uninstall` removes it. Licences of the software in it: `/usr/local/share/vorwatch/DASHBOARD-NOTICES.txt`.

The preview build was pinned before the newer features (known exploited and EPSS on Findings, sorting and filter links, grouping, next actions, licences and components, SBOM download, age and compare, bulk set-aside and undo, campaigns, SLA targets and path owners) and before the latest fleet fixes; build from the `ui` folder to get them.

## Build and run

```bash
cd ui
cargo build --release -j 4
./target/release/vorwatch-ui --demo                       # sample data
sudo ./target/release/vorwatch-ui --data /root/.vorwatch  # your data folder
```

Use the folder set in `VORWATCH_DIR`. The setup questions suggest `/var/lib/vorwatch`.

It prints an address with a new access token. The default port is 7878 (`--port N`).

The npm package does not include the dashboard. To build it with the commands above you need Rust 1.85 or newer, `cargo` and a C linker on that machine (on Ubuntu 24.04: `sudo apt install cargo-1.91 rustc-1.91 gcc libc6-dev`, then `RUSTC=rustc-1.91 cargo-1.91 build --release -j 4`; the plain `cargo` package is too old), or build on another Linux machine of the same kind and copy `target/release/vorwatch-ui` across.

## From another computer: SSH tunnel

The dashboard only listens on loopback and will refuse any other address. On your own computer:

```bash
ssh -L 7878:127.0.0.1:7878 you@server
```

Then open the printed address. If you use a different local port, start the dashboard with `--allow-host localhost:PORT`.

## Second factor (TOTP, off by default)

```bash
sudo ./target/release/vorwatch-ui --data /root/.vorwatch --totp-enable
```

Add the printed key to an authenticator app. It is shown once. Signing in then needs the token and a 6 digit code. Each code works once, and five wrong codes pause sign-in for five minutes. To turn it off, delete `ui-totp.secret` in the data folder. The server clock must be about right.

## Team sign-in (off by default)

```bash
sudo ./target/release/vorwatch-ui user add ada --role admin --data /root/.vorwatch
```

The password (12 or more characters) is read from the terminal. Once a team exists the shared token no longer opens pages. `viewer` reads pages. `operator` can also set findings aside (with a reason, 1 to 365 days), undo that, update team work and campaigns and download reports. `admin` can also switch add-on checks on and off; users are managed with `vorwatch-ui user` on the server. A second factor for one member: `--totp-enable --user ada`.

## Reports and servers

The Reports page shows the evidence report and downloads it as HTML, Markdown or text, and findings as CSV or JSON. `--fleet FOLDER` shows the reports made by `vorwatch fleet pull` or `fleet export` under Servers and merges them into Team work; signatures and notes are described in [ui/README.md](../ui/README.md#fleet-reports).

## Deadline targets and path owners (off unless set)

`VORWATCH_UI_SLA=CRITICAL=7,HIGH=30` (days from first seen) and `VORWATCH_UI_OWNERS=/srv/app=ada` (suggested assignee by path), in the environment or the `--config` file.

## Forwarding (off by default)

New CRITICAL and HIGH findings can be sent to a webhook, Slack or Telegram while the dashboard runs. Set `VORWATCH_UI_WEBHOOK_URL`, `VORWATCH_UI_SLACK_URL`, or `VORWATCH_UI_TELEGRAM_TOKEN` with `VORWATCH_UI_TELEGRAM_CHAT_ID`, in the environment or a file passed with `--config`. Also `VORWATCH_UI_INTERVAL` (seconds, default 300). Messages contain finding titles and file paths. It obeys the `ui-forward` switch and offline mode, and needs `vorwatch-cloud` installed.

## Not there yet

Editor and CI integration from inside the dashboard (both exist outside it), managing users from the web. Operating system packages are listed on the CVEs page, not on Findings.

The dashboard runs on Linux: a static aarch64 build is installed on one server. The CVE, Projects and Attack paths pages have not been confirmed there. The preview builds are opened with sample data in CI.

## Sign-in through a reverse proxy

Off unless `VORWATCH_UI_PROXY_HEADER` and `VORWATCH_UI_PROXY_SECRET` (24 or more letters and digits) are set. Your proxy must overwrite that header and `X-Vorwatch-Proxy-Secret` on every request and pass an allowed Host (`--allow-host`). The user must already be an active team member (names are a-z 0-9 . - _). Sign out happens at the proxy. The dashboard listens on loopback only. Tried with nginx 1.24 password sign-in on one machine; not with an OIDC or SAML proxy.

## VS Code: Scan workspace

Install [Vorwatch findings](https://marketplace.visualstudio.com/items?itemName=vektor-memory.vorwatch-findings) from the Visual Studio Marketplace, or run `code --install-extension vektor-memory.vorwatch-findings`. The extension does not include Vorwatch, and Vorwatch 0.17.0 is not released yet: until then, scan with a git copy of the `release-0.17.0` branch.

Set `vorwatch.ciPath` in your user settings to the full path of `vorwatch-ci`. It runs only in a trusted workspace. Run in VS Code 1.151 on Windows; not yet on Linux or macOS.
