# Dashboard (vorwatch-ui)

A small web page for reading Vorwatch results. It changes nothing Vorwatch watches. It writes two files for a signed-in operator or admin: `decisions.json` (a finding set aside) and `ui-work.json` (status, assignee and comment on the Team work page). `install.sh` does not install it; build it from the `ui` folder.

## Run

```bash
cargo build --release -j 4
./target/release/vorwatch-ui --demo                       # sample data
sudo ./target/release/vorwatch-ui --data /root/.vorwatch  # your data folder
```

Use the folder set in `VORWATCH_DIR`. The installer's suggested folder is `vorwatch` in your home folder, not `.vorwatch`.

It prints an address with a new access token. The default port is 7878 (`--port N`).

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

The password (12 or more characters) is read from the terminal. Once a team exists the shared token no longer opens pages. `viewer` reads pages. `operator` can also set findings aside (with a reason, 1 to 365 days), update team work and download reports. `admin` is the same on the web; users are managed with `vorwatch-ui user` on the server. A second factor for one member: `--totp-enable --user ada`.

## Reports and servers

The Reports page shows the evidence report and downloads it as HTML, Markdown or text, and findings as CSV or JSON. `--fleet FOLDER` shows the reports made by `vorwatch fleet export` under Servers.

## Forwarding (off by default)

New CRITICAL and HIGH findings can be sent to a webhook, Slack or Telegram while the dashboard runs. Set `VORWATCH_UI_WEBHOOK_URL`, `VORWATCH_UI_SLACK_URL`, or `VORWATCH_UI_TELEGRAM_TOKEN` with `VORWATCH_UI_TELEGRAM_CHAT_ID`, in the environment or a file passed with `--config`. Also `VORWATCH_UI_INTERVAL` (seconds, default 300). Messages contain finding titles and file paths. It obeys the `ui-forward` switch and offline mode, and needs `vorwatch-cloud` installed.

## Not there yet

Editor and CI integration, managing users from the web, undoing a set-aside early. Operating system package findings appear only as alerts.

The dashboard runs on Linux: a static aarch64 build is installed on one server. The CVE, Projects and Attack paths pages have not been confirmed there.
