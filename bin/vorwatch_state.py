"""Read-only summary of a Vorwatch data folder, for the Prometheus exporter and the Nagios/Zabbix check.
Only counts and times leave this module: never alert text, file names or addresses."""
import os
import re
import stat
import time

LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)[^\]]*\] ALERT: (.*)$")
URGENT_KINDS = (("threat_blocklist", "threat blocklist"), ("known_bad_ssh", "KNOWN-BAD IP"),
                ("file_integrity", "Critical file hash"), ("rootkit", "Rootkit scan"),
                ("known_exploited", "Known Exploited"), ("critical", "CRITICAL"))
WATCHES = ("app", "cert", "file", "hardening", "health", "hidden", "inventory", "lib-vuln", "posture",
           "process", "rule", "software-eol", "software-version", "image-age", "node-version", "token")
KINDS = tuple(k for k, _ in URGENT_KINDS) + tuple(w.replace("-", "_") for w in WATCHES) + ("scan_error", "other")
URGENT = frozenset(k for k, _ in URGENT_KINDS)


def data_dir(given=None):
    """--dir, then VORWATCH_DIR, then the config file's VORWATCH_DIR line (read, not run), then ~/.vorwatch
    (the program's own default), then /var/lib/vorwatch (systemd and packages) if only that one exists."""
    if given or os.environ.get("VORWATCH_DIR"):
        return given or os.environ["VORWATCH_DIR"]
    found = _configured(os.environ.get("VORWATCH_CONFIG") or "/etc/vorwatch/vorwatch.conf")
    if found:
        return found
    home = os.path.expanduser("~/.vorwatch")
    return home if os.path.isdir(home) or not os.path.isdir("/var/lib/vorwatch") else "/var/lib/vorwatch"


def _believed(config, info):
    """not world writable, and written by root, this user, the user behind sudo (as the vorwatch program
    accepts), or placed in a folder only root can add files to (so another account, such as a monitor, reads it)"""
    if info.st_mode & 2:
        return False
    if info.st_uid in (0, os.getuid()) or str(info.st_uid) == os.environ.get("SUDO_UID"):
        return True
    folder = os.stat(os.path.dirname(os.path.abspath(config)))
    return folder.st_uid == 0 and not folder.st_mode & 0o022


def _configured(config):
    """The config's VORWATCH_DIR, or "". A file another user could have written is not believed."""
    found = ""
    try:
        info = os.stat(config)
        if not stat.S_ISREG(info.st_mode) or (os.name != "nt" and not _believed(config, info)):
            return ""
        with open(config, encoding="utf-8", errors="replace") as f:
            for line in f.read(1 << 20).split("\n"):
                m = re.match(r"""\s*(?:export\s+)?VORWATCH_DIR=(?:"([^"]*)"|'([^']*)'|([^\s#;]*))""", line)
                if m:
                    found = next((g for g in m.groups() if g is not None), "")
    except OSError:
        return ""
    found = found.replace("${HOME}", "~").replace("$HOME", "~")
    return "" if "$" in found or "`" in found else os.path.expanduser(found)


def kind_of(message):
    for kind, needle in URGENT_KINDS:
        if needle in message:
            return kind
    if "-SCAN-ERROR:" in message:
        return "scan_error"
    m = re.match(r"([A-Z][A-Z-]*)-WATCH:", message)
    if m and m.group(1).lower() in WATCHES:
        return m.group(1).lower().replace("-", "_")
    return "other"


def read(folder, hours=24, now=None):
    """{'counts': {kind: n}, 'last_check': epoch or None, 'baseline': bool}. OSError if the folder or log cannot be read."""
    now = time.time() if now is None else now
    os.listdir(folder)
    counts = dict.fromkeys(KINDS, 0)
    try:
        with open(os.path.join(folder, "alerts.log"), encoding="utf-8", errors="replace") as f:
            for line in f:
                m = LINE.match(line)
                if not m:
                    continue
                try:
                    stamp = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
                except (ValueError, OverflowError):
                    continue
                if stamp >= now - hours * 3600:
                    counts[kind_of(m.group(2))] += 1
    except FileNotFoundError:
        pass
    last = None
    # last-check is touched by the systemd unit; the others are rewritten by every "vorwatch check"
    for name in ("last-check", "rules-state.txt", "seen-outbound-ips.txt"):
        try:
            last = os.path.getmtime(os.path.join(folder, name))
            break
        except OSError:
            pass
    return {"counts": counts, "last_check": last, "baseline": os.path.isfile(os.path.join(folder, "baseline.txt"))}
