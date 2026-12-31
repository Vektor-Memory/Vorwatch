"""python3 parity/cloudflare_live.py  - owner-run: the Cloudflare posture check against your real zone, read requests only.

Set VORWATCH_CF_API_TOKEN (read permissions only: Zone, Zone Settings, DNS, SSL and Certificates, Zone WAF,
Bot Management) and VORWATCH_CF_ZONE_ID in the environment. The token is never printed. Offline mode and
"vorwatch cloud off cf-posture" still block it, and each call is written to the usual ledger.
Exit: 0 everything was read, 1 something was not checked, 2 not set up."""
import importlib.machinery
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load():
    path = os.path.join(HERE, "..", "bin", "vorwatch-cloud")
    loader = importlib.machinery.SourceFileLoader("vorwatch_cloud_live", path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.path.insert(0, os.path.dirname(path))
    loader.exec_module(module)
    return module


class Run:
    def __init__(self):
        self.finds, self.errors, self.stats = [], [], []

    def find(self, group, severity, where, what, why, fix):
        self.finds.append("%s  %s: %s" % (severity, where, what))

    def err(self, group, text):
        self.errors.append(text)


def main():
    if not os.environ.get("VORWATCH_CF_API_TOKEN") or not os.environ.get("VORWATCH_CF_ZONE_ID"):
        print(__doc__)
        return 2
    cloud = load()
    real, asked = cloud.call, []

    def read_only(service, url, sent, headers=None, body=None, **more):
        if body is not None or more.get("method") not in (None, "GET"):
            raise RuntimeError("refused: not a read request")
        asked.append(url)
        return real(service, url, sent, headers, opted=True)

    cloud.call = read_only
    run = Run()
    try:
        cloud.check_cloudflare(run)
    except OSError as e:     # includes "off" and offline
        run.err("cloud", "not run: %s" % e)
    for line in run.finds:
        print(line)
    for line in run.errors:
        print("NOT CHECKED  " + line)
    for line in run.stats:
        print("note  " + line)
    print("%d read requests, %d findings, %d not checked" % (len(asked), len(run.finds), len(run.errors)))
    return 1 if run.errors or not asked else 0


if __name__ == "__main__":
    sys.exit(main())
