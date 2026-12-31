"""A default given where a secret is read (os.getenv('X', 'value'), getenv_docker in the WordPress Docker image's
wp-config, ENV.fetch, x || 'value') was printed: the call was taken for the value. Fake values only."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_pa02", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

V = "Zq7Fake" + "Val9xKp2"
LINES = ("password = os.getenv('DB_PASSWORD', '%s')", "API_TOKEN = os.environ.get(\"API_TOKEN\", \"%s\")",
         "define( 'DB_PASSWORD', getenv_docker('WORDPRESS_DB_PASSWORD', '%s') );",
         "define( 'AUTH_KEY', getenv_docker('WORDPRESS_AUTH_KEY', '%s') );", "secret = ENV.fetch('SECRET', '%s')",
         "const password = process.env.DB_PASSWORD || '%s';", "apiKey: process.env.API_KEY ?? `%s`,",
         "define('DB_PASSWORD', $_ENV['DB_PASSWORD'] ?? '%s');", "$token = getenv('TOKEN') ?: '%s';")
failed = [l for l in LINES for f in (vwc.redact_secrets, vwc.redact) if V in f(l % V)]
for keep in ("color = theme.get('primary', 'blue')", "pass: a || b", "timeout = cfg.get('t', '30s')"):
    if vwc.redact_secrets(keep) != keep:
        failed.append(keep)
print("FAIL %s" % failed if failed else "ok   defaults given where a secret is read are masked")
sys.exit(1 if failed else 0)
