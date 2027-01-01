"""WordPress keys and salts, DB_PASS, a value with a backslash and a template string are masked as call arguments.
Fake values only."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_ma03", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

V = "Zq7Fake" + "Val9xKp2"
LINES = ("define('AUTH_KEY', '%s');", "define( 'SECURE_AUTH_KEY', '%s' );", "define('LOGGED_IN_KEY', '%s');",
         "define('NONCE_SALT', '%s');", "define('AUTH_SALT', '%s');", "define('DB_PASS', '%s');",
         "setPassword(\"ab\\\"%s\")", "define('DB_PASSWORD', 'x\\\\%s');", "client.setToken(`%s`)")
failed = [l for l in LINES for f in (vwc.redact_secrets, vwc.redact) if V in f(l % V)]
for keep in ("define('TOKEN_TTL_NAME', TTL);", "field.setPassword(value)", "define('WP_DEBUG', false);"):
    if vwc.redact_secrets(keep) != keep:
        failed.append(keep)
print("FAIL %s" % failed if failed else "ok   WordPress keys and escaped argument values are masked")
sys.exit(1 if failed else 0)
