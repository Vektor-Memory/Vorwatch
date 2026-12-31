"""A literal beside a secret name in code (fallback, keyed call, comparison, typed declaration) is masked. Fake values only."""
import importlib.machinery
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("vwc_r2", os.path.join(BIN, "vorwatch-cloud"))
vwc = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(vwc)

V = "Zq7Fake" + "Val9xKp2"
LINES = ('password = os.getenv("PASSWORD", "%s")', 'password = process.env.PASSWORD || "%s"',
         'password = ENV.fetch("PASSWORD", "%s")', "getenv('DB_PASSWORD') ?: '%s'", 'os.environ.get("SECRET_KEY", "%s")',
         "ENV['SECRET_TOKEN'] ||= '%s'", 'if (password != \'%s\')', 'if ($_POST[\'pwd\'] === "%s")', 'password == "%s"',
         'let secret: &str = "%s";', 'val token: String = "%s"', 'var password string = "%s"',
         'password = new String("%s")', 'props.setProperty("password", "%s");', 'map.put("apiKey", "%s");',
         "config.set('secret_key', '%s')", '<add key="Password" value="%s" />', 'jwt.sign(payload, "%s")',
         '.withSecret("%s")')
failed = [l for l in LINES for f in (vwc.redact_secrets, vwc.redact) if V in f(l % V)]
for keep in ('get("password", "password")', 'if (token == "bearer")', 'd.get("token_url", "v2/oauth")',
             'map.put("name", "build42");'):
    if vwc.redact_secrets(keep) != keep:
        failed.append(keep)
print("FAIL %s" % failed if failed else "ok   literals beside secret names in code are masked")
sys.exit(1 if failed else 0)
