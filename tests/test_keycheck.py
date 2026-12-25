"""Live key check, with the network replaced by a mock. Planted keys are built from pieces; none is real."""
import importlib.machinery
import importlib.util
import io
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-keycheck")
loader = importlib.machinery.SourceFileLoader("kc", TOOL)
kc = importlib.util.module_from_spec(importlib.util.spec_from_loader("kc", loader))
loader.exec_module(kc)
failed = []


def report(name, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
    if not ok:
        failed.append(name)


tmp = tempfile.mkdtemp(prefix="vwkey-")
site = os.path.join(tmp, "site")
os.makedirs(site)
for k in [k for k in os.environ if k.startswith("VORWATCH_")]:
    del os.environ[k]
os.environ.update(VORWATCH_CLOUD_CONF=os.path.join(tmp, "cloud.conf"), VORWATCH_CLOUD_LEDGER=os.path.join(tmp, "out.jsonl"),
                  VORWATCH_CONFIG=os.path.join(tmp, "none"), VORWATCH_PAR_ROOTS=site)
npm, hf = "npm_" + "a1B2" * 9, "hf_" + "qWeRtYuIoP" * 3 + "asdf"
with open(os.path.join(site, "a.env"), "w") as f:
    f.write("A=%s\nB=%s\nC=sk-%s\nD=%s\n" % (npm, hf, "a1B2" * 10, npm))

sent, answers = [], {}


class Opener:
    def open(self, req, timeout=None):
        sent.append((req.get_method(), req.full_url, req.get_header("Authorization")))
        got = answers.get(req.host, b"{}")
        if isinstance(got, int):
            raise urllib.error.HTTPError(req.full_url, got, "x " + npm, {}, io.BytesIO())
        return io.BytesIO(got)


urllib.request.build_opener = lambda *a: Opener()   # nothing in this test can reach the network


def run(dry=False):
    r = kc.vwp.Run()
    kc.scan(r, dry)
    out = io.StringIO()
    r.emit(out)
    return out.getvalue()


out = run()
report("off by default: nothing sent", not sent and "not run" in out)
out = run(True)
report("dry run sends nothing", not sent and out.count("would ask") == 2)
kc.cloud.set_value(kc.cloud.switch_key("key-check"), "on")
answers["huggingface.co"] = 401
out = run()
report("each key once, to its own provider only", sorted((m, u, a) for m, u, a in sent) == sorted([
    ("GET", "https://registry.npmjs.org/-/whoami", "Bearer " + npm),
    ("GET", "https://huggingface.co/api/whoami-v2", "Bearer " + hf)]))
report("a working key is reported", "works now" in out and "a.env:1" in out)
report("a rejected key is not", "a.env:2" not in out and "1 rejected" in out)
with open(os.environ["VORWATCH_CLOUD_LEDGER"]) as f:
    book = f.read()
report("calls are recorded", book.count("key-check") == 2)
report("no key in output or record", npm not in out + book and hf not in out + book)
answers["registry.npmjs.org"] = 500
report("a server error decides nothing", "1 could not be decided" in run())
report("Slack refusal is read", (answers.update({"slack.com": b'{"ok":false,"error":"invalid_auth"}'}) or
       kc.ask("Slack", "POST", "https://slack.com/api/auth.test", "x")) == "rejected")
os.environ["VORWATCH_OFFLINE"] = "true"
sent.clear()
run()
report("offline blocks it", not sent)
os.environ["VORWATCH_OFFLINE"] = "false"
# one made-up key of every newer shape: found, and sent only to its own provider with its own header
x, h = "Ab3d", "0a1f"
more = {"GitLab": "glpat-" + x * 5, "Stripe": "sk_" + "live_" + x * 6, "OpenAI": "sk-proj-" + x * 12,
        "Anthropic": "sk-ant-" + "api03-" + x * 22, "OpenRouter": "sk-or-v1-" + h * 16, "Groq": "gsk_" + x * 13,
        "Replicate": "r8_" + x * 9 + "q", "Linear": "lin_api_" + x * 10, "Notion": "ntn_" + x * 11 + "qq",
        "Figma": "figd_" + x * 10, "Postman": "PMAK-" + h * 6 + "-" + h * 8 + "ab",
        "Brevo": "xkeysib-" + h * 16 + "-" + x * 4, "Pulumi": "pul-" + h * 10}
for name, key in more.items():
    got = kc.keys_in("k = %s\n" % key)
    report("%s: one provider for its shape" % name, [g[1] for g in got] == [name])
    sent.clear()
    host = got[0][3].split("/")[2] if got else ""
    answers[host] = 401
    report("%s: 401 is rejected" % name, bool(got) and kc.ask(name, got[0][2], got[0][3], key) == "rejected")
    report("%s: key only in a header" % name, len(sent) == 1 and key not in sent[0][1] and sent[0][1] == got[0][3])
shutil.rmtree(tmp)
sys.exit(1 if failed else 0)
