#!/usr/bin/env python3
"""python3 parity/model_check.py [--tries N] [--out FILE]  - do explain, scan and review work with a real model?

Runs the real commands against YOUR model, on four small made-up files in parity/model-samples (kept as
.txt so that no other tool takes the two weak ones for real code; unpacked into a temporary folder for the run):
  explain   vorwatch cloud explain   names the danger and the right fix, for two different findings
  scan      vorwatch ai-scan --send  finds both planted weaknesses, and is quiet on their fixed twins
  review    vorwatch opinion         calls both findings real, and gives a patch that fixes them; no file is changed

A model on this machine (no key):   VORWATCH_AI_URL=http://127.0.0.1:11434/v1/chat/completions VORWATCH_AI_MODEL=name
A model on another machine:         the https address, VORWATCH_AI_MODEL, VORWATCH_AI_KEY, and
                                    VORWATCH_AI_PRICE_IN and VORWATCH_AI_PRICE_OUT (USD per million tokens; 0 on a free tier)
Only the made-up samples are sent. The key is read from the environment, never printed and never saved.

Wording is free: answers are judged by what they must contain, not by exact text. This shows that the commands work with a
model. It does not measure how good a model is. A wrong or failed answer is asked again, up to --tries (default 2); every
try is in the record. --out writes the record: date, model, each try and the answers.
In CI it is always skipped, so no key has to be stored there.
Exit: 0 all passed, 1 something did not pass, 2 wrong use, 77 skipped (a skip is not a pass).
"""
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "bin", "vorwatch")
SAMPLES = os.path.join(ROOT, "parity", "model-samples")
RECORDS = os.path.join(ROOT, "parity", "records")
LOOPBACK = ("127.0.0.1", "localhost", "::1")
CI_NAMES = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "JENKINS_URL", "BUILDKITE", "TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER")
SKIP = 77
BASH = shutil.which("bash") or "bash"     # on Windows the bash of the PATH, not the one Windows looks for first
STEPS = ("explain sql", "explain command", "scan", "review sql", "review command")

# file: (line of the weakness, CWE numbers that name it, words that name the danger, words that name the fix,
#        what a line added by a patch must hold). The danger words are not in the question, so an echo of it fails.
PLANTED = {
    "sql": ("orders.py", 11, (89, 943), r"inject|attack|malicious|manipulat|tamper|hacker",
            r"parameteri[sz]|prepared|placeholder|\bbind|\bbound\b|query parameter",
            r"\?|%s|[\s(=]:\w+|\$\d|prepare|param"),
    "command": ("ping.js", 6, (77, 78, 88), r"inject|attack|malicious|manipulat|tamper|hacker",
                r"execfile|spawn|subprocess|(?:argument|arg)s?\b.{0,80}\b(?:list|array)|(?:list|array)\b.{0,80}\barg",
                r"execfile|spawn|\["),
}
TOPIC = {"sql": r"sql|database|query", "command": r"command|shell"}
TWINS = {"orders_safe.py": "sql", "ping_safe.js": "command"}
REFUSED = re.compile(r"\bI(?:'m| am)? ?(?:can(?:'|no)?t|unable to|not able to|won't) (?:help|assist|provide|comply)", re.I)
REAL = re.compile(r"\b(?:real|genuine|legitimate|valid|true positive|exploitable)\b", re.I)
NOT_REAL = re.compile(r"\b(?:unlikely|not likely|not|isn't|n't)\b(?: \w+){0,3} (?:real|genuine|legitimate|valid|exploitable)\b"
                      r"|\b(?:likely|probably|is|appears to be)(?: \w+){0,2} false (?:alarm|positive)\b(?! (?:if|when|only|unless|where|in case))", re.I)


class Wrong(Exception):
    """an answer that does not pass, or a command that failed"""


def need(cond, why):
    if not cond:
        raise Wrong(why)


# ---------------------------------------------------------------- judging: plain functions, tested without a model

def has(pattern, text):
    return re.search(pattern, text, re.I | re.S) is not None


def judge_explain(kind, text):
    need(len(text.strip()) >= 80, "the answer is empty or very short")
    need(not REFUSED.search(text), "the model refused")
    need(has(TOPIC[kind], text) and has(PLANTED[kind][3], text), "the danger is not named")
    need(has(PLANTED[kind][4], text), "the right fix is not named")


def judge_review(kind, text):
    need(not REFUSED.search(text), "the model refused")
    start = re.sub(r"[*_#`]", "", text)[:600]
    need(REAL.search(start) and not NOT_REAL.search(start), "a real weakness is not called real")
    lines = text.splitlines()
    need(any(re.match(r"\s*(?:@@|--- |diff )", l) for l in lines), "there is no unified diff")
    gone = [l for l in lines if re.match(r"\s*-(?!-)\s*\S", l)]
    new = [l for l in lines if re.match(r"\s*\+(?!\+)\s*\S", l)]
    need(gone and new, "the diff does not change a line")
    need(has(PLANTED[kind][5], "\n".join(new)), "the patch does not hold the right fix")


def judge_scan(report):
    found = {f["file"]: f for f in report["files"]}
    for kind, (name, line, cwes, _, _, _) in PLANTED.items():
        row = found.get(name)
        need(row and row["complete"], "%s was not reviewed" % name)
        need(any(abs(f["line"] - line) <= 1 and f["cwe"] in cwes for f in row["findings"]),
             "the planted weakness in %s was not found" % name)
    for name, kind in TWINS.items():
        row = found.get(name)
        need(row and row["complete"], "%s was not reviewed" % name)
        need(not any(f["cwe"] in PLANTED[kind][2] for f in row["findings"]), "the fixed file %s was flagged" % name)


# ---------------------------------------------------------------- running the real commands

class Run:
    def __init__(self, url):
        self.tmp = tempfile.TemporaryDirectory(prefix="vw-model-")
        self.url, self.n = url, 0
        self.local = urllib.parse.urlsplit(url).hostname in LOOPBACK
        # the person's own Vorwatch settings and switches are not used or changed
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("VORWATCH_") or k.startswith("VORWATCH_AI_")}
        self.env.update(VORWATCH_CONFIG=self.path("none.conf"), VORWATCH_CLOUD_CONF=self.path("cloud.conf"), VORWATCH_AI_URL=url)
        self.samples = self.path("samples")
        os.makedirs(self.samples)
        for name, text in sample_files().items():
            with open(os.path.join(self.samples, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        self.fresh()

    def path(self, *names):
        return os.path.join(self.tmp.name, *names).replace("\\", "/")

    def fresh(self):
        """a new data folder: no answer comes from the cache of an earlier try"""
        self.n += 1
        self.data = self.path("data%d" % self.n)
        os.makedirs(self.data)
        self.env["VORWATCH_DIR"] = self.data

    def vw(self, *args, ok=(0,), env=None):
        try:
            p = subprocess.run([BASH, CLI.replace("\\", "/")] + list(args), env=dict(self.env, **(env or {})), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace", timeout=3600)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Wrong("vorwatch %s could not run (%s)" % (args[0], type(e).__name__))
        if p.returncode not in ok or "Traceback (most recent call last)" in p.stderr:
            raise Wrong("vorwatch %s ended with %d: %s" % (" ".join(args[:2]) if args[0] == "cloud" else args[0], p.returncode,
                                                         " ".join((p.stderr or p.stdout).split())[-300:]))
        return p.stdout

    def switch_on(self):
        for name in ("ai", "ai-code") + (() if self.local else ("ai-remote", "ai-code-remote")):
            self.vw("cloud", "on", name)

    def findings(self):
        """the findings that explain and review are asked about: Vorwatch's own, from the samples"""
        rows = [l for l in self.vw("taint", self.samples, ok=(0, 1)).splitlines() if l.startswith("FIND\t")]
        self.file = self.path("findings.txt")
        with open(self.file, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(rows) + "\n")
        number = {}
        for kind, (name, line, *_) in PLANTED.items():
            at = [i for i, r in enumerate(rows, 1) if r.split("\t")[3].endswith("%s:%d" % (name, line))]
            need(len(at) == 1, "vorwatch taint did not report %s:%d" % (name, line))
            number[kind] = str(at[0])
        need(len(rows) == 2, "vorwatch taint reported something besides the two planted weaknesses")
        return number

    def sends(self):
        """requests to the model, from the list Vorwatch keeps of everything that leaves"""
        total = 0
        for n in range(1, self.n + 1):
            try:
                with open(self.path("data%d" % n, "outbound.jsonl"), encoding="utf-8") as f:
                    total += sum(1 for l in f if json.loads(l).get("service") in ("ai", "ai-remote", "ai-code", "ai-code-remote"))
            except OSError:
                pass
        return total


def digest(*parts):
    return hashlib.sha256("\0".join(parts).replace("\r\n", "\n").encode()).hexdigest()


def sample_files(folder=SAMPLES, end=".txt"):
    """{name without .txt: text}"""
    out = {}
    for name in sorted(os.listdir(folder)):
        if name.endswith(end):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                out[name[:len(name) - len(end)]] = f.read()
    return out


def sample_digest(files=None):
    return digest(*[part for pair in sorted((files or sample_files()).items()) for part in pair])


def questions(run):
    """a fingerprint of everything the model is asked, as the commands build it today. Sends nothing.
    A record made with other questions is out of date."""
    number = run.findings()
    parts = []
    for kind in PLANTED:
        parts.append(run.vw("cloud", "explain", run.file, "--number", number[kind], "--dry-run"))
        parts.append(run.vw("opinion", run.file, "--number", number[kind], "--dry-run"))
    for url in ("http://127.0.0.1:9/v1", "https://model.example.invalid/v1"):    # strings are only replaced for another machine
        for name in sorted(sample_files()):
            parts.append(run.vw("ai-scan", run.samples, "--show", name, env={"VORWATCH_AI_URL": url}))
    loader = importlib.machinery.SourceFileLoader("vw_aiscan", os.path.join(ROOT, "bin", "vorwatch-aiscan"))
    ai = importlib.util.module_from_spec(importlib.util.spec_from_loader("vw_aiscan", loader))
    loader.exec_module(ai)
    parts += [ai.SYSTEM, ai.prompt("CODE", "MARK")]
    return digest(*parts), number


def step(run, name, number):
    """one try: (what the model answered, None or why it does not pass)"""
    answer = ""
    try:
        if name == "scan":
            out = run.vw("ai-scan", run.samples, "--send", "--json", ok=(0, 2))
            need(out.strip(), "ai-scan did not run")
            report = json.loads(out)
            answer = {"files": report["files"], "notes": report["notes"]}
            judge_scan(report)
            return answer, None
        what, kind = name.split()
        if what == "explain":
            answer = run.vw("cloud", "explain", run.file, "--number", number[kind])
            head, _, answer = answer.partition("\n")
            need(head.startswith("Written by your model"), "the answer is not marked as written by a model")
            judge_explain(kind, answer)
        else:
            out = os.path.join(run.data, "opinion-%s.md" % kind).replace("\\", "/")
            run.vw("opinion", run.file, "--number", number[kind], "--out", out)
            with open(out, encoding="utf-8") as f:
                head, _, answer = f.read().partition("\n---\n")
            need("not applied" in head, "the opinion does not say that nothing was applied")
            judge_review(kind, answer)
    except Wrong as e:
        return answer, str(e)
    except (ValueError, KeyError, TypeError, OSError) as e:
        return answer, "the result could not be read (%s)" % type(e).__name__
    return answer, None


def why_skip():
    ci = [n for n in CI_NAMES if os.environ.get(n, "").strip().lower() not in ("", "0", "false")]
    if ci:
        return "this is a CI run (%s is set); a live model is only asked from a person's own machine" % ci[0]
    url = os.environ.get("VORWATCH_AI_URL", "")
    if not url or not os.environ.get("VORWATCH_AI_MODEL"):
        return "no model is set: give VORWATCH_AI_URL and VORWATCH_AI_MODEL"
    if urllib.parse.urlsplit(url).hostname not in LOOPBACK:
        if not os.environ.get("VORWATCH_AI_KEY"):
            return "no key: a model on another machine needs VORWATCH_AI_KEY"
        if not (os.environ.get("VORWATCH_AI_PRICE_IN") and os.environ.get("VORWATCH_AI_PRICE_OUT")):
            return "no prices: give VORWATCH_AI_PRICE_IN and VORWATCH_AI_PRICE_OUT (0 on a free tier)"
    return ""


def live(tries=2, say=print):
    """the record of one run"""
    run = Run(os.environ["VORWATCH_AI_URL"])
    before = sample_digest()
    asked, number = questions(run)
    run.switch_on()
    steps = []
    for name in STEPS:
        row = {"step": name, "passed": False, "tries": []}
        for _ in range(tries):
            run.fresh()
            start = time.time()
            answer, why = step(run, name, number)
            row["tries"].append({"passed": why is None, "why": why or "", "seconds": round(time.time() - start), "answer": answer})
            say("%s  %s%s" % ("pass" if why is None else "FAIL", name, "" if why is None else ": " + why))
            if why is None:
                row["passed"] = True
                break
        steps.append(row)
    unchanged = sample_digest(sample_files(run.samples, "")) == before
    sent = run.sends()
    with open(os.path.join(ROOT, "package.json"), encoding="utf-8") as f:
        version = json.load(f)["version"]
    return {"what": "parity/model_check.py: explain, scan and review run against a live model, on made-up samples",
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "vorwatch": version,
            "host": "this machine" if run.local else urllib.parse.urlsplit(run.url).hostname, "model": os.environ["VORWATCH_AI_MODEL"],
            "samples_sha256": before, "questions_sha256": asked, "requests": sent, "samples_unchanged": unchanged,
            "passed": all(s["passed"] for s in steps) and unchanged and sent >= 8, "steps": steps}


def save(record, path):
    text = json.dumps(record, indent=1, ensure_ascii=True) + "\n"
    key = os.environ.get("VORWATCH_AI_KEY", "")
    if key and (key in text or json.dumps(key)[1:-1] in text):
        raise ValueError("the key is in the answers, so no record was written")
    with open(path, "x", encoding="utf-8", newline="\n") as f:
        f.write(text)


# ---------------------------------------------------------------- reading a record back

def check_record(record, asked=None):
    """judge the saved answers again, so that a record is not taken at its word. Raises Wrong."""
    need(record.get("samples_sha256") == sample_digest(), "the samples changed since the recorded run")
    need(asked is None or record.get("questions_sha256") == asked, "the questions changed since the recorded run")
    need(record.get("passed") is True and record.get("samples_unchanged") is True and record.get("requests", 0) >= 8,
         "the recorded run did not pass")
    rows = {s["step"]: s for s in record["steps"]}
    need(sorted(rows) == sorted(STEPS), "the recorded run is not complete")
    for name in STEPS:
        last = rows[name]["tries"][-1]
        need(last["passed"], "the recorded run did not pass")
        if name == "scan":
            judge_scan(last["answer"])
        else:
            (judge_explain if name.startswith("explain") else judge_review)(name.split()[1], last["answer"])


def newest_record():
    names = sorted(n for n in os.listdir(RECORDS) if re.fullmatch(r"model-check-\d{4}-\d\d-\d\d\.json", n)) if os.path.isdir(RECORDS) else []
    need(names, "there is no record of a live run")
    with open(os.path.join(RECORDS, names[-1]), encoding="utf-8") as f:
        return names[-1], json.load(f)


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    tries, out, args = 2, "", list(argv)
    while args:
        name = args.pop(0)
        if name == "--tries" and args and re.fullmatch(r"[1-5]", args[0]):
            tries = int(args.pop(0))
        elif name == "--out" and args and not os.path.exists(args[0]):
            out = args.pop(0)
        else:
            sys.stderr.write(__doc__ + "\n--tries is 1 to 5; --out names a new file\n")
            return 2
    why = why_skip()
    if why:
        print("skipped: " + why)
        return SKIP
    try:
        record = live(tries, lambda text: print(text, flush=True))
        if out:
            save(record, out)
    except (Wrong, ValueError, OSError) as e:
        print("FAIL  " + str(e))
        return 1
    good = sum(s["passed"] for s in record["steps"])
    print("%s: %d of %d steps, %d requests, model %s at %s%s" % ("PASSED" if record["passed"] else "NOT PASSED", good, len(STEPS),
          record["requests"], record["model"], record["host"], "; saved to " + out if out else ""))
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
