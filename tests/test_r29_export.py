"""vorwatch-export junit and asff: shape, escaping, masking, and the required account id and region.
python3 -I test_r29_export.py. Planted values are built from pieces."""
import json
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
TOOL = os.path.join(BIN, "vorwatch-export")
SECRET = "k9Tq" + "2mZp" + "7Lw4" + "Xc8r"
NASTY = "<x a=\"1\">&]]> \x1b[31m \ufffe \uffff"
TEXT = ("FIND\tcloud\tHIGH\ta<b>.tf:3\tpublic bucket %s\tanyone can read\tmake it private\n" % NASTY
        + "FIND\tweb\tLOW\t.env:1\tDB_PASSWORD=%s\twhy\tfix\n" % SECRET
        + "ERR\tcloud\tboom\n"
        + "[2026-01-01 00:00:00 UTC] ALERT: curl -H 'Authorization: Bearer %s' x\n" % SECRET
        + "STAT\tx\n")
# for the test that writes its input to a file: four findings, no planted value
PLAIN = "FIND\tweb\tLOW\ta:1\tm1\twhy\tfix\nFIND\tweb\tHIGH\tb:2\tm2\twhy\tfix\nERR\tcloud\tboom\n[2026-01-01 00:00:00 UTC] ALERT: x\n"
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("VORWATCH_", "AWS_"))}
AWS = ["--account-id", "123456789012", "--region", "eu-west-1"]


def run(args, text="", **env):
    p = subprocess.run([sys.executable, "-I", TOOL] + args, input=text.encode("utf-8"), capture_output=True,
                       env=dict(ENV, **env), timeout=60)
    return p.returncode, p.stdout.decode("utf-8"), p.stderr.decode("utf-8")


def test_junit():
    rc, out, err = run(["junit"], TEXT)
    assert rc == 0, err
    assert SECRET not in out and "\x1b" not in out and "\ufffe" not in out and "\uffff" not in out
    suite = ET.fromstring(out.encode("utf-8")).find("testsuite")
    assert (suite.get("tests"), suite.get("failures"), suite.get("errors")) == ("4", "3", "1")
    first = suite.find("testcase")
    assert "a<b>.tf:3" in first.get("name") and '<x a="1">&]]>' in first.find("failure").get("message")
    assert "fix: make it private" in first.find("failure").text


def test_asff():
    rc, out, err = run(["asff"] + AWS, TEXT)
    assert rc == 0, err
    assert SECRET not in out
    rows = json.loads(out)
    assert [r["Severity"]["Label"] for r in rows] == ["HIGH", "LOW", "INFORMATIONAL", "MEDIUM"]
    for r in rows:
        assert r["SchemaVersion"] == "2018-10-08" and r["AwsAccountId"] == "123456789012"
        assert r["ProductArn"] == "arn:aws:securityhub:eu-west-1:123456789012:product/123456789012/default"
        for key in ("Id", "GeneratorId", "Types", "CreatedAt", "UpdatedAt", "Title", "Description", "Resources"):
            assert r[key], key
        assert len(r["Title"]) <= 256 and len(r["Description"]) <= 1024
    again = json.loads(run(["asff"], TEXT, AWS_ACCOUNT_ID="123456789012", AWS_REGION="eu-west-1")[1])
    assert [r["Id"] for r in again] == [r["Id"] for r in rows]
    assert len(json.loads(run(["asff"] + AWS, "ERR\tc\tm\nERR\tc\tm\n")[1])) == 1
    gov = json.loads(run(["asff", "--account-id=123456789012", "--region=us-gov-west-1"], TEXT)[1])
    assert gov[0]["ProductArn"].startswith("arn:aws-us-gov:")


def test_asff_needs_account_and_region():
    for args in ([], AWS[:2], AWS[2:], ["--account-id", "123", "--region", "eu-west-1"],
                 ["--account-id", "123456789012", "--region", "x/y"]):
        rc, out, err = run(["asff"] + args, TEXT)
        assert rc == 2 and not out and "asff needs" in err, (args, rc, err)


def test_files_and_empty_input():
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, "alerts.log")
        with open(path, "w", encoding="utf-8") as f:
            f.write(PLAIN)
        assert run(["junit", path])[0] == 0
        assert len(json.loads(run(["asff", path] + AWS)[1])) == 4
    for args in (["junit"], ["asff"] + AWS):
        rc, out, _ = run(args, "")
        assert rc == 1 and not out, args
        assert run(args, "STAT\tx\n")[0] == 0, args


def test_through_main_command():
    if os.name != "posix":
        return
    with tempfile.TemporaryDirectory() as t:
        env = dict(ENV, HOME=t, VORWATCH_DIR=os.path.join(t, "d"), VORWATCH_CONFIG=os.path.join(t, "none"))
        for args in (["junit"], ["asff"] + AWS):
            p = subprocess.run(["bash", os.path.join(BIN, "vorwatch"), "export"] + args, input=TEXT.encode("utf-8"),
                               capture_output=True, env=env, cwd=t, timeout=120)
            assert p.returncode == 0 and p.stdout and SECRET.encode() not in p.stdout, p.stderr


if __name__ == "__main__":
    bad = 0
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            try:
                test()
                print("ok    " + name)
            except Exception as e:
                bad += 1
                print("FAIL  %s: %r" % (name, e))
    sys.exit(1 if bad else 0)
