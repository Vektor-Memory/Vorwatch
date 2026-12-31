#!/usr/bin/env python3
"""vorwatch-cloudapi against made-up answers. No network and no real account is used."""
import urllib.request  # the helper loads it on its first call
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
loader = importlib.machinery.SourceFileLoader("capi", os.path.join(BIN, "vorwatch-cloudapi"))
capi = importlib.util.module_from_spec(importlib.util.spec_from_loader("capi", loader))
loader.exec_module(capi)

SERVICES = ("aws-api", "azure-api", "gcp-api", "hetzner-account", "do-account")
SUB = "00000000-0000-0000-0000-000000000001"


def wrap(name, body):
    return "<%sResponse><%sResult>%s</%sResult></%sResponse>" % (name, name, body, name, name)


def aws_answer(req):
    u = urllib.parse.urlsplit(req.full_url)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    action = q.get("Action")
    if action == "GetCallerIdentity":
        return wrap(action, "<Account>123456789012</Account>")
    if ".s3-control." in u.netloc:
        return 404, "<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>"
    if u.netloc == "s3.amazonaws.com":
        return ("<ListAllMyBucketsResult><Buckets><Bucket><Name>open-bucket</Name><BucketRegion>eu-west-1</BucketRegion>"
                "</Bucket></Buckets></ListAllMyBucketsResult>")
    if "policyStatus" in q:
        assert u.netloc == "s3.eu-west-1.amazonaws.com" and u.path == "/open-bucket"
        return "<PolicyStatus><IsPublic>TRUE</IsPublic></PolicyStatus>"
    if action == "GetAccountSummary":
        return wrap(action, "<SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry>"
                            "<entry><key>AccountAccessKeysPresent</key><value>0</value></entry></SummaryMap>")
    if action == "ListUsers":
        if "Marker" not in q:
            return wrap(action, "<Users><member><UserName>a</UserName></member></Users><IsTruncated>true</IsTruncated><Marker>m</Marker>")
        return wrap(action, "<Users><member><UserName>b</UserName></member></Users><IsTruncated>false</IsTruncated>")
    if action == "ListAccessKeys":
        return wrap(action, "<AccessKeyMetadata><member><Status>Active</Status><CreateDate>2020-01-01T00:00:00Z</CreateDate>"
                            "</member></AccessKeyMetadata><IsTruncated>false</IsTruncated>")
    if action == "DescribeSecurityGroups":
        return ("<DescribeSecurityGroupsResponse xmlns='x'><securityGroupInfo><item><groupId>sg-1</groupId><ipPermissions><item>"
                "<ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp>"
                "</item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>")
    if action == "DescribeDBInstances":
        return wrap(action, "<DBInstances><DBInstance><DBInstanceIdentifier>db1</DBInstanceIdentifier>"
                            "<PubliclyAccessible>true</PubliclyAccessible></DBInstance></DBInstances>")
    if u.netloc.startswith("cloudtrail."):
        assert req.get_method() == "POST" and req.data == b"{}"
        return {"trailList": []}
    raise AssertionError(req.full_url)


def azure_answer(req):
    url = req.full_url
    if "networkSecurityGroups" in url:
        if "skip" not in url:
            return {"value": [], "nextLink": url + "&skip=1"}
        return {"value": [{"name": "n", "properties": {"securityRules": [{"name": "r", "properties": {
            "direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "*", "destinationPortRange": "3389"}}]}}]}
    if "storageAccounts" in url:
        return {"value": [{"name": "st", "properties": {"allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": False}}]}
    return {"value": [{"name": "sq", "properties": {"publicNetworkAccess": "Enabled"}}]}


def gcp_answer(req):
    url = req.full_url
    if url.endswith(":getIamPolicy"):
        return {"bindings": [{"role": "roles/viewer", "members": ["allUsers"]}]}
    if "/firewalls" in url:
        return {"items": [{"name": "fw", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                           "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}]}]}
    if urllib.parse.urlsplit(url).hostname == "storage.googleapis.com":
        return {"items": [{"name": "bk", "iamConfiguration": {"publicAccessPrevention": "inherited"}}]}
    return {"items": [{"name": "pg", "settings": {"ipConfiguration": {"authorizedNetworks": [{"value": "0.0.0.0/0"}]}}}]}


def small_answer(req):
    path = urllib.parse.urlsplit(req.full_url).path
    if path == "/v1/servers":
        return {"servers": [{"name": "h1", "backup_window": None}, {"name": "h2", "backup_window": "22-02"}], "meta": {}}
    if path == "/v2/droplets":
        return {"droplets": [{"name": "d1", "features": []}, {"name": "d2", "features": ["backups"]}], "links": {}}
    if path == "/v2/databases":
        return {"databases": [{"id": "aaaaaaaa-1", "name": "open"}, {"id": "aaaaaaaa-2", "name": "shut"}], "links": {}}
    if path.endswith("aaaaaaaa-1/firewall"):
        return {"rules": []}
    return {"rules": [{"type": "droplet", "value": "1"}]}


class Test(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.saved = dict(os.environ)
        for k in [k for k in os.environ if k.startswith("VORWATCH_")]:
            del os.environ[k]
        os.environ.update(
            VORWATCH_CLOUD_CONF=os.path.join(self.dir.name, "cloud.conf"),
            VORWATCH_CLOUD_LEDGER=os.path.join(self.dir.name, "out.jsonl"),
            VORWATCH_CONFIG=os.path.join(self.dir.name, "none"),
            VORWATCH_AWS_ACCESS_KEY_ID="AKIDEXAMPLE", VORWATCH_AWS_SECRET_ACCESS_KEY="madeupsecret0000",
            VORWATCH_AZURE_TOKEN="madeup.token.value", VORWATCH_AZURE_SUBSCRIPTION=SUB,
            VORWATCH_GCP_TOKEN="madeup.token.value", VORWATCH_GCP_PROJECT="my-project-1",
            VORWATCH_HETZNER_TOKEN="madeuptoken123", VORWATCH_DO_TOKEN="madeuptoken123")
        self.sent, self.answer = [], None
        self.opener = capi.cloud.urllib.request.build_opener
        capi.cloud.urllib.request.build_opener = lambda *a: self

    def tearDown(self):
        capi.cloud.urllib.request.build_opener = self.opener
        os.environ.clear()
        os.environ.update(self.saved)
        self.dir.cleanup()

    def open(self, req, timeout=None):
        self.sent.append(req)
        got = self.answer(req)
        if isinstance(got, tuple):
            raise urllib.error.HTTPError(req.full_url, got[0], "x", {}, io.BytesIO(got[1].encode()))
        return io.BytesIO((got if isinstance(got, str) else json.dumps(got)).encode())

    def on(self):
        with open(os.environ["VORWATCH_CLOUD_CONF"], "w") as f:
            f.write("".join("%s=on\n" % capi.cloud.switch_key(s) for s in SERVICES))

    def scan(self, provider, answer):
        self.answer = answer
        run = capi.vwp.Run()
        capi.PROVIDERS[provider][1](run)
        return [(f[1], f[2], f[3]) for f in run.finds], [e[1] for e in run.errors]

    def ledger(self):
        return capi.cloud.ledger()

    def test_signature(self):
        self.assertIsNone(capi.self_test())

    def test_off_by_default_and_offline(self):
        for service in SERVICES:
            self.assertFalse(capi.cloud.allowed(service)[0])
        finds, errors = self.scan("aws", aws_answer)
        self.assertEqual((finds, self.sent), ([], []))
        self.assertTrue(errors)
        self.on()
        os.environ["VORWATCH_OFFLINE"] = "true"
        for p in capi.PROVIDERS:
            finds, errors = self.scan(p, small_answer)
            self.assertTrue(errors)
        self.assertEqual(self.sent, [])

    def test_aws(self):
        self.on()
        finds, errors = self.scan("aws", aws_answer)
        self.assertEqual(errors, [])
        where = {f[1] for f in finds}
        for expected in ("aws account", "s3 bucket open-bucket", "aws root user", "iam user a", "iam user b",
                         "security group sg-1 (default region)", "database db1 (default region)", "aws default region"):
            self.assertIn(expected, where)
        self.assertEqual(len(self.ledger()), len(self.sent))
        for r in self.sent:
            self.assertTrue(r.full_url.startswith("https://"))
            self.assertIn("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/", r.get_header("Authorization"))
        self.assertNotIn("madeupsecret", json.dumps(self.ledger()) + str([r.headers for r in self.sent]))

    def test_azure(self):
        self.on()
        finds, errors = self.scan("azure", azure_answer)
        self.assertEqual(errors, [])
        self.assertEqual({f[1] for f in finds}, {"nsg n rule r", "storage account st", "sql server sq"})
        self.assertEqual(len([f for f in finds if f[1] == "storage account st"]), 2)
        self.assertEqual({r.get_method() for r in self.sent}, {"GET"})

    def test_azure_next_page_elsewhere(self):
        self.on()
        finds, errors = self.scan("azure", lambda r: {"value": [], "nextLink": "https://example.invalid/x"})
        self.assertTrue(errors)
        self.assertEqual({urllib.parse.urlsplit(r.full_url).netloc for r in self.sent}, {"management.azure.com"})

    def test_gcp(self):
        self.on()
        finds, errors = self.scan("gcp", gcp_answer)
        self.assertEqual(errors, [])
        self.assertEqual({f[1] for f in finds},
                         {"firewall rule fw", "bucket bk", "project my-project-1", "sql instance pg"})

    def test_gcp_refusal_says_the_service_may_be_off(self):
        self.on()
        denied = '{"error":{"code":403,"status":"PERMISSION_DENIED","message":"project secret-name"}}'
        _, errors = self.scan("gcp", lambda r: (403, denied))
        self.assertTrue(errors and all("switched off" in e and "secret-name" not in e for e in errors), errors)
        off = denied.replace('"message"', '"details":[{"reason":"SERVICE_DISABLED"}],"message"')
        _, errors = self.scan("gcp", lambda r: (403, off))
        self.assertTrue(errors and all("(SERVICE_DISABLED: this Google service is switched off" in e for e in errors), errors)

    def test_gcp_project_without_databases(self):
        self.on()

        def only_sql(answer):
            return lambda r: answer if "sqladmin" in r.full_url else gcp_answer(r)
        finds, errors = self.scan("gcp", only_sql({}))          # Cloud SQL leaves empty fields out
        self.assertEqual(([], 3), (errors, len(finds)))
        for answer, reason in (({"warnings": [{"code": "REGION_UNREACHABLE", "message": "secret-name"}]}, "may not be complete (REGION_UNREACHABLE)"),
                               ({"error": {"status": "UNAVAILABLE", "message": "secret-name"}}, "Google answered UNAVAILABLE"),
                               ({"other": "secret-name"}, "the answer held no list"), ([], "the answer was not a list")):
            finds, errors = self.scan("gcp", only_sql(answer))
            self.assertEqual((1, 3), (len(errors), len(finds)), errors)
            self.assertIn(reason, errors[0])
            self.assertNotIn("secret-name", errors[0])
        _, errors = self.scan("gcp", lambda r: {} if "/firewalls" in r.full_url else gcp_answer(r))
        self.assertEqual(1, len(errors), errors)                # Compute always names its list

    def test_aws_organisation_block_is_named(self):
        self.on()
        denied = ('<ErrorResponse><Error><Code>AccessDenied</Code><Message>secret-name is not authorized with an '
                  'explicit deny in a service control policy</Message></Error></ErrorResponse>')
        _, errors = self.scan("aws", lambda r: (403, denied))
        self.assertTrue(errors and all("BLOCKED_BY_ORG_POLICY" in e and "secret-name" not in e for e in errors), errors)

    def test_hetzner_and_digitalocean(self):
        self.on()
        finds, errors = self.scan("hetzner", small_answer)
        self.assertEqual(([f[1] for f in finds], errors), (["Hetzner server h1"], []))
        finds, errors = self.scan("digitalocean", small_answer)
        self.assertEqual(errors, [])
        self.assertEqual([(f[0], f[1]) for f in finds],
                         [("LOW", "DigitalOcean droplet d1"), ("MEDIUM", "DigitalOcean database open")])

    def test_split_ranges_are_the_whole_internet(self):
        everyone = capi.firewall.open_to_world
        for ranges in (["0.0.0.0/1", "128.0.0.0/1"], ["::/1", "8000::/1"], ["128.0.0.0/2", "192.0.0.0/2", "0.0.0.0/1"], ["*"]):
            self.assertTrue(everyone(ranges), ranges)
        for ranges in (["0.0.0.0/1"], ["0.0.0.0/1", "8000::/1"], ["10.0.0.0/8", None, "not-an-address"], [], None):
            self.assertFalse(everyone(ranges), ranges)
        self.on()

        def halves(req):
            if req.full_url.endswith("/firewall"):
                return {"rules": [{"type": "ip_addr", "value": v} for v in ("0.0.0.0/1", "128.0.0.0/1")]}
            return small_answer(req)

        finds, errors = self.scan("digitalocean", halves)
        self.assertEqual(errors, [])
        self.assertIn(("HIGH", "DigitalOcean database open"), [(f[0], f[1]) for f in finds])

    def test_an_empty_account_is_read(self):
        self.on()
        for empty in (None, []):
            finds, errors = self.scan("digitalocean", lambda r: {"droplets": empty, "databases": empty, "links": {}})
            self.assertEqual((finds, errors), ([], []))
        # a missing or wrong list is still an error, never an empty account
        for wrong in ({"links": {}}, {"droplets": 5, "databases": 5, "links": {}}):
            self.assertTrue(self.scan("digitalocean", lambda r: wrong)[1])

    def test_refused_is_not_clean(self):
        self.on()
        for p in capi.PROVIDERS:
            finds, errors = self.scan(p, lambda r: (403, '{"error": {"code": "AuthorizationFailed", "message": "secret-name"}}'))
            self.assertEqual(finds, [], p)
            self.assertTrue(errors, p)
            self.assertNotIn("secret-name", " ".join(errors))

    def test_only_reading(self):
        self.on()
        api = capi.Azure(capi.vwp.Run(), "madeup.token.value")
        for method in ("POST", "PUT", "DELETE"):
            with self.assertRaises(ValueError):
                api.send("https://management.azure.com/x", "x", {}, method)
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main()
