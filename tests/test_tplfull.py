"""Functions, conditions, loops, modules and whole charts: CloudFormation, ARM, Bicep and Helm. Own cases, written from
the public language documentation. python -I tests/test_tplfull.py"""
import importlib.machinery, importlib.util, json, os, sys, tempfile, time

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


conf = load("vorwatch-confscan")
tpl = conf.tpl
chart_lib = tpl.side("vorwatch-chart")
sys.path.insert(0, os.path.join(BIN, "..", "parity"))
from template_samples import CHART, ROWS
FAILED = []


def check(name, ok, detail=""):
    if not ok:
        FAILED.append(name)
        print("FAIL", name, str(detail)[:600])


def run(kind, text, path=None):
    """(rule keys, settings not known, parts switched off)"""
    del tpl.UNSURE[:], tpl.OFF[:], tpl.AWAY[:]
    return {k for k, _ in conf.RULES[kind](text, path)}, list(tpl.UNSURE), list(tpl.OFF)


def tell(kind, name, make, bad, good, key, path=None):
    """the bad value is found, the good one is quiet, and both are fully worked out"""
    b, g = run(kind, make(bad), path), run(kind, make(good), path)
    check("%s %s: bad found" % (kind, name), key in b[0] and not b[1], b)
    check("%s %s: good quiet" % (kind, name), key not in g[0] and not g[1], g)


# ---------------------------------------------------------------- CloudFormation
CFN_HEAD = """Parameters:
  Env: {Type: String, Default: prod}
  Open: {Type: String, Default: "true"}
  Nets: {Type: CommaDelimitedList, Default: "10.0.0.0/8, 0.0.0.0/0"}
  Unset: {Type: String}
Mappings:
  M:
    prod: {pub: true, ssl: false}
    dev: {pub: false, ssl: true}
Conditions:
  IsProd: !Equals [!Ref Env, prod]
  NotProd: !Not [!Condition IsProd]
  Both: !And [!Condition IsProd, !Equals [!Ref Open, "true"]]
  One: !Or [!Condition NotProd, !Equals [!Ref Open, "false"]]
  Later: !Equals [!Ref Unset, x]
  Loop: !Not [!Condition Loop]
Resources:
"""


def db(value):
    return CFN_HEAD + "  D:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      StorageEncrypted: true\n      PubliclyAccessible: %s\n" % value


for name, bad, good in (
        ("If", "!If [IsProd, true, false]", "!If [IsProd, false, true]"),
        ("If on Not", "!If [NotProd, false, true]", "!If [NotProd, true, false]"),
        ("If on And", "!If [Both, true, false]", "!If [Both, false, true]"),
        ("If on Or", "!If [One, false, true]", "!If [One, true, false]"),
        ("If as a block", "!If\n        - IsProd\n        - true\n        - false", "!If\n        - IsProd\n        - false\n        - true"),
        ("If, long form", "{'Fn::If': [IsProd, true, false]}", "{'Fn::If': [IsProd, false, true]}"),
        ("NoValue", "!If [IsProd, true, !Ref 'AWS::NoValue']", "!If [IsProd, !Ref 'AWS::NoValue', true]"),
        ("FindInMap", "!FindInMap [M, !Ref Env, pub]", "!FindInMap [M, dev, pub]"),
        ("FindInMap default", "!FindInMap [M, x, pub, {DefaultValue: true}]", "!FindInMap [M, x, pub, {DefaultValue: false}]"),
        ("Sub", "!Sub '${Open}'", "!Sub ['${v}', {v: false}]"),
        ("Join", "!Join ['', [tr, ue]]", "!Join ['', [fal, se]]"),
        ("Select and Split", "!Select [1, !Split ['-', 'false-true']]", "!Select [0, !Split ['-', 'false-true']]"),
        ("unknown condition, same answer", "!If [Later, true, true]", "!If [Later, false, false]")):
    tell("cloudformation", name, db, bad, good, "cl-public")
for value in ("!Ref Unset", "!If [Later, true, false]", "!If [Loop, true, false]", "!GetAtt X.Y", "!ImportValue z", "!Sub '${AWS::Region}'"):
    got = run("cloudformation", db(value))
    check("cloudformation unknown " + value, "cl-public" not in got[0] and got[1], got)


def sg(cidr):
    return CFN_HEAD + "  G:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      SecurityGroupIngress:\n      - IpProtocol: tcp\n        FromPort: 22\n        ToPort: 22\n        CidrIp: %s\n" % cidr


tell("cloudformation", "list parameter", sg, "!Select [1, !Ref Nets]", "!Select [0, !Ref Nets]", "cl-open")
tell("cloudformation", "a colon in a quoted Sub", sg, '!Sub "0.0.0.0/${z}"\n        Description: !Sub "a: b"'.replace("${z}", "0"), '!Sub "10.0.0.0/8"\n        Description: !Sub "a: b"', "cl-open")
off = CFN_HEAD + "  B:\n    Type: AWS::S3::Bucket\n    Condition: %s\n    Properties: {AccessControl: PublicRead}\n"
got = run("cloudformation", off % "NotProd")
check("cloudformation: a resource switched off is counted, not reported", not got[0] and got[2] == ["B"], got)
check("cloudformation: a resource switched on", "cl-public" in run("cloudformation", off % "IsProd")[0])
check("cloudformation: a condition not known is read", "cl-public" in run("cloudformation", off % "Later")[0])
each = ("Transform: AWS::LanguageExtensions\nResources:\n  Fn::ForEach::Buckets:\n    - Name\n    - [A, B]\n    - Bucket${Name}:\n        Type: AWS::S3::Bucket\n"
        "        Properties:\n          AccessControl: %s\n          BucketName: !Sub 'x-${Name}'\n")
check("cloudformation: ForEach", run("cloudformation", each % "PublicRead")[0] == {"cl-public"} and not run("cloudformation", each % "Private")[0])
hidden = "Resources:\n  D:\n    Type: AWS::OpenSearchService::Domain\n    Properties:\n      EncryptionAtRestOptions: %s\n"
got = run("cloudformation", hidden % "!GetAtt A.B")
check("cloudformation: an unknown object is not called absent", "cl-enc" not in got[0] and got[1], got)
got = run("cloudformation", "Parameters:\n  P: {Type: 'AWS::SSM::Parameter::Value<String>', Default: 'true'}\nResources:\n  D:\n    Type: AWS::RDS::DBInstance\n    Properties: {StorageEncrypted: true, PubliclyAccessible: !Ref P}\n")
check("cloudformation: a stored parameter's name is not its value", "cl-public" not in got[0] and got[1], got)

# ---------------------------------------------------------------- ARM
SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"


def arm(value, **more):
    doc = {"$schema": SCHEMA, "parameters": {"env": {"type": "string", "defaultValue": "prod"}, "unset": {"type": "string"},
                                             "o": {"type": "object", "defaultValue": {"a": {"b": True, "c": [False, True]}}}},
           "variables": {"yes": "[equals(parameters('env'), 'prod')]", "copy": [{"name": "nums", "count": 3, "input": "[copyIndex('nums', 1)]"}]},
           "resources": [dict({"type": "Microsoft.Storage/storageAccounts", "name": "a", "properties": {"allowBlobPublicAccess": value}}, **more)]}
    return json.dumps(doc, indent=1)


for name, bad, good in (
        ("if", "[if(variables('yes'), true(), false())]", "[if(variables('yes'), false(), true())]"),
        ("and, or, not", "[and(variables('yes'), not(or(false(), equals(1, 2))))]", "[and(variables('yes'), or(false(), equals(1, 2)))]"),
        ("property and index", "[parameters('o').a.c[1]]", "[parameters('o').a.c[0]]"),
        ("bool and concat", "[bool(concat('tr', 'ue'))]", "[bool(concat('fal', 'se'))]"),
        ("contains", "[contains(createArray('x', 'prod'), parameters('env'))]", "[contains('develop', parameters('env'))]"),
        ("copied variable", "[equals(variables('nums')[2], 3)]", "[equals(variables('nums')[2], 2)]"),
        ("split, last, toLower", "[equals(last(split('A-B', '-')), toUpper('b'))]", "[equals(first(split('A-B', '-')), 'B')]"),
        ("format with a doubled quote", "[equals(format('it''s {0}', 1), 'it''s 1')]", "[equals(format('{0}', 1), '2')]"),
        ("json, length, arithmetic", "[equals(add(length(json('[1,2]')), mul(2, 3)), 8)]", "[less(div(7, 2), mod(7, 4))]"),
        ("coalesce", "[coalesce(null(), true())]", "[coalesce(json('null'), false())]"),
        ("same answer either way", "[if(equals(parameters('unset'), 'x'), true(), true())]", "[if(equals(parameters('unset'), 'x'), false(), false())]")):
    tell("arm", name, arm, bad, good, "cl-public")
for value in ("[parameters('unset')]", "[reference('x').y]", "[uniqueString('a')]", "[equals(resourceGroup().location, 'x')]", "[nope(", "[if(equals(parameters('unset'), 'x'), true(), false())]"):
    got = run("arm", arm(value))
    check("arm unknown " + value, "cl-public" not in got[0] and got[1], got)
got = run("arm", arm(True, condition="[not(variables('yes'))]"))
check("arm: a resource switched off", not got[0] and got[2] == ["a"], got)
check("arm: a condition not known is read", "cl-public" in run("arm", arm(True, condition="[equals(parameters('unset'), 'y')]"))[0])
check("arm: copy", "cl-public" in run("arm", arm("[equals(copyIndex(), 2)]", copy={"name": "c", "count": 3}))[0]
      and "cl-public" not in run("arm", arm("[equals(copyIndex(), 3)]", copy={"name": "c", "count": 3}))[0])
check("arm: comments", "cl-public" in run("arm", arm(True).replace('"parameters"', '/* a "b" */ "parameters"', 1).replace("[\n", "[ // x\n", 1))[0])


def nested(inner, value):
    text = json.loads(arm(False))
    text["resources"] = [{"type": "Microsoft.Resources/deployments", "name": "d", "properties": {
        "expressionEvaluationOptions": {"scope": "inner" if inner else "outer"}, "parameters": {"p": {"value": value}},
        "template": {"parameters": {"p": {"type": "bool", "defaultValue": False}}, "resources": [
            {"type": "Microsoft.Storage/storageAccounts", "name": "deep", "properties": {"allowBlobPublicAccess": "[parameters('p')]" if inner else value}}]}}}]
    return json.dumps(text, indent=1)


for inner in (True, False):
    tell("arm", "template inside, scope inner=%s" % inner, lambda v: nested(inner, v), "[variables('yes')]", "[not(variables('yes'))]", "cl-public")
del tpl.UNSURE[:], tpl.OFF[:]
text = nested(True, True)
check("arm: the line of the inner resource", list(conf.RULES["arm"](text)) == [("cl-public", text[:text.index('"deep"')].count("\n") + 1)])

# ---------------------------------------------------------------- Bicep
BICEP_HEAD = """targetScope = 'resourceGroup'
@description('''
which one
''')
@allowed(['prod', 'dev'])
param env string = 'prod'
param unset string
param o object = {
  a: { b: true, 'c-d': [false, true] }
}
type t = { a: string }
var isProd = env == 'prod' // a note
var names = [for i in range(0, 3): 'n${i}']
var on = map(names, n => n == 'n1')
"""


def bicep(value):
    return BICEP_HEAD + "resource a 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  name: 'x${uniqueString(resourceGroup().id)}'\n  properties: {\n    allowBlobPublicAccess: %s\n  }\n}\n" % value


for name, bad, good in (
        ("ternary", "isProd ? true : false", "isProd ? false : true"), ("ternary over lines", "isProd\n      ? true\n      : false", "isProd\n      ? false\n      : true"),
        ("logic", "!(env != 'prod') && (1 < 2 || false)", "env =~ 'DEV' || 2 <= 1"), ("member and index", "o.a['c-d'][1]", "o.a['c-d'][0]"),
        ("safe access", "o.?z ?? true", "o.?z.?y ?? false"), ("interpolation", "bool('${isProd ? 'tr' : 'x'}ue')", "bool('${!isProd ? 'tr' : 'fals'}e')"),
        ("loop variable", "contains(names, 'n2')", "contains(names, 'n3')"), ("lambda", "on[1]", "on[0]"),
        ("filter and length", "length(filter(names, n => n != 'n0')) == 2", "empty(names)"), ("arithmetic", "7 / 2 * 2 + 1 == 7", "-1 > 0"),
        ("union", "union(o, { a: { b: false } }).a.b == false", "union(o, { x: 1 }).a.b == false")):
    tell("bicep", name, bicep, bad, good, "cl-public")
for value in ("unset == 'x'", "unset == 'x' ? true : false", "other.properties.y", "mystery(1)", "resourceGroup().tags.z"):
    got = run("bicep", bicep(value))
    check("bicep unknown " + value, "cl-public" not in got[0] and got[1], got)
HEAD = "resource a 'Microsoft.Storage/storageAccounts@2023-01-01' "
BODY = "{\n  name: 'a'\n  properties: { allowBlobPublicAccess: %s, minimumTlsVersion: 'TLS1_2' }\n}\n"
got = run("bicep", BICEP_HEAD + HEAD + "= if (!isProd) " + BODY % "true")
check("bicep: switched off", not got[0] and got[2] == ["a"], got)
check("bicep: existing is not ours to set", not run("bicep", HEAD + "existing = " + BODY % "true")[0])
loop = BICEP_HEAD + HEAD + "= [for (n, i) in names: if (i > 0) " + BODY.rstrip("\n") % "n == '%s'" + "]\n"
check("bicep: loop", "cl-public" in run("bicep", loop % "n2")[0] and "cl-public" not in run("bicep", loop % "n0")[0])
child = HEAD + "= {\n  name: 'a'\n  resource b 'blobServices' = {\n    name: 'default'\n    resource c 'containers' = {\n      name: 'c'\n      properties: { publicAccess: '%s' }\n    }\n  }\n}\n"
got = [list(conf.RULES["bicep"](child % v)) for v in ("Blob", "None")]
check("bicep: a resource inside a resource", got == [[("cl-public", 5)], []], got)
got = run("bicep", "?? broken\n" + bicep("true") + "var x = = 1\n")
check("bicep: a file it cannot parse is read the simple way, and said", "cl-public" in got[0] and got[1], got)

secret = "param %s string = '%s'\n" + HEAD + "= {\n  name: 'a'\n  properties: { adminPassword: %s }\n}\n"
got = [list(conf.RULES["bicep"](secret % x)) for x in (("adminPassword", "Zx81-spectrum", "adminPassword"), ("other", "Zx81-spectrum", "other"), ("adminPassword", "admin-password", "adminPassword"))]
check("a secret is shown once, where it is written", got == [[("cl-secret", 1)], [("cl-secret", 2)], []], got)
got = list(conf.RULES["bicep"]("@secure()\n@minLength(3)\nparam a string = 'abcdef1'\nparam b string = 'abcdef2'\n"))
check("@secure() belongs to one parameter", got == [("cl-secret", 3)], got)
got = run("cloudformation", "Resources:\n  I:\n    Type: AWS::EC2::Instance\n    Properties: {MetadataOptions: {HttpTokens: required}}\n")
check("HttpTokens is a setting", not got[0], got)

# ---------------------------------------------------------------- modules in files next to the template
with tempfile.TemporaryDirectory() as top:
    def put(name, text):
        full = os.path.join(top, *name.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        return full

    tpl.BASE[0] = top
    put("modules/sa.bicep", "param pub bool\n" + HEAD + "= " + BODY % "pub")
    put("modules/mid.bicep", "param p string\nmodule sa 'sa.bicep' = {\n  name: 's'\n  params: { pub: p == 'open' }\n}\n")
    put("modules/sa.json", arm("[parameters('unset')]"))
    main = put("app/main.bicep", "")
    use = "param how string = 'open'\nmodule m '%s' = {\n  name: 'm'\n  params: { %s }\n}\n"
    tell("bicep", "module", lambda v: use % ("../modules/sa.bicep", "pub: " + v), "true", "false", "cl-public", main)
    tell("bicep", "module in a module", lambda v: use % ("../modules/mid.bicep", "p: " + v), "how", "'closed'", "cl-public", main)
    check("bicep: a loop over a module", "cl-public" in run("bicep", "module m '../modules/sa.bicep' = [for p in [false, true]: {\n  name: 'm'\n  params: { pub: p }\n}]\n", main)[0])
    tell("bicep", "an ARM module", lambda v: use % ("../modules/sa.json", "unset: " + v), "true", "false", "cl-public", main)
    got = run("bicep", use % ("br/public:avm/res/storage:0.1", ""), main)
    check("bicep: a registry module is counted", not got[0] and tpl.AWAY == ["m"], got)
    for ref in ("../../outside.bicep", "../modules/none.bicep", "/etc/passwd"):
        got = run("bicep", use % (ref, ""), main)
        check("bicep: module %s is listed as not read" % ref, not got[0] and any("module m" in x for x in got[1]), got)
    put("modules/fixed.bicep", HEAD + "= " + BODY % "true")
    check("bicep: what a module has by itself is shown there only", not run("bicep", use % ("../modules/fixed.bicep", ""), main)[0])
    put("modules/loop.bicep", "module l 'loop.bicep' = {\n  name: 'l'\n}\n")
    got = run("bicep", use % ("../modules/loop.bicep", ""), main)
    check("bicep: a module that uses itself ends", got[1], got)

    stack = put("cfn/main.yaml", "")
    put("cfn/db.yaml", "Parameters:\n  Pub: {Type: String, Default: 'false'}\nResources:\n  D:\n    Type: AWS::RDS::DBInstance\n    Properties: {StorageEncrypted: true, PubliclyAccessible: !Ref Pub}\n")
    call = "Resources:\n  S:\n    Type: AWS::CloudFormation::Stack\n    Properties:\n      TemplateURL: %s\n      Parameters: {Pub: %s}\n"
    tell("cloudformation", "nested stack", lambda v: call % ("./db.yaml", v), "true", "false", "cl-public", stack)
    got = run("cloudformation", call % ("./db.yaml", "!Ref Nope"), stack)
    check("cloudformation: a value not known is not replaced by the default", "cl-public" not in got[0] and got[1], got)
    check("cloudformation: a stack kept elsewhere is listed", run("cloudformation", call % ("https://s3.amazonaws.com/b/t.yaml", "x"), stack) and tpl.AWAY == ["S"])
    check("cloudformation: a registry module is listed", run("cloudformation", "Resources:\n  X: {Type: 'My::S3::Bucket::MODULE'}\n", stack) and tpl.AWAY == ["X"])

    linked = put("arm/azuredeploy.json", "")
    put("arm/sa.json", json.dumps({"$schema": SCHEMA, "parameters": {"p": {"type": "bool"}}, "resources": [
        {"type": "Microsoft.Storage/storageAccounts", "name": "z", "properties": {"allowBlobPublicAccess": "[parameters('p')]"}}]}))
    link = lambda v: json.dumps({"$schema": SCHEMA, "resources": [{"type": "Microsoft.Resources/deployments", "name": "l", "properties": {
        "templateLink": {"relativePath": "sa.json"}, "parameters": {"p": {"value": v}}}}]})
    tell("arm", "linked template", link, True, False, "cl-public", linked)

    # ------------------------------------------------------------ a whole chart
    for name, text in CHART.items():
        put("web/" + name, text)

    def helm(name):
        del tpl.UNSURE[:], tpl.OFF[:], tpl.AWAY[:], conf.UNREAD[:]
        tpl.chart_values.__defaults__[0].clear()
        return sorted(set(conf.helm(CHART[name], os.path.join(top, "web", *name.split("/")))))

    got = helm("templates/deploy.yaml")
    check("helm: helpers, tpl, range", got == [("k-host", 8), ("k-priv", 12)] and not conf.UNREAD, (got, tpl.UNSURE))
    got = helm("templates/sides.yaml")
    check("helm: else if in a range", got == [("k-root", 12)] and not conf.UNREAD, (got, tpl.UNSURE))
    got = helm("templates/quiet.yaml")
    check("helm: branches not taken", got == [] and not conf.UNREAD, (got, tpl.UNSURE))
    got = helm("charts/cache/templates/pod.yaml")
    check("helm: a subchart gets the values above it", got == [("k-host", 4), ("k-root", 8)], (got, tpl.UNSURE))
    got = helm("charts/old/templates/pod.yaml")
    check("helm: a subchart switched off", got == [] and tpl.OFF, (got, tpl.OFF))
    got = helm("templates/pid.yaml")
    check("helm: a helper of a packed subchart", got == [("k-host", 4)], (got, tpl.UNSURE))
    check("helm: a packed subchart is said", tpl.AWAY == ["packed-1.0.0.tgz"], tpl.AWAY)

    def text_of(template, values="a: 1\n"):
        folder = os.path.join(top, "one")
        put("one/Chart.yaml", "apiVersion: v2\nname: one\nversion: 0.1.0\n")
        put("one/values.yaml", values)
        path = put("one/templates/x.yaml", template)
        tpl.chart_values.__defaults__[0].clear()
        (copy,), _, _ = chart_lib.render_file(path, template, tpl.chart_values)
        return copy[0]

    # what each template must print, from the Go, Sprig and Helm documentation
    for template, want in ROWS:
        try:
            got = text_of(template)
        except ValueError as e:
            got = e
        check("helm prints " + template, got == want, repr(got))
    for template in ("{{ randAlphaNum 5 }}", "{{ required \"x\" .Values.none }}", "{{ .Values.none }}x", "{{ randAlphaNum 5 | b64enc | quote }}"):
        check("helm: not known " + template, "~fn~" in text_of(template))
    check("helm: a value set to null in the chart above", text_of("{{ .Values.b }}", "b: null\n") == "")

    # ------------------------------------------------------------ made to stall or to escape
    start = time.perf_counter()
    hostile = ['{{ define "r" }}{{ include "r" . }}{{ end }}{{ include "r" . }}', "{{ range until 10000 }}{{ range until 10000 }}{{ range until 10000 }}x{{ end }}{{ end }}{{ end }}",
               '{{ $x := "aaaaaaaaaaaaaaaa" }}{{ range until 60 }}{{ $x = print $x $x }}{{ end }}', '{{ repeat 999999999 "a" }}', "{{ until 999999999 }}",
               '{{ regexMatch "(a+)+$" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!" }}{{ fail "x" }}{{ foo }}', "{{ " + "(" * 5000, '{{ $d := dict }}{{ $_ := set $d "d" $d }}{{ toYaml $d }}',
               '{{ $d := dict }}{{ $_ := set $d "d" $d }}{{ toJson $d }}', '{{ $d := dict }}{{ $_ := set $d "d" $d }}{{ $d }}', "{{ if true }}" * 5000, '{{ printf "%999999999d" 1 | len | repeat 9 }}{{ foo }}', "{{ tpl .Values.t . }}"]
    for template in hostile:
        try:
            text_of(template, "t: '{{ tpl .Values.t . }}'\n")
            check("hostile chart " + template[:40], False)
        except (ValueError, RecursionError):
            pass
    check("hostile charts end soon", time.perf_counter() - start < 30, time.perf_counter() - start)
    start = time.perf_counter()
    bomb = {"$schema": SCHEMA, "variables": dict({"v0": ["x"] * 10}, **{"v%d" % i: ["[variables('v%d')]" % (i - 1)] * 10 for i in range(1, 12)}),
            "resources": [{"type": "Microsoft.Storage/storageAccounts", "name": "a", "properties": "[createObject('a', variables('v11'))]"}]}
    double = "".join("var v%d = '${v%d}${v%d}'\n" % (i, i - 1, i - 1) for i in range(1, 60))
    for kind, text in (("arm", json.dumps(bomb)), ("bicep", "var v0 = 'aaaaaaaa'\n" + double + HEAD + "= " + BODY % "v59 == 'x'"), ("bicep", "var x = " + "(" * 3000),
                       ("bicep", "var a = b\nvar b = a\n" + HEAD + "= " + BODY % "a"), ("arm", arm("[" + "if(" * 3000)),
                       ("cloudformation", "Resources:\n" + "".join("  " * i + "  Fn::ForEach::L%d:\n" % i + "  " * i + "  - I%d\n" % i + "  " * i + "  - [%s]\n" % ", ".join(map(str, range(50))) + "  " * i + "  -\n" for i in range(5)) + " " * 14 + "R: {Type: 'AWS::S3::Bucket'}\n")):
        try:
            got = run(kind, text)
            check("hostile %s is said" % kind, got[1], str(got)[:200])
        except (ValueError, RecursionError):
            pass
    check("hostile templates end soon", time.perf_counter() - start < 30, time.perf_counter() - start)
    outside = os.path.join(top, "secret.txt")
    put("secret.txt", "hostPID: true\n")
    if os.name == "posix":
        os.symlink(outside, os.path.join(top, "one", "link.txt"))
        check("helm: a link in a chart is not followed", text_of('{{ .Files.Get "link.txt" }}') == "")
    check("helm: a file above the chart is not read", text_of('{{ .Files.Get "../secret.txt" }}') == "")
    tpl.BASE[0] = ""

print("FAILED: %d" % len(FAILED) if FAILED else "ok  tplfull")
sys.exit(1 if FAILED else 0)
