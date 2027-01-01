"""Made-up template samples for tests/test_tplfull.py and for the comparison with the real helm and bicep programs in
parity/scoreboard.py. Written for this project; every value is invented."""
import io
import tarfile

CHART = {
    "Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.2.3\nappVersion: \"4.5\"\ndependencies:\n- name: cache\n  version: 1.x\n  condition: cache.enabled\n- name: old\n  version: 1.x\n  condition: old.enabled\n- name: packed\n  version: 1.x\n",
    "values.yaml": "sc: {privileged: true, runAsUser: 1000}\npod: {}\nhost: yes\nenv:\n  LEVEL: info\n  API_URL: http://x\nsides:\n- {name: a, root: false}\n- {name: b, root: true}\n"
                   "cache: {enabled: true, admin: true}\nold: {enabled: false}\nglobal: {net: true}\nextra: |\n  hostIPC: {{ .Values.host }}\n",
    "templates/_helpers.tpl": "{{/* names */}}\n{{- define \"web.name\" -}}\n{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix \"-\" -}}\n{{- end }}\n"
                              "{{- define \"web.sc\" -}}\n{{- $c := deepCopy .Values.sc -}}\n{{- if .Values.pod.x }}{{ $_ := set $c \"privileged\" false }}{{ end -}}\nsecurityContext:\n  {{- toYaml $c | nindent 2 }}\n{{- end -}}\n",
    "templates/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ include \"web.name\" . }}\nspec:\n  template:\n    spec:\n      {{- tpl .Values.extra . | nindent 6 }}\n"
                             "      containers:\n      - name: {{ .Chart.Name }}\n        image: \"x:{{ .Values.tag | default .Chart.AppVersion }}\"\n        {{- include \"web.sc\" . | nindent 8 }}\n        env:\n"
                             "        {{- range $k, $v := .Values.env }}\n        - name: {{ $k }}\n          value: {{ $v | quote }}\n        {{- end }}\n",
    "templates/sides.yaml": "{{- range $i, $s := .Values.sides }}\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ printf \"%s-%d\" $s.name $i }}\nspec:\n  containers:\n  - name: c\n    securityContext:\n"
                            "      {{- if $s.root }}\n      runAsUser: 0\n      {{- else if eq $s.name \"z\" }}\n      privileged: true\n      {{- else }}\n      runAsUser: 1000\n      {{- end }}\n{{- end }}\n",
    "templates/quiet.yaml": "{{- if and .Values.old.enabled (gt (len .Values.sides) 1) }}\napiVersion: v1\nkind: Pod\nspec:\n  hostPID: true\n{{- end }}\n"
                            "{{- if semverCompare \"<1.20-0\" .Capabilities.KubeVersion.Version }}\nhostPID: true\n{{- end }}\n{{- with .Values.none }}\nhostPID: true\n{{- end }}\n",
    "charts/cache/Chart.yaml": "apiVersion: v2\nname: cache\nversion: 1.0.0\n",
    "charts/cache/values.yaml": "admin: false\n",
    "charts/cache/templates/pod.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: {{ .Values.global.net }}\n  containers:\n  - name: {{ template \"web.name\" . }}\n    securityContext:\n      allowPrivilegeEscalation: {{ .Values.admin }}\n",
    "charts/old/Chart.yaml": "apiVersion: v2\nname: old\nversion: 1.0.0\n",
    "charts/old/templates/pod.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  hostPID: true\n",
}
blob = io.BytesIO()
with tarfile.open(fileobj=blob, mode="w:gz") as t:
    for name, text in (("packed/Chart.yaml", "apiVersion: v2\nname: packed\nversion: 1.0.0\ntype: library\n"),
                       ("packed/templates/_h.tpl", "{{ define \"packed.pid\" }}hostPID: true{{ end }}")):
        info = tarfile.TarInfo(name)
        info.size = len(text)
        t.addfile(info, io.BytesIO(text.encode()))
CHART["charts/packed-1.0.0.tgz"] = blob.getvalue()
CHART["templates/pid.yaml"] = "apiVersion: v1\nkind: Pod\nspec:\n  {{ include \"packed.pid\" . }}\n"

# (template, what it must print by the Go, Sprig and Helm documentation)
ROWS = (
    ('{{ "a" }} {{- " b" -}}  c', "a bc"), ("{{/* x */}}a{{- /* y */ -}} b", "ab"), ('{{ print "a" 1 2 "b" }}', "a1 2b"),
    ('{{ $x := 1 }}{{ if true }}{{ $x = 2 }}{{ $y := 3 }}{{ end }}{{ $x }}', "2"), ("{{ range until 5 }}{{ if eq . 1 }}{{ continue }}{{ end }}{{ if eq . 3 }}{{ break }}{{ end }}{{ . }}{{ end }}", "02"),
    ('{{ range $k, $v := dict "b" 1 "a" 2 }}{{ $k }}{{ $v }}{{ end }}', "a2b1"), ("{{ range list }}x{{ else }}none{{ end }}", "none"),
    ('{{ with "v" }}{{ . }}{{ $.Values.a }}{{ end }}', "v1"), ('{{ "x" | default "d" }}{{ "" | default "d" }}{{ 0 | default 5 }}', "xd5"),
    ('{{ list "a" "b" | join "," | quote }}', '"a,b"'), ('{{ "http_server" | camelcase }} {{ "FirstName" | kebabcase }}', "HttpServer first-name"),
    ('{{ ternary "y" "n" (hasPrefix "ab" "abc") }}', "y"), ('{{ printf "%05d|%-4s|%.2f|%q|%v" 42 "ab" 1.5 "z" true }}', '00042|ab  |1.50|"z"|true'),
    ('{{ "a.b.c" | replace "." "-" | trunc -3 }}', "b-c"), ("{{ dict \"z\" 1 \"a\" (list 1 \"yes\") | toYaml }}", 'a:\n- 1\n- "yes"\nz: 1'),
    ('{{ (dict "a" (dict "b" "c")).a.b }}', "c"), ('{{ dig "a" "x" "none" (dict "a" (dict "b" 1)) }}', "none"),
    ('{{ (split "/" "a/b")._1 }}', "b"), ('{{ add 1 2 3 }} {{ sub 5 2 }} {{ div 7 2 }} {{ mod 7 4 }} {{ mul 2 3 }}', "6 3 3 3 6"),
    ('{{ "hi" | b64enc | b64dec }}', "hi"), ('{{ toJson (dict "a" (list 1 true nil)) }}', '{"a":[1,true,null]}'),
    ('{{ (fromYaml "a: {b: 2}").a.b }}', "2"), ('{{ regexReplaceAll "a(x*)b" "-axxb-" "${1}W" }}', "-xxW-"),
    ('{{ mergeOverwrite (dict "a" 1) (dict "a" 2 "b" 3) | toJson }}', '{"a":2,"b":3}'), ('{{ merge (dict "a" 1) (dict "a" 2 "b" 3) | toJson }}', '{"a":1,"b":3}'),
    ('{{ semverCompare "^1.2.0" "1.3.0" }}{{ semverCompare "~1.2" "1.3.0" }}{{ semverCompare ">=1.19-0" "v1.34.0" }}', "truefalsetrue"),
    ('{{ .Release.Service }} {{ .Chart.Version }} {{ .Template.Name }}', "Helm 0.1.0 one/templates/x.yaml"),
    ('{{ .Capabilities.APIVersions.Has "batch/v1" }}{{ .Capabilities.APIVersions.Has "monitoring.coreos.com/v1" }}', "truefalse"),
    ('{{ .Files.Get "none" }}{{ lookup "v1" "Pod" "" "" | len }}', "0"), ('{{ block "x" "in" }}[{{ . }}]{{ end }}', "[in]"),
    ("{{ and 1 0 2 }}{{ or 0 \"\" 3 }}{{ not 1 }}", "03false"), ('{{ index (list "a" "b") 1 }}{{ index .Values "a" }}', "b1"),
    ('{{ "x" | nindent 2 }}', "\n  x"), ('{{ `raw "q"` }}{{ "\\t|\\u0041" }}', 'raw "q"\t|A')
)

# rendered by both programs: a file per row, so that one wrong row is named
ROW_FILE = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: row-%d\ndata:\n  v: {{ tpl (.Files.Get \"rows/%d.txt\") . | toJson }}\n"

BICEP = """param env string = 'prod'
param o object = {
  a: { open: true, list: [false, true] }
}
var isProd = env == 'prod'
var names = [for i in range(0, 3): 'n${i}']

resource plain 'Microsoft.Storage/storageAccounts@2023-01-01' = [for (n, i) in names: if (i > 0) {
  name: 'st${n}'
  location: 'westeurope'
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowBlobPublicAccess: isProd ? o.a.list[1] && contains(names, 'n2') : false
    minimumTlsVersion: length(filter(names, x => x != 'n0')) == 2 ? 'TLS1_2' : 'TLS1_0'
  }
}]

resource off 'Microsoft.Cache/redis@2023-08-01' = if (!isProd) {
  name: 'c'
  location: 'westeurope'
  properties: { enableNonSslPort: true, sku: { name: 'Basic', family: 'C', capacity: 0 } }
}

module registry 'modules/registry.bicep' = {
  name: 'r'
  params: { admin: startsWith(env, 'pr') }
}
"""
BICEP_MODULE = """param admin bool

resource r 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: 'registry1'
  location: 'westeurope'
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: admin }
}
"""
CFN = """Parameters:
  Env: {Type: String, Default: %s}
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Mappings:
  Net:
    prod: {From: 0.0.0.0/0}
    dev: {From: 10.0.0.0/8}
Resources:
  G:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: !Sub "for ${Env}: ssh"
      SecurityGroupIngress:
      - !If
        - IsProd
        - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: !FindInMap [Net, !Ref Env, From]}
        - !Ref AWS::NoValue
"""
