"""Unlocked cpanfile and Podfile entries at an exact version, and NVD names that differ from the repository. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile

sys.dont_write_bytecode = True
_l = importlib.machinery.SourceFileLoader("s", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-libscan"))
s = importlib.util.module_from_spec(importlib.util.spec_from_loader("s", _l))
_l.exec_module(s)
m = s._more


def read(name, text):
    with tempfile.TemporaryDirectory() as top:
        os.mkdir(os.path.join(top, ".git"))
        path = os.path.join(top, name)
        with open(path, "w") as f:
            f.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            pk = s.PARSERS[name](path)
        return sorted(pk), out.getvalue()


pk, said = read("cpanfile", """requires 'perl', '5.010';
requires 'Foo::Bar', '== 1.2';
test_requires 'Baz' => '==v2.0.1';  # pinned
requires 'Newer', '1.5';
requires 'Range', '>= 1.0, < 2.0';
requires 'Bare';
""")
assert pk == [("CPAN", "Baz", "v2.0.1"), ("CPAN", "Foo-Bar", "1.2")], pk
assert "3 module(s) not checked" in said and all(n in said for n in ("Newer", "Range", "Bare")), said

pk, said = read("Podfile", """source 'https://cdn.cocoapods.org/'
target 'A' do
  pod 'AFNetworking', '2.5.1'
  pod 'Quiet/Core', '= 3.0', :configurations => ['Debug']
  pod 'Loose', '~> 1.0'
  pod 'Two', '1.0', '< 2'
  pod 'Forked', '1.0', :git => 'https://example.com/f.git'
  pod 'Local', :path => '../Local'
  # pod 'Gone', '1.0'
end
""")
assert pk == [("CocoaPods", "AFNetworking", "2.5.1"), ("CocoaPods", "Quiet", "3.0")], pk
assert m.TRUNK == {("AFNetworking", "2.5.1"), ("Quiet", "3.0")}, m.TRUNK
assert "3 pod(s) not checked" in said and "(Forked, Loose, Two)" in said, said
pk, said = read("Podfile", "source 'https://git.example.com/specs.git'\npod 'Mine', '1.0'\n")
assert not pk and "1 pod(s) not checked" in said, (pk, said)

# a module inside a distribution of another name is not reported as clear
db = json.dumps({"module2dist": {"LWP::UserAgent": "libwww-perl"}, "dists": {"libwww-perl": {"advisories": []}}}).encode()
hits, _, unsure = m.cpan_hits(db, [("CPAN", "LWP-UserAgent", "6.0", "f"), ("CPAN", "Other", "1.0", "f")])
assert not hits and unsure == ["LWP-UserAgent 6.0"], unsure

assert m.nvd_product("https://github.com/curl/curl") == ("libcurl", {"haxx"})
assert m.nvd_product("https://github.com/Mbed-TLS/mbedtls") == ("mbed_tls", {"arm"})
assert m.nvd_product("https://gitlab.com/curl/curl")[0] == "curl"
cve = {"vulnerabilities": [{"cve": {"id": "CVE-2000-1", "configurations": [{"nodes": [{"cpeMatch": [
    {"vulnerable": True, "criteria": "cpe:2.3:a:zetetic:sqlcipher:*:*:*:*:*:*:*:*", "versionEndExcluding": "4.4.1"}]}]}]}}]}
assert list(m.nvd_records(cve, "https://github.com/sqlcipher/sqlcipher", "4.4.0", s._copied.number)[0]) == ["CVE-2000-1"]
print("ok")
