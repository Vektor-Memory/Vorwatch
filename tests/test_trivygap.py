#!/usr/bin/env python3
"""More lockfile formats, the Trivy feed (merge, de-duplicate, label), SPDX and licence handling. No network."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import tempfile
import unittest

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader("t_" + name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


LOCKS = {
    "bun.lock": ('{"packages": {"@s/p": ["@s/p@1.2.3", "", {},],},}', ("npm", "@s/p", "1.2.3")),
    "pubspec.lock": ('packages:\n  http:\n    source: hosted\n    version: "0.13.0"\n  flutter:\n    source: sdk\n    version: "0.0.0"\n',
                     ("Pub", "http", "0.13.0")),
    "mix.lock": ('%{\n "plug": {:hex, :plug, "1.10.0", "a"},\n}\n', ("Hex", "plug", "1.10.0")),
    "conan.lock": ('{"requires": ["zlib/1.2.11#a%1"]}', ("ConanCenter", "zlib", "1.2.11")),
    "Package.resolved": ('{"pins": [{"location": "https://github.com/apple/swift-nio.git", "state": {"version": "2.40.0"}}]}',
                         ("SwiftURL", "github.com/apple/swift-nio", "2.40.0")),
    "pylock.toml": ('[[packages]]\nname = "requests"\nversion = "2.19.0"\n', ("PyPI", "requests", "2.19.0")),
    "build.sbt.lock": ('{"dependencies": [{"org": "g", "name": "a", "version": "1"}]}', ("Maven", "g:a", "1")),
    "Manifest.toml": ('[[deps.HTTP]]\nversion = "1.9.0"\n', ("Julia", "HTTP", "1.9.0")),
}
REPORT = {"Results": [{"Target": "package-lock.json", "Packages": [
    {"ID": "lodash@4.17.15", "Name": "lodash", "Version": "4.17.15", "Licenses": ["MIT"],
     "Identifier": {"PURL": "pkg:npm/lodash@4.17.15"}}],
    "Vulnerabilities": [{"PkgID": "lodash@4.17.15", "PkgName": "lodash", "InstalledVersion": "4.17.15",
                         "VulnerabilityID": "CVE-2021-23337", "Severity": "HIGH", "FixedVersion": "4.17.21"}]}]}


class Lockfiles(unittest.TestCase):
    def test_each_format(self):
        lib = load("vorwatch-libscan")
        with tempfile.TemporaryDirectory() as t:
            for name, (text, want) in LOCKS.items():
                path = os.path.join(t, name)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                self.assertEqual(list(lib.parse_file(path)), [want], name)


class Feed(unittest.TestCase):
    def test_reading_a_report(self):
        eng = load("vorwatch-engines")
        packages, vulns = eng.read_trivy(REPORT)
        self.assertEqual((packages[0]["eco"], packages[0]["licence"]), ("npm", "MIT"))
        self.assertEqual((vulns[0]["id"], vulns[0]["fix"], vulns[0]["sev"]), ("CVE-2021-23337", "4.17.21", "HIGH"))

    def test_system_package_uses_its_source(self):
        eng = load("vorwatch-engines")
        packages, _ = eng.read_trivy({"Results": [{"Packages": [
            {"Name": "libssl3", "Version": "3.0.11", "Release": "1", "SrcName": "openssl", "SrcVersion": "3.0.11",
             "SrcRelease": "1~deb12u2", "SrcEpoch": 1, "Identifier": {"PURL": "pkg:deb/debian/libssl3@3.0.11"}}]}]})
        self.assertEqual((packages[0]["eco"], packages[0]["name"], packages[0]["version"]),
                         ("OS", "openssl", "1:3.0.11-1~deb12u2"))

    def test_merged_once_and_labelled(self):
        lib = load("vorwatch-libscan")
        _, vulns = load("vorwatch-engines").read_trivy(REPORT)
        vulns = [dict(v, where="package-lock.json") for v in vulns]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lib.only_trivy(vulns, {("lodash", "4.17.15", "CVE-2021-23337")})
        self.assertEqual(out.getvalue(), "")
        with contextlib.redirect_stdout(out):
            lib.only_trivy(vulns, set())
        row = out.getvalue().rstrip("\n").split("\t")
        self.assertEqual((len(row), row[0], row[4]), (9, "FIND", "CVE-2021-23337"))
        self.assertIn("(found by trivy)", row[7])


class Sbom(unittest.TestCase):
    def test_licences_and_spdx(self):
        sbom = load("vorwatch-sbom")
        self.assertEqual(sbom.spdx_name("Apache License 2.0"), "Apache-2.0")
        self.assertEqual(sbom.spdx_name("MIT OR Expat"), "MIT OR MIT")
        self.assertEqual(sbom.classify("Permission is hereby granted, free of charge, to any person obtaining a copy"), "MIT")
        self.assertEqual(sbom.classify("All rights reserved."), "")
        bom = sbom.build({("npm", "a", "1"): "", ("Debian:12", "openssl", "3.0.11-1"): ""},
                         {("npm", "a"): "Custom words"})
        self.assertEqual(sbom.check_bom(bom), [])
        self.assertIn("pkg:deb/debian/openssl@3.0.11-1?distro=debian-12", [c.get("purl") for c in bom["components"]])
        doc = sbom.spdx_document(bom)
        ids = {p["SPDXID"] for p in doc["packages"]} | {"SPDXRef-DOCUMENT"}
        self.assertTrue(all(r["spdxElementId"] in ids and r["relatedSpdxElement"] in ids for r in doc["relationships"]))
        self.assertEqual(doc["hasExtractedLicensingInfos"][0]["name"], "Custom words")


if __name__ == "__main__":
    unittest.main()
