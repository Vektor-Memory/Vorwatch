#!/usr/bin/env python3
"""Firewall coverage across rules, and DigitalOcean tags named like the internet. Made-up data, no network."""
import importlib.machinery
import importlib.util
import os
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


capi = load("vorwatch-cloudapi")
posture, firewall = capi.posture, capi.firewall
HALVES = ("0.0.0.0/1", "128.0.0.0/1")


class Run:
    def __init__(self):
        self.finds, self.errors, self.stats = [], [], []

    def find(self, _, severity, where, title, *rest):
        self.finds.append((severity, where, title))

    def err(self, _, text):
        self.errors.append(text)

    def late(self, _):
        return False


class Cli:
    def __init__(self, answers):
        self.answers = answers

    def get(self, command, extra=(), label="", absent=()):
        return self.answers.get(command, [])


def aws(ports):
    rules = [{"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": c}]} for c, p in zip(HALVES, ports)]
    run = Run()
    posture.check_aws(Cli({"sts get-caller-identity": {"Account": "x"},
                           "ec2 describe-security-groups": {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": rules}]}}), run)
    return [f for f in run.finds if f[1].startswith("security group")]


def azure(ports):
    rules = [{"name": "r%d" % i, "direction": "Inbound", "access": "Allow", "protocol": "Tcp", "sourceAddressPrefix": c,
              "destinationPortRange": str(p)} for i, (c, p) in enumerate(zip(HALVES, ports))]
    run = Run()
    posture.check_azure(Cli({"network nsg list": [{"name": "n", "securityRules": rules}]}), run)
    return run.finds


def gcp(ports):
    rules = [{"name": "r%d" % i, "network": "net/default", "sourceRanges": [c], "allowed": [{"IPProtocol": "tcp", "ports": [str(p)]}]}
             for i, (c, p) in enumerate(zip(HALVES, ports))]
    run = Run()
    with mock.patch.dict(os.environ, {"VORWATCH_GCP_PROJECT": "made-up-project"}):
        posture.check_gcp(Cli({"compute firewall-rules list": rules, "projects get-iam-policy": {"etag": "e"}}), run)
    return run.finds


def cloud_firewall(provider, ports):
    if provider == "hetzner":
        rules = [{"direction": "in", "protocol": "tcp", "port": str(p), "source_ips": [c]} for c, p in zip(HALVES, ports)]
        found = {"name": "f", "applied_to": [1], "rules": rules}
    else:
        rules = [{"protocol": "tcp", "ports": str(p), "sources": {"addresses": [c]}} for c, p in zip(HALVES, ports)]
        found = {"name": "f", "droplet_ids": [1], "inbound_rules": rules}
    run = Run()
    with mock.patch.object(firewall, "setup", lambda *a: ("t", "b")), \
            mock.patch.object(firewall, "fetch", lambda *a: [found] if a[3] == "firewalls" else []):
        getattr(firewall, "check_" + provider)(run)
    return run.finds


class Test(unittest.TestCase):
    def test_two_halves_on_one_port(self):
        for check in (aws, azure, gcp, lambda p: cloud_firewall("hetzner", p), lambda p: cloud_firewall("digitalocean", p)):
            finds = check((22, 22))
            self.assertEqual(len(finds), 1, finds)
            self.assertIn("SSH", finds[0][2])
            self.assertEqual(check((22, 3389)), [])

    def test_digitalocean_tag_names_are_not_addresses(self):
        def check(kind, value):
            run = Run()
            with mock.patch.object(firewall, "setup", lambda *a: ("t", "b")), \
                    mock.patch.object(firewall, "fetch", lambda *a: [{"id": "abcdef12", "name": "d"}] if a[3] == "databases" else []), \
                    mock.patch.object(firewall.vwc, "call", lambda *a, **k: {"rules": [{"type": kind, "value": value}]}):
                capi.check_digitalocean(run)
            return run.finds

        for value in ("any", "internet"):
            self.assertEqual(check("tag", value), [], value)
        self.assertEqual(check("ip_addr", "0.0.0.0/0")[0][0], "HIGH")


if __name__ == "__main__":
    unittest.main()
