#!/usr/bin/env python3
"""Terraform text rules: a Deny or outbound block is not "open to the whole internet" / "allows every action"."""
import os
import subprocess
import sys
import tempfile
import unittest

K8S = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "vorwatch-k8s")
SAFE = '''resource "azurerm_network_security_rule" "deny" {
  direction = "Inbound"
  access = "Deny"
  source_address_prefix = "*"
}
resource "azurerm_network_security_rule" "out" {
  direction = "Outbound"
  access = "Allow"
  source_address_prefix = "*"
}
resource "aws_iam_policy" "d" {
  policy = jsonencode({ Statement = [{ Effect = "Deny", Action = "*", Resource = "${var.arn}" }] })
}
'''
OPEN = '''resource "azurerm_network_security_rule" "in" {
  direction = "Inbound"
  access = "Allow"
  source_address_prefix = "*"
}
resource "aws_iam_policy" "a" {
  policy = jsonencode({ Statement = [{ Effect = "Deny", Action = "s3:Get", Resource = "*" },
                                     { Effect = "Allow", Action = "*", Resource = "*" }] })
}
'''


def scan(text):
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, "main.tf"), "w") as f:
            f.write(text)
        out = subprocess.run([sys.executable, K8S, "files", folder], capture_output=True, text=True, timeout=60).stdout
    return [line for line in out.splitlines() if line.startswith("FIND")]


class Terraform(unittest.TestCase):
    def test_safe_blocks(self):
        self.assertEqual(scan(SAFE), [])

    def test_open_blocks(self):
        self.assertEqual(len(scan(OPEN)), 2)


if __name__ == "__main__":
    unittest.main()
