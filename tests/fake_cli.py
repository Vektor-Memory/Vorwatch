"""Stands in for aws, az and gcloud in tests. FAKE_MODE=bad|clean|denied. Writes each command line to FAKE_LOG."""
import json
import os
import sys

args = sys.argv[1:]
mode = os.environ.get("FAKE_MODE", "bad")
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
if mode == "denied":
    sys.stderr.write("An error occurred (AccessDenied) for user SECRETNAME\n")
    sys.exit(254)
bad = mode == "bad"
cmd = " ".join(a for a in args[:3])
answers = [
    ("sts get-caller-identity", {"Account": "123456789012"}),
    ("s3control get-public-access-block", {"PublicAccessBlockConfiguration": dict.fromkeys(
        ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"], not bad)}),
    ("s3api list-buckets", {"Buckets": [{"Name": "my-bucket"}]}),
    ("s3api get-bucket-policy-status", {"PolicyStatus": {"IsPublic": bad}}),
    ("ec2 describe-security-groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22 if bad else 443, "ToPort": 22 if bad else 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}),
    ("iam get-account-summary", {"SummaryMap": {"AccountMFAEnabled": 0 if bad else 1, "AccountAccessKeysPresent": 1 if bad else 0}}),
    ("iam list-users", {"Users": [{"UserName": "bob"}]}),
    ("iam list-access-keys", {"AccessKeyMetadata": [{"Status": "Active" if bad else "Inactive", "CreateDate": "2020-01-01T00:00:00Z"}]}),
    ("rds describe-db-instances", {"DBInstances": [{"DBInstanceIdentifier": "db1", "PubliclyAccessible": bad}]}),
    ("cloudtrail describe-trails", {"trailList": [] if bad else [{"Name": "t"}]}),
    ("network nsg list", [{"name": "n", "securityRules": [{"name": "r", "direction": "Inbound", "access": "Allow",
                          "sourceAddressPrefix": "*" if bad else "10.0.0.0/8", "destinationPortRange": "3389"}]}]),
    ("storage account list", [{"name": "s", "allowBlobPublicAccess": bad, "enableHttpsTrafficOnly": not bad, "minimumTlsVersion": "TLS1_2"}]),
    ("sql server list", [{"name": "q", "publicNetworkAccess": "Enabled" if bad else "Disabled"}]),
    ("compute firewall-rules list", [{"name": "fw", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                                      "allowed": [{"IPProtocol": "tcp", "ports": ["5432" if bad else "443"]}]}]),
    ("storage buckets list", [{"name": "b", "public_access_prevention": "inherited" if bad else "enforced"}]),
    ("projects get-iam-policy", {"bindings": [{"role": "roles/viewer", "members": ["allUsers" if bad else "user:a@example.test"]}]}),
    ("sql instances list", [{"name": "i", "settings": {"ipConfiguration": {"authorizedNetworks": [{"value": "0.0.0.0/0"}] if bad else []}}}]),
]
for name, value in answers:
    if cmd.startswith(name):
        print(json.dumps(value))
        break
else:
    sys.exit(2)
