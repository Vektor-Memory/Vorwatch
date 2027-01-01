"""Own development cases for the Dockerfile and Terraform rules. Written for this project from Docker and
provider documentation (no third-party test files, so no outside licence). python -I test_iacgaps.py [-v]"""
import importlib.machinery, importlib.util, os, sys

sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")
if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]):
    BIN = sys.argv[1]
_l = importlib.machinery.SourceFileLoader("conf", os.path.join(BIN, "vorwatch-confscan"))
conf = importlib.util.module_from_spec(importlib.util.spec_from_loader("conf", _l))
_l.exec_module(conf)

# (bad step, good step)
DOCKER = [
    ("RUN curl -k https://a.io/x -o x", "RUN curl -fsSL https://a.io/x -o x"),
    ("RUN curl -sS --insecure https://a.io/x -o x", "RUN curl -sSK cfg https://a.io/x -o x"),
    ("RUN wget --no-check-certificate https://a.io/x", "RUN wget -q https://a.io/x"),
    ("ENV NODE_TLS_REJECT_UNAUTHORIZED=0", "ENV NODE_TLS_REJECT_UNAUTHORIZED=1"),
    ("ENV PYTHONHTTPSVERIFY 0", "ENV PYTHONHTTPSVERIFY=1"),
    ("ENV GIT_SSL_NO_VERIFY=true", "ENV GIT_SSL_CAINFO=/etc/ca.pem"),
    ("RUN git config --global http.sslVerify false", "RUN git config --global http.sslVerify true"),
    ("RUN npm config set strict-ssl false", "RUN npm config set strict-ssl true"),
    ("RUN pip install --no-cache-dir --trusted-host pypi.a.io x==1", "RUN pip install --no-cache-dir x==1"),
    ("RUN apt-get install -y --allow-unauthenticated x=1", "RUN apt-get install -y x=1"),
    ("RUN echo 'deb [trusted=yes] http://a.io/ ./' > /etc/apt/sources.list.d/a.list", "RUN echo 'deb [signed-by=/k.gpg] https://a.io/ ./' > /etc/apt/sources.list.d/a.list"),
    ("RUN apk add --no-cache --allow-untrusted x.apk", "RUN apk add --no-cache x=1"),
    ("RUN yum install -y --nogpgcheck x && yum clean all", "RUN yum install -y x-1 && yum clean all"),
    ("RUN rpm -i --nosignature x.rpm", "RUN rpm -i x.rpm"),
    ("RUN echo 'root:hunter2' | chpasswd", "RUN cat /run/secrets/pw | chpasswd"),
    ("RUN --security=insecure make", "RUN --network=none make"),
    ("RUN --network=host make", "RUN --mount=type=cache,target=/c make"),
    ("RUN git clone https://bob:s3cretpw@a.io/r.git", "RUN git clone https://a.io/r.git"),
    ("RUN useradd -p abcd1234 app", "RUN useradd -r app"),
    ("RUN wget -q http://files.example.com/a.tgz", "RUN wget -q https://files.example.com/a.tgz"),
    ("RUN curl -fsS http://get.example.com/a -o a", "RUN curl -fsS http://localhost:8080/health -o a"),
    ("RUN ssh -o StrictHostKeyChecking=no git@a.io true", "RUN ssh -o StrictHostKeyChecking=yes git@a.io true"),
    ("RUN chmod u+s /usr/bin/x", "RUN chmod u+x /usr/bin/x"),
    ("RUN chmod 4755 /usr/bin/x", "RUN chmod 0755 /usr/bin/x"),
]


def res(kind, body):
    return 'resource "%s" "a" {\n%s\n}\n' % (kind, body)


def pair(kind, bad, good):
    return res(kind, bad), res(kind, good)


def flip(kind, arg, bad, good):
    return pair(kind, "  %s = %s" % (arg, bad), "  %s = %s" % (arg, good))


TERRAFORM = [flip("aws_s3_bucket_public_access_block", a, "false", "true")
             for a in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")]
TERRAFORM += [
    pair("aws_cloudfront_distribution", 'default_cache_behavior {\n viewer_protocol_policy = "allow-all"\n }', 'default_cache_behavior {\n viewer_protocol_policy = "redirect-to-https"\n }'),
    pair("aws_cloudfront_distribution", 'ordered_cache_behavior {\n viewer_protocol_policy = "allow-all"\n }', 'ordered_cache_behavior {\n viewer_protocol_policy = "https-only"\n }'),
    flip("aws_lambda_function_url", "authorization_type", '"NONE"', '"AWS_IAM"'),
    flip("aws_api_gateway_method", "authorization", '"NONE"', '"AWS_IAM"'),
    flip("aws_apigatewayv2_route", "authorization_type", '"NONE"', '"JWT"'),
    pair("aws_msk_cluster", 'encryption_info {\n encryption_in_transit {\n client_broker = "PLAINTEXT"\n }\n }', 'encryption_info {\n encryption_in_transit {\n client_broker = "TLS"\n }\n }'),
    flip("aws_sagemaker_notebook_instance", "direct_internet_access", '"Enabled"', '"Disabled"'),
    flip("aws_sagemaker_notebook_instance", "root_access", '"Enabled"', '"Disabled"'),
    flip("aws_ebs_encryption_by_default", "enabled", "false", "true"),
    flip("aws_redshift_cluster", "encrypted", "false", "true"),
    flip("aws_dax_cluster", "cluster_endpoint_encryption_type", '"NONE"', '"TLS"'),
    pair("aws_dax_cluster", "server_side_encryption {\n enabled = false\n }", "server_side_encryption {\n enabled = true\n }"),
    flip("aws_cloudtrail", "is_multi_region_trail", "false", "true"),
    flip("aws_cloudtrail", "enable_logging", "false", "true"),
    flip("aws_lb", "drop_invalid_header_fields", "false", "true"),
    pair("aws_ecs_task_definition", 'volume {\n efs_volume_configuration {\n transit_encryption = "DISABLED"\n }\n }', 'volume {\n efs_volume_configuration {\n transit_encryption = "ENABLED"\n }\n }'),
    pair("aws_ecs_task_definition", 'container_definitions = jsonencode([{ environment = [{ name = "DB_PASSWORD", value = "hunter2abc" }] }])',
         'container_definitions = jsonencode([{ environment = [{ name = "DB_HOST", value = "db.internal" }] }])'),
    pair("aws_ecs_task_definition", 'container_definitions = jsonencode([{ privileged = true }])', 'container_definitions = jsonencode([{ privileged = false }])'),
    pair("aws_lambda_function", 'environment {\n variables = {\n API_KEY = "abc123def456"\n }\n }', 'environment {\n variables = {\n API_KEY_NAME = var.key\n }\n }'),
    pair("aws_instance", 'user_data = "export DB_PASSWORD=hunter2abc"', 'user_data = "export DB_PASSWORD=$(cat /run/pw)"'),
    flip("aws_iam_user_login_profile", "password_reset_required", "false", "true"),
    pair("aws_ssm_parameter", 'name = "/app/db_password"\n type = "String"', 'name = "/app/db_password"\n type = "SecureString"'),
    flip("azurerm_storage_account", "https_traffic_only_enabled", "false", "true"),
    flip("azurerm_storage_account", "enable_https_traffic_only", "false", "true"),
    flip("azurerm_storage_account", "allow_blob_public_access", "true", "false"),
    flip("azurerm_storage_account", "allow_nested_items_to_be_public", "true", "false"),
    flip("azurerm_storage_account", "public_network_access_enabled", "true", "false"),
    pair("azurerm_linux_web_app", 'https_only = true\n site_config {\n ftps_state = "AllAllowed"\n }', 'https_only = true\n site_config {\n ftps_state = "FtpsOnly"\n }'),
    pair("azurerm_linux_web_app", 'https_only = true\n site_config {\n cors {\n allowed_origins = ["*"]\n }\n }', 'https_only = true\n site_config {\n cors {\n allowed_origins = ["https://a.io"]\n }\n }'),
    pair("azurerm_app_service", "https_only = true\n client_cert_enabled = false", "https_only = true\n client_cert_enabled = true"),
    pair("azurerm_virtual_machine", "os_profile_linux_config {\n disable_password_authentication = false\n }", "os_profile_linux_config {\n disable_password_authentication = true\n }"),
    flip("azurerm_postgresql_flexible_server", "public_network_access_enabled", "true", "false"),
    flip("azurerm_application_gateway", "enable_http2", "false", "true"),
    flip("azurerm_container_registry", "admin_enabled", "true", "false"),
    flip("azurerm_container_registry", "anonymous_pull_enabled", "true", "false"),
    flip("google_storage_bucket", "public_access_prevention", '"inherited"', '"enforced"'),
    pair("google_compute_instance", 'service_account {\n scopes = ["cloud-platform"]\n }', 'service_account {\n scopes = ["logging-write"]\n }'),
    pair("google_compute_instance", 'metadata = {\n block-project-ssh-keys = false\n }', 'metadata = {\n block-project-ssh-keys = true\n }'),
    pair("google_compute_project_metadata", 'metadata = {\n enable-oslogin = "FALSE"\n }', 'metadata = {\n enable-oslogin = "TRUE"\n }'),
    pair("google_dns_managed_zone", 'dnssec_config {\n default_key_specs {\n algorithm = "rsasha1"\n }\n }', 'dnssec_config {\n default_key_specs {\n algorithm = "rsasha256"\n }\n }'),
    pair("google_dns_managed_zone", 'dnssec_config {\n state = "off"\n }', 'dnssec_config {\n state = "on"\n }'),
    flip("google_compute_subnetwork", "private_ip_google_access", "false", "true"),
    flip("google_container_cluster", "enable_intranode_visibility", "false", "true"),
    flip("google_container_cluster", "enable_kubernetes_alpha", "true", "false"),
    pair("google_container_node_pool", "management {\n auto_upgrade = false\n }", "management {\n auto_upgrade = true\n }"),
    pair("google_container_node_pool", "management {\n auto_repair = false\n }", "management {\n auto_repair = true\n }"),
]

def nest(kind, path, bad, good):
    *outer, arg = path.split("/")
    def body(v):
        return "".join("%s {\n" % b for b in outer) + "%s = %s\n" % (arg, v) + "}\n" * len(outer)
    return pair(kind, body(bad), body(good))


MORE = [flip("aws_s3_bucket", "acl", '"authenticated-read"', '"private"'),
        nest("aws_elasticsearch_domain", "encrypt_at_rest/enabled", "false", "true"),
        nest("aws_opensearch_domain", "domain_endpoint_options/enforce_https", "false", "true"),
        nest("aws_msk_cluster", "encryption_info/encryption_in_transit/in_cluster", "false", "true"),
        nest("aws_api_gateway_method_settings", "settings/cache_data_encrypted", "false", "true"),
        nest("aws_kinesis_firehose_delivery_stream", "server_side_encryption/enabled", "false", "true"),
        flip("aws_neptune_cluster", "iam_database_authentication_enabled", "false", "true"),
        nest("aws_glue_data_catalog_encryption_settings", "data_catalog_encryption_settings/encryption_at_rest/catalog_encryption_mode", '"DISABLED"', '"SSE-KMS"'),
        nest("aws_glue_security_configuration", "encryption_configuration/s3_encryption/s3_encryption_mode", '"DISABLED"', '"SSE-KMS"'),
        flip("aws_db_instance", "ca_cert_identifier", '"rds-ca-2019"', '"rds-ca-rsa2048-g1"'),
        nest("aws_load_balancer_policy", "policy_attribute/name", '"Protocol-SSLv3"', '"Protocol-TLSv1.2"'),
        flip("aws_lambda_permission", "principal", '"*"', '"123456789012"'),
        flip("aws_lambda_permission", "action", '"lambda:*"', '"lambda:InvokeFunction"'),
        flip("aws_iam_access_key", "user", '"root"', '"deploy"'),
        nest("aws_db_security_group", "ingress/cidr", '"0.0.0.0/0"', '"10.0.0.0/24"'),
        flip("azurerm_mysql_server", "ssl_minimal_tls_version_enforced", '"TLS1_1"', '"TLS1_2"'),
        nest("google_compute_instance", "shielded_instance_config/enable_secure_boot", "false", "true"),
        nest("google_compute_instance", "shielded_instance_config/enable_vtpm", "false", "true"),
        flip("google_project_iam_member", "role", '"roles/iam.serviceAccountAdmin"', '"roles/viewer"'),
        pair("azurerm_redis_firewall_rule", 'start_ip = "0.0.0.0"\nend_ip = "255.255.255.255"', 'start_ip = "10.0.0.1"\nend_ip = "10.0.0.9"'),
        pair("azurerm_network_security_rule", *('direction = "Inbound"\naccess = "Allow"\nsource_address_prefix = "*"\ndestination_port_range = "%s"' % v for v in ("8, 20-30", "443, 80")))]
for _n, _bad, _good in (("external scripts enabled", "on", "off"), ("remote access", "on", "off"), ("skip_show_database", "off", "on")):
    MORE.append(pair("google_sql_database_instance", *('settings {\ndatabase_flags {\nname = "%s"\nvalue = "%s"\n}\n}' % (_n, v) for v in (_bad, _good))))
TERRAFORM += MORE



def keys(kind, text):
    return {k for k, _ in getattr(conf, kind)(text)}


def measure(verbose=False):
    """per language: bad cases told apart from their good twin (any tier, default tier), and good cases flagged"""
    out = {}
    cases = {"dockerfile": [("FROM a:1\n%s\nUSER app\n" % b, "FROM a:1\n%s\nUSER app\n" % g) for b, g in DOCKER], "terraform": TERRAFORM}
    for kind, pairs in cases.items():
        hit = main = false = 0
        for bad, good in pairs:
            b, g = keys(kind, bad), keys(kind, good)
            hit += bool(b - g)
            main += bool(b - g - conf.iac.EXTRA)
            false += bool(g - conf.iac.EXTRA)
            if verbose and not b - g:
                print("MISS", " ".join(bad.split())[:110])
            if verbose and g - conf.iac.EXTRA:
                print("good flagged", g - conf.iac.EXTRA, " ".join(good.split())[:110])
        out[kind] = (hit, main, false, len(pairs))
    return out


if __name__ == "__main__":
    result = measure("-v" in sys.argv)
    for kind, (hit, main, false, n) in result.items():
        print("%s: caught %d/%d (default tier %d), good cases flagged by default tier %d" % (kind, hit, n, main, false))
    if BIN.endswith("bin"):
        assert all(hit == n for hit, _, _, n in result.values()), result
