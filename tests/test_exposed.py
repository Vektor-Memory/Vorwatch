#!/usr/bin/env python3
"""databases and admin panels the internet can reach, each beside a safe twin. Made-up command output only: no socket is
opened and no command is run."""
import os
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

sys.dont_write_bytecode = True
H = SourceFileLoader("ha_x", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch-hostaudit")).load_module()
PUBLIC = "2: eth0    inet 8.8.4.4/24 scope global eth0\n"
PRIVATE = "2: eth0    inet 10.0.0.5/24 scope global eth0\n2: eth0    inet6 2a01:4f8::5/64 scope global\n"
UFW = """Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
%s
"""


def row(address, name="", pid=5):
    return 'LISTEN 0 128 %s 0.0.0.0:* %s\n' % (address, 'users:(("%s",pid=%d,fd=6))' % (name, pid) if name else "")


class Exposed(unittest.TestCase):
    def setUp(self):
        self.saved = {n: getattr(H, n) for n in ("run", "command_of", "web_panels", "docker_tls")}
        self.addCleanup(lambda: [setattr(H, k, v) for k, v in self.saved.items()])
        if not hasattr(os, "geteuid"):
            os.geteuid = lambda: 0
            self.addCleanup(delattr, os, "geteuid")

    def look(self, ss, addr=PUBLIC, ufw=None, ipt="-P INPUT ACCEPT\n", ip6=None, nft="", docker=None, commands=None, panels=None, tls=False):
        def fake(*args):
            if args[0] == "docker":
                return docker if docker is None else "c1\n" if args[1] == "ps" else docker
            return {"ss": ss, "ip": addr, "ufw": ufw, "iptables": ipt, "ip6tables": ipt if ip6 is None else ip6, "nft": nft}[args[0]]
        H.run, H.command_of = fake, lambda pid: (commands or {}).get(int(pid), "")
        H.web_panels, H.docker_tls = lambda root, **k: panels or {}, lambda programs: tls
        self.finds, self.unread, _ = H.exposed()
        return [(f[1], f[3]) for f in self.finds]

    def test_each_service_and_its_loopback_twin(self):
        java = {5: "java -jar /usr/share/java/jenkins.war", 6: "java org.elasticsearch.bootstrap.Elasticsearch"}
        for name, port, pid, service in (("postgres", 5432, 1, "PostgreSQL"), ("mysqld", 3306, 1, "MySQL or MariaDB"), ("mariadbd", 3307, 1, "MySQL or MariaDB"),
                                         ("redis-server", 6379, 1, "Redis"), ("mongod", 27017, 1, "MongoDB"), ("java", 9200, 6, "Elasticsearch or OpenSearch"),
                                         ("java", 8080, 5, "Jenkins"), ("grafana", 3000, 1, "Grafana"), ("dockerd", 2375, 1, "Docker API"), ("", 6379, 1, "Redis")):
            for host in ("0.0.0.0", "*", "[::]", "8.8.4.4"):
                self.assertEqual(self.look(row("%s:%d" % (host, port), name, pid), commands=java), [(service, True)], (name, host))
            for host in ("127.0.0.1", "[::1]", "127.0.0.53%lo", "[::ffff:127.0.0.1]"):
                self.assertEqual(self.look(row("%s:%d" % (host, port), name, pid), commands=java), [], (name, host))

    def test_other_programs_are_not_named(self):
        for name, port in (("nginx", 443), ("sshd", 22), ("node", 3000), ("java", 8080), ("python3", 5432), ("dockerd", 2377), ("dockerd", 7946)):
            self.assertEqual(self.look(row("0.0.0.0:%d" % port, name)), [], name)

    def test_docker_api_with_client_certificates_is_quiet(self):
        self.assertEqual(self.look(row("*:2376", "dockerd"), tls=True), [])
        self.assertEqual(self.look(row("*:2376", "dockerd"), tls=None), [])
        self.assertEqual(self.look(row("*:2376", "dockerd"), tls=False), [("Docker API", True)])

    def test_no_public_address_is_said_and_is_no_alert(self):
        self.assertEqual(self.look(row("0.0.0.0:6379", "redis-server"), addr=PRIVATE), [("Redis", False)])
        self.assertEqual(self.finds[0][0], "MEDIUM")
        self.assertIn("no public IPv4 address", self.finds[0][4])

    def test_ufw(self):
        redis = row("*:6379", "redis-server")
        for rule, seen in (("", 0), ("6379/tcp   ALLOW IN    Anywhere", 1), ("6379   ALLOW IN    10.0.0.0/8", 0), ("6379/udp   ALLOW IN    Anywhere", 0),
                           ("6000:7000/tcp   ALLOW IN    Anywhere", 1), ("6379/tcp   LIMIT IN    Anywhere", 1), ("6379/tcp   ALLOW OUT    Anywhere", 0),
                           ("6379/tcp   DENY IN    Anywhere\n6379/tcp   ALLOW IN    Anywhere", 0), ("6379/tcp on tailscale0   ALLOW IN    Anywhere", 0),
                           ("Anywhere   ALLOW IN    192.168.1.0/24", 0), ("6379/tcp   ALLOW IN    Anywhere    # cache", 1)):
            self.assertEqual(len(self.look(redis, ufw=UFW % rule)), seen, rule)
        self.look(redis, ufw=False)
        self.assertEqual((self.finds, len(self.unread)), ([], 1))     # it could not be read: said, not guessed

    def test_iptables(self):
        redis = row("0.0.0.0:6379", "redis-server")
        a = "-A INPUT "
        for rules, seen, unread in (
                ("-P INPUT DROP\n" + a + "-p tcp -m tcp --dport 22 -j ACCEPT\n", 0, 0),
                ("-P INPUT DROP\n" + a + "-i lo -j ACCEPT\n" + a + "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n", 0, 0),
                ("-P INPUT DROP\n" + a + "-p tcp -m multiport --dports 80,6379 -j ACCEPT\n", 1, 0),
                ("-P INPUT DROP\n" + a + "-s 10.0.0.0/8 -p tcp --dport 6379 -j ACCEPT\n", 0, 0),
                ("-P INPUT ACCEPT\n" + a + "! -s 10.0.0.0/8 -p tcp --dport 6379 -j DROP\n", 0, 0),
                ("-P INPUT ACCEPT\n" + a + "-s 9.9.9.9/32 -j DROP\n", 1, 0),
                ("-P INPUT ACCEPT\n" + a + "-m set --match-set blocklist src -j DROP\n", 1, 0),
                ("-P INPUT ACCEPT\n" + a + "-j mine\n-A mine -p tcp -m tcp --dport 6379 -m comment --comment \"no redis\" -j REJECT --reject-with icmp-port-unreachable\n", 0, 0),
                ("-P INPUT ACCEPT\n" + a + "-p tcp -j f2b-sshd\n-A f2b-sshd -s 1.2.3.4/32 -j REJECT\n-A f2b-sshd -j RETURN\n", 1, 0),
                ("-P INPUT DROP\n" + a + "-m geoip --source-country DE -p tcp --dport 6379 -j ACCEPT\n", 0, 1)):
            self.assertEqual((len(self.look(redis, ipt=rules)), len(self.unread)), (seen, unread), rules)
        self.look(redis, ipt=False)
        self.assertEqual((self.finds, len(self.unread)), ([], 1))

    def test_ipv6_rules_count_only_with_an_ipv6_address(self):
        closed = "-P INPUT DROP\n"
        both = PUBLIC + "2: eth0    inet6 2a01:4f8::5/64 scope global\n"
        self.assertEqual(self.look(row("*:6379", "redis-server"), ipt=closed, ip6="-P INPUT ACCEPT\n"), [])
        self.assertEqual(self.look(row("*:6379", "redis-server"), ipt=closed, ip6="-P INPUT ACCEPT\n", addr=both), [("Redis", True)])

    def test_nftables_that_hold_traffic_back_are_not_guessed(self):
        table = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy %s;\n\t\ttcp dport 22 accept\n\t}\n}\n"
        self.assertEqual(self.look(row("0.0.0.0:6379", "redis-server"), ipt=None, nft=table % "drop"), [])
        self.assertEqual(len(self.unread), 1)
        self.assertEqual(self.look(row("0.0.0.0:6379", "redis-server"), ipt=None, nft=table % "accept"), [("Redis", True)])

    def test_docker_goes_around_ufw(self):
        def box(image, ports):
            return "/box\x1f%s\x1f%s\n" % (image, ports)
        proxy = row("0.0.0.0:6379", "docker-proxy")
        for image, ports, want in (("redis:7", "0.0.0.0:6379->6379/tcp", "Redis"), ("bitnami/postgresql@sha256:ab", "0.0.0.0:15432->5432/tcp", "PostgreSQL"),
                                   ("registry.local:5000/x/phpmyadmin:5", "0.0.0.0:8081->80/tcp :::8081->80/tcp", "phpMyAdmin"), ("adminer", "0.0.0.0:8080->8080/tcp", "Adminer"),
                                   ("grafana/grafana-oss:12", "0.0.0.0:3000->3000/tcp", "Grafana"), ("jenkins/jenkins:lts", "0.0.0.0:8080->8080/tcp", "Jenkins"),
                                   ("mycorp/cache", "0.0.0.0:7000->6379/tcp", "Redis")):
            self.assertEqual(self.look(proxy, ufw=UFW % "", docker=box(image, ports)), [(want, True)], image)
        for image, ports in (("redis", "127.0.0.1:6379->6379/tcp"), ("redis", ""), ("jenkins/jenkins", "0.0.0.0:50000->50000/tcp"),
                             ("oliver006/redis_exporter", "0.0.0.0:9121->9121/tcp"), ("nginx", "0.0.0.0:80->80/tcp"), ("docker:dind", "0.0.0.0:2376->2376/tcp")):
            self.assertEqual(self.look(proxy, docker=box(image, ports)), [], (image, ports))
        closed = "-P INPUT ACCEPT\n-A FORWARD -j DOCKER-USER\n-A DOCKER-USER -i eth0 -m conntrack --ctstate NEW -j DROP\n"
        self.assertEqual(self.look(proxy, ipt=closed, docker=box("redis", "0.0.0.0:6379->6379/tcp")), [])
        self.assertEqual(self.look(proxy, ipt="-P INPUT DROP\n-A DOCKER-USER -j RETURN\n", docker=box("redis", "0.0.0.0:6379->6379/tcp")), [("Redis", True)])

    def test_panel_files_behind_a_web_server(self):
        web = row("0.0.0.0:80", "nginx") + row("0.0.0.0:443", "nginx")
        self.assertEqual(self.look(web, panels={"phpMyAdmin": "/var/www/html/pma"}), [("phpMyAdmin", True)])     # once, not for each port
        self.assertEqual(self.look(row("127.0.0.1:80", "nginx"), panels={"phpMyAdmin": "/var/www/html/pma"}), [])

    def test_where_panel_files_are_found(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        def write(rel, text="x"):
            path = os.path.join(tmp.name, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        find = self.saved["web_panels"]
        write("var/www/html/index.php")
        write("var/www/html/notes/adminer.md")
        self.assertEqual(find(tmp.name), {})
        write("var/www/html/adminer-5.1.0.php")
        write("var/www/html/phpmyadmin/index.php")
        self.assertEqual(find(tmp.name), {"Adminer": "/var/www/html/adminer-5.1.0.php", "phpMyAdmin": "/var/www/html/phpmyadmin"})
        write("etc/nginx/sites-enabled/a", "location ^~ /phpmyadmin { allow 10.0.0.0/8; deny all; }\nlocation = /adminer-5.1.0.php { deny all; }")
        self.assertEqual(find(tmp.name), {})
        block = "Alias /phpmyadmin /usr/share/phpmyadmin\n<Directory /usr/share/phpmyadmin>\n  %s\n</Directory>\n<Directory /usr/share/phpmyadmin/setup>\n  Require valid-user\n</Directory>\n"
        write("etc/apache2/conf-enabled/phpmyadmin.conf", block % "DirectoryIndex index.php")
        self.assertEqual(find(tmp.name), {"phpMyAdmin": "/etc/apache2/conf-enabled/phpmyadmin.conf"})
        write("etc/apache2/conf-enabled/phpmyadmin.conf", block % "Require ip 10.0.0.0/8")
        self.assertEqual(find(tmp.name), {})

    @unittest.skipIf(os.name == "nt", "runs shell functions")
    def test_check_tells_a_port_once_and_only_by_name(self):
        script = r'''V=$1; DIR=$2; LOG=$DIR/log; : > "$LOG"; SYS_ROOT=""; EXPOSURE_CHECKS=true
fn() { sed -n "/^$1() *{/,/^}/p" "$V"; }
for f in _tell_new check_exposed _exposure_filter check_exposure compare_state; do eval "$(fn $f)"; done
alert() { echo "$1" >> "$LOG"; }; _save_state() { printf '%s\n' "$2" > "$1"; }
_helper_bin() { echo helper; }; _firewall_findings() { echo none; }
python3() { printf 'OK\tself-test\nALERT\tRedis:port 6379\tRedis (port 6379) can be reached\n'; }
ss() { printf 'LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:7000 0.0.0.0:*\n'; }
sudo() { return 1; }; ufw() { return 1; }; command() { [ "$2" != ufw ]; }
: > "$DIR/exposure-state.txt"
for i in 1 2; do check_exposed; check_exposure; done; cat "$LOG"; EXPOSURE_CHECKS=false; check_exposed
'''
        with tempfile.TemporaryDirectory() as t:
            vorwatch = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "vorwatch")
            out = subprocess.run(["bash", "-c", script, "t", vorwatch, t], stdout=subprocess.PIPE, text=True).stdout.splitlines()
        self.assertEqual(out, ["EXPOSURE-WATCH: Redis (port 6379) can be reached",
                               "EXPOSURE-WATCH: Port 7000 listens on every network card and the firewall is not active"])

    def test_ports_not_readable_is_said(self):
        self.look(None)
        self.assertEqual(len(self.unread), 1)


if __name__ == "__main__":
    unittest.main()
