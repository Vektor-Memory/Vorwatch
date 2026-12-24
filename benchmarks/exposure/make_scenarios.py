#!/usr/bin/env python3
"""Writes the scenario files. Truth was set from what each described server really does, before any run.

Truth: exposed = someone outside the machine can reach it; local = it runs but cannot be reached from outside;
dormant = nothing runs or serves it. Every item is a folder that holds one finding of the same severity.
"""
import json
import os

E, L, D = "exposed", "local", "dormant"
ALL = "0.0.0.0"
LO = "127.0.0.1"


def node(pid, folder, port=None, addr=ALL, script="server.js"):
    return {"pid": pid, "argv": ["/usr/bin/node", "{root}%s/%s" % (folder, script)], "cwd": folder,
            "listen": [[addr, port]] if port else []}


def proxy(port, name="app.example.test", host="127.0.0.1"):
    return "server { listen 443 ssl; server_name %s; location / { proxy_pass http://%s:%d; } }\n" % (name, host, port)


def site(folder, extra="", name="www.example.test"):
    return "server { listen 80; server_name %s; root %s; %s}\n" % (name, folder, extra)


def unit(folder, cmd, enabled=True):
    return {"enabled": enabled, "text": "[Service]\nWorkingDirectory=%s\nExecStart=%s\n" % (folder, cmd)}


def item(folder, truth, why):
    return {"folder": folder, "truth": truth, "why": why}


SCENARIOS = {
    "tune": [
        {"id": "t1-proxied-api", "nginx": proxy(3000),
         "procs": [node(100, "/srv/api", 3000, LO), node(101, "/srv/metrics", 9100, LO)],
         "items": [item("/srv/api", E, "nginx forwards public HTTPS to it"),
                   item("/srv/metrics", L, "loopback only, not proxied"),
                   item("/srv/old-api", D, "no process, unit or web server entry")]},
        {"id": "t2-static-and-worker", "nginx": site("/var/www/shop"),
         "cron": ["0 3 * * * root cd /opt/nightly && /usr/bin/python3 run.py"],
         "items": [item("/var/www/shop", E, "served web folder"),
                   item("/opt/nightly", L, "runs from cron, takes no connections"),
                   item("/opt/scratch", D, "leftover")]},
        {"id": "t3-direct-port", "procs": [node(200, "/srv/chat", 8080), node(201, "/srv/queue")],
         "items": [item("/srv/chat", E, "listens on all interfaces"),
                   item("/srv/queue", L, "running, no port"),
                   item("/srv/chat-v1", D, "old copy beside it")]},
        {"id": "t4-units", "units": {"web.service": unit("/srv/web", "/usr/bin/node {w}/app.js"),
                                     "report.service": unit("/srv/report", "/usr/bin/python3 report.py"),
                                     "legacy.service": unit("/srv/legacy", "/usr/bin/python3 legacy.py", False)},
         "nginx": proxy(5000), "procs": [node(300, "/srv/web", 5000, LO, "app.js")],
         "items": [item("/srv/web", E, "proxied by nginx"),
                   item("/srv/report", L, "enabled service, no listener"),
                   item("/srv/legacy", D, "unit is disabled and not running")]},
        {"id": "t5-container", "docker": [{"ip": ALL, "port": 8443, "source": "/srv/gitea"},
                                          {"ip": LO, "port": 6379, "source": "/srv/cache"}],
         "items": [item("/srv/gitea", E, "container port published on all interfaces"),
                   item("/srv/cache", L, "published on loopback only"),
                   item("/srv/removed-stack", D, "no container uses it")]},
        {"id": "t6-pm2", "nginx": proxy(4000),
         "pm2": [{"cwd": "/srv/store", "status": "online"}, {"cwd": "/srv/beta", "status": "stopped"},
                 {"cwd": "/srv/mailer", "status": "online"}],
         "procs": [node(400, "/srv/store", 4000, LO), node(401, "/srv/mailer")],
         "items": [item("/srv/store", E, "proxied"), item("/srv/mailer", L, "no port"),
                   item("/srv/beta", D, "stopped in PM2, no process")]},
    ],
    "check": [
        {"id": "c1-upstream", "nginx": "upstream be { server 127.0.0.1:7001; }\n" +
            "server { listen 80; server_name a.example.test; location / { proxy_pass http://be; } }\n",
         "procs": [node(100, "/srv/gateway", 7001, LO), node(101, "/srv/admin-cli", 7002, LO)],
         "items": [item("/srv/gateway", E, "reached through the upstream block"),
                   item("/srv/admin-cli", L, "loopback only"), item("/srv/gateway.bak", D, "copy outside any web folder")]},
        {"id": "c2-apache", "apache": "<VirtualHost *:80>\n ServerName x.example.test\n ProxyPass / http://127.0.0.1:8000/\n</VirtualHost>\n",
         "procs": [node(100, "/srv/portal", 8000, LO), node(101, "/srv/indexer")],
         "items": [item("/srv/portal", E, "Apache forwards to it"), item("/srv/indexer", L, "no port"),
                   item("/srv/portal-2023", D, "old release")]},
        {"id": "c3-backup-in-webroot", "nginx": site("/var/www/html"),
         "cron": ["*/5 * * * * root cd /opt/sync && ./sync.sh"],
         "items": [item("/var/www/html/backup-old", E, "forgotten folder inside the web root is still served"),
                   item("/opt/sync", L, "cron job"), item("/var/backups/html-old", D, "same files outside the web root")]},
        {"id": "c4-caddy", "procs": [{"pid": 90, "argv": ["/usr/bin/caddy", "run"], "cwd": "/etc/caddy", "listen": [[ALL, 443]]},
                                     node(100, "/srv/blog", 2368, LO), node(101, "/srv/jobs")],
         "items": [item("/srv/blog", E, "Caddy forwards to it"), item("/srv/jobs", L, "no port"),
                   item("/srv/blog-old", D, "old copy")]},
    ],
    "final": [
        {"id": "f1-unix-socket", "nginx": "server { listen 443 ssl; server_name d.example.test; location / { proxy_pass http://unix:/run/django.sock; } }\n",
         "procs": [{"pid": 100, "argv": ["/usr/bin/gunicorn", "site.wsgi", "-b", "unix:/run/django.sock"], "cwd": "/srv/django", "listen": []},
                   node(101, "/srv/thumbs")],
         "items": [item("/srv/django", E, "nginx forwards to its unix socket"), item("/srv/thumbs", L, "no port"),
                   item("/srv/django-old", D, "old checkout")]},
        {"id": "f2-firewalled", "nginx": proxy(3100),
         "ufw": "Status: active\nDefault: deny (incoming)\n22/tcp ALLOW\n443/tcp ALLOW\n",
         "procs": [node(100, "/srv/site", 3100, LO), node(101, "/srv/debug-tool", 9229)],
         "items": [item("/srv/site", E, "proxied on 443"),
                   item("/srv/debug-tool", L, "binds all interfaces but the firewall blocks its port"),
                   item("/srv/prototype", D, "never started")]},
        {"id": "f3-denied-and-disabled", "nginx": site("/var/www/main", "location /internal/ { deny all; } "),
         "files": {"/etc/nginx/sites-available/staging": site("/var/www/staging", "", "s.example.test")},
         "cron": ["@daily root cd /var/www/main/internal && /usr/bin/python3 purge.py"],
         "items": [item("/var/www/main", E, "public site"),
                   item("/var/www/main/internal", L, "used by cron; nginx denies all web requests to it"),
                   item("/var/www/staging", D, "under /var/www but no enabled site serves it and nothing runs it"),
                   item("/srv/unused", D, "nothing")]},
        {"id": "f4-image-and-tunnel", "docker": [{"ip": ALL, "port": 8081, "source": None,
                                                 "project": "/srv/compose-app"}],
         "procs": [{"pid": 90, "argv": ["/usr/bin/cloudflared", "tunnel", "run"], "cwd": "/etc/cloudflared", "listen": []},
                   node(100, "/srv/public-app", 3300, LO), node(101, "/srv/private-tool", 3301, LO)],
         "files": {"/etc/cloudflared/config.yml": "ingress:\n - hostname: p.example.test\n   service: http://127.0.0.1:3300\n - service: http_status:404\n"},
         "items": [item("/srv/compose-app", E, "its image is published on all interfaces; only the compose folder is on disk"),
                   item("/srv/public-app", E, "the tunnel routes to port 3300"),
                   item("/srv/private-tool", L, "the tunnel does not route to it"),
                   item("/srv/archived", D, "nothing")]},
    ],
}

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    for split, rows in SCENARIOS.items():
        with open(os.path.join(here, split + ".json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(rows, f, indent=1)
            f.write("\n")
