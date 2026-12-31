#!/usr/bin/env python3
"""Owner-run check of "vorwatch exposed" on a real server with a public address. Read-only: it changes nothing.

  on the server:       sudo python3 -I parity/exposed_live.py server  exposed-live.json
  on another machine:  python3 -I parity/exposed_live.py outside exposed-live.json YOUR_SERVER

"server" runs the check and notes what it says about every listening port (only listing commands are run; nothing is
contacted). "outside" opens one TCP connection to each of those ports on YOUR OWN server, from a machine outside it, and
writes beside each verdict whether the connection got through. No address or host name is written to the file.
"""
import datetime
import json
import os
import platform
import socket
import sys
from importlib.machinery import SourceFileLoader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load():
    sys.dont_write_bytecode = True
    return SourceFileLoader("hostaudit_live", os.path.join(ROOT, "bin", "vorwatch-hostaudit")).load_module()


def server(H):
    text = H.run("ss", "-tlnp")
    if not isinstance(text, str):
        raise SystemExit("the list of listening ports could not be read (ss, package iproute2)")
    wall, ports = H.Firewall(), {}
    for host, port, programs in H.sockets(text):
        proxied = any(n == "docker-proxy" for n, _ in programs)
        for family in H.families(host):
            got = wall.container(port, port, family) if proxied else wall.port(port, family)
            ports[(port, family)] = {"port": port, "family": family, "verdict": got, "docker": proxied}
    version = lambda *a: (lambda got: got.strip().split("\n")[0][:80] if isinstance(got, str) else None)(H.run(*a))
    finds, unread, count = H.exposed()
    addresses = H.re.findall(r"\sinet6? ([0-9a-fA-F.:]+)", H.run("ip", "-o", "addr", "show", "scope", "global") or "")
    return {"date": datetime.date.today().isoformat(), "kernel": platform.release(), "root": os.geteuid() == 0,
            "public_address": any(H.is_public(a) for a in addresses),
            "firewalls": {"ufw": "active" if wall.on else None, "firewalld": version("firewall-cmd", "--version") if wall.firewalld else None,
                          "nft": version("nft", "--version"), "iptables": version("iptables", "--version")},
            "findings": [{"severity": f[0], "service": f[1], "place": f[2], "from_public": f[3]} for f in finds],
            "not_checked": unread, "listening": count, "ports": [ports[k] for k in sorted(ports)]}


def connect(address, family, port):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        try:
            s.connect((address[0], port) + tuple(address[2:]))
        except ConnectionRefusedError:
            return "refused"
        except socket.timeout:
            return "no answer"
        except OSError:
            return "failed"
        return "connected"


def compare(verdict, got):
    if verdict == "unknown":
        return "not judged"
    if verdict == "blocked":
        return "WRONG: said blocked, but it connected" if got == "connected" else "agrees"
    return "agrees" if got == "connected" else "differs: said open (a firewall in front of the server, or a wrong verdict)"


def outside(record, name, reach=connect):
    tried = set()
    for family, number in (("4", socket.AF_INET), ("6", socket.AF_INET6)):
        try:
            address = socket.getaddrinfo(name, None, number, socket.SOCK_STREAM)[0][4]
        except (OSError, IndexError):
            continue
        for row in record["ports"]:
            if row["family"] == family:
                row["outside"] = reach(address, number, row["port"])
                row["result"] = compare(row["verdict"], row["outside"])
                tried.add(family)
    # every try failing says nothing about the firewall: a wrong name, or no route from this machine
    rows = [r for r in record["ports"] if "outside" in r]
    record["outside_date"] = datetime.date.today().isoformat()
    record["outside_reached"] = any(r["outside"] in ("connected", "refused") for r in rows)
    record["families_not_tried"] = sorted({r["family"] for r in record["ports"]} - tried)
    return record


def main(argv):
    if len(argv) == 2 and argv[0] == "server":
        record = server(load())
    elif len(argv) == 3 and argv[0] == "outside":
        with open(argv[1], encoding="utf-8") as f:
            record = outside(json.load(f), argv[2])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "w", encoding="utf-8") as f:
        json.dump(record, f, indent=1)
    for row in record["ports"]:
        print("port %-5d IPv%s  %-8s %s" % (row["port"], row["family"], row["verdict"], row.get("result", "")))
    if argv[0] == "server" and not record["public_address"]:
        print("this server has no public IPv4 or IPv6 address of its own: it does not count as a run on a public server")
    if argv[0] == "outside" and not record["outside_reached"]:
        print("no port answered at all: check the name, and that this machine can reach the server; this run proves nothing")
    print("written to " + argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
