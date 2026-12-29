#!/usr/bin/env python3
"""A long DNS answer is still read when the server cuts it off and takes no TCP connection."""
import importlib.machinery
import importlib.util
import os
import socket
import struct
import threading
import unittest

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "vorwatch-dnsq")
loader = importlib.machinery.SourceFileLoader("dnsq", PATH)
dnsq = importlib.util.module_from_spec(importlib.util.spec_from_loader("dnsq", loader))
loader.exec_module(dnsq)


def server(limit):
    """UDP only: cuts the answer off unless the question allows `limit` bytes"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                q, who = s.recvfrom(4096)
            except OSError:
                return
            size = struct.unpack(">H", q[-8:-6])[0]
            question = q[12:-11]
            head = q[:2] + struct.pack(">HHHHH", 0x8180 if size >= limit else 0x8380, 1, int(size >= limit), 0, 0)
            record = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, 6) + b"\x05hello"
            s.sendto(head + question + (record if size >= limit else b""), who)

    threading.Thread(target=serve, daemon=True).start()
    return s


class NoTcp(unittest.TestCase):
    def test_larger_datagram_is_used(self):
        s = server(4096)
        self.addCleanup(s.close)
        self.assertEqual(len(dnsq.ask(s.getsockname(), "example.com", "TXT").records), 1)


if __name__ == "__main__":
    unittest.main()
