#!/usr/bin/env python3
"""vorwatch-webprobe: an answer that trickles is cut and reported; HSTS max-age with leading zeros. Loopback only."""
import importlib.machinery, importlib.util, os, socket, sys, threading, time, unittest
sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
l = importlib.machinery.SourceFileLoader("wp", os.path.join(ROOT, "bin", "vorwatch-webprobe"))
wp = importlib.util.module_from_spec(importlib.util.spec_from_loader("wp", l)); l.exec_module(wp)


class Run:
    def __init__(self):
        self.finds, self.errs = [], []

    def find(self, *a):
        self.finds.append(a)

    def err(self, *a):
        self.errs.append(a)


class Slow(unittest.TestCase):
    def test_trickle(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
        def serve():
            c, _ = s.accept(); c.recv(4096); c.sendall(b"HTTP/1.1 200 OK\r\n")
            try:
                for _ in range(40):
                    c.sendall(b"X"); time.sleep(0.5)
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        run, start = Run(), time.monotonic()
        wp.probe(run, "http://127.0.0.1:%d/" % s.getsockname()[1], timeout=1)
        self.assertLess(time.monotonic() - start, 10)
        self.assertTrue(run.errs and not run.finds, (run.errs, run.finds))

    def test_hsts_zeros(self):
        found = [w for _, w, _, _ in wp.judge([("Strict-Transport-Security", "max-age=000000000000031536000")], True)]
        self.assertFalse([w for w in found if "Strict" in w])


if __name__ == "__main__":
    unittest.main()
