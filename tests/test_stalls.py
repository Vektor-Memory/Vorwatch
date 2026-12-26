#!/usr/bin/env python3
"""trickled answers meet a deadline, and hostile text does not stall a scan. Loopback only."""
import hashlib, importlib.machinery, importlib.util, io, json, os, socket, sys, tarfile, tempfile, threading, time, unittest
from unittest import mock
sys.dont_write_bytecode = True
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), os.path.join(BIN, name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


class Run:
    def __init__(self):
        self.errs, self.finds, self.searched = [], [], {}

    def err(self, *a):
        self.errs.append(a)

    def find(self, *a):
        self.finds.append(a)

    def late(self, *a):
        return False

    def take(self, n):
        return True

    def over(self):
        return True

    def note(self, text):
        self.errs.append((text,))

    def search(self, name, text, extra):
        self.searched[name] = text


class Stalls(unittest.TestCase):
    def test_trickled_active_answer_is_cut(self):
        probe = load("vorwatch-webprobe")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        self.addCleanup(s.close)

        def serve():
            c, _ = s.accept()
            c.recv(4096)
            try:
                c.sendall(b"HTTP/1.1 200 OK\r\n")
                for _ in range(60):
                    c.sendall(b"X")
                    time.sleep(0.5)
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        run, start = Run(), time.monotonic()
        probe.active(run, "http://127.0.0.1:%d/" % s.getsockname()[1], timeout=1)
        self.assertLess(time.monotonic() - start, 10)
        self.assertIn("too long", str(run.errs))

    def test_server_header_is_quick(self):
        probe = load("vorwatch-webprobe")
        start = time.monotonic()
        list(probe.judge([("Server", "1" * 200000)], False))
        self.assertLess(time.monotonic() - start, 10)
        self.assertIn("version", str(list(probe.judge([("Server", "nginx/1.24.0")], False))))

    def test_trickled_layer_meets_the_deadline(self):
        pull = load("vorwatch-pull")

        class Slow(io.BytesIO):
            def read1(self, n=-1):
                return self.read(1)

        data = b"abc"
        reg = pull.Registry.__new__(pull.Registry)
        reg.get = lambda *a: Slow(data)
        desc = {"digest": "sha256:" + hashlib.sha256(data).hexdigest(), "size": len(data)}
        with mock.patch.object(pull.time, "monotonic", side_effect=[0, 1, 10000]):
            with self.assertRaisesRegex(pull.PullError, "too slowly"):
                reg.blob(desc, io.BytesIO(), 100)

    def test_licence_line_is_quick(self):
        scan = load("vorwatch-imagescan")
        start = time.monotonic()
        with tempfile.TemporaryDirectory() as d:
            scan.parse("usr/share/doc/x/copyright", b"License: a" + b" " * 100000 + b"b\n", [], d)
        self.assertLess(time.monotonic() - start, 10)

    def test_image_settings_are_still_searched(self):
        deep, run = load("vorwatch-deepsecrets"), Run()
        files = {"manifest.json": json.dumps([{"Config": "c.json", "Layers": ["l.tar"]}]),
                 "c.json": json.dumps({"config": {"Env": ["COLOUR=blue"]}}), "l.tar": ""}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "i.tar")
            with tarfile.open(path, "w") as tar:
                for name, text in files.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(text)
                    tar.addfile(info, io.BytesIO(text.encode()))
            deep.image(path, run)
        self.assertEqual(run.searched.get(".env"), "COLOUR=blue")


if __name__ == "__main__":
    unittest.main()
