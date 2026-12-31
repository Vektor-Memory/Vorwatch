"""Scanned code is untrusted: a crafted line must not make a pattern backtrack for ever (CodeQL py/redos)."""
import re, time, unittest
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"


def pattern(name, start):
    lines = (BIN / name).read_text(encoding="utf-8").splitlines()
    at = next(i for i, x in enumerate(lines) if start in x)
    text = lines[at] + ("\n" + lines[at + 1] if lines[at + 1].lstrip().startswith('r"') else "")
    literals = re.findall(r'r""".*?"""|r"(?:\\.|[^"\\])*"', text)
    return re.compile("".join(eval(x) for x in literals))


class RegexTime(unittest.TestCase):
    def check(self, rx, how, text):
        t = time.time()
        getattr(rx, how)(text)
        self.assertLess(time.time() - t, 2)

    def test_compact(self):
        rx = pattern("vorwatch-phpflow", "compact\\(\\s*")
        self.assertTrue(rx.fullmatch("compact('a', 'b',)"))
        self.check(rx, "fullmatch", 'compact("0"' + '\t"0"' * 60)

    def test_literals(self):
        rx = pattern("vorwatch-ktflow", "_LITERALS = ")
        self.assertTrue(rx.fullmatch('setOf("a", 12)'))
        self.check(rx, "match", "setOf(" + "0" * 60)

    def test_fixed_start(self):
        rx = pattern("vorwatch-blockflow", "OPENER = re.compile(")

        def end(text):
            at = 0
            while True:
                m = rx.match(text, at)
                if not m:
                    return at
                at = m.end()

        for good in ('URI(string: "', 'NSURL(string: "', 'URL(string: "', 'to: "', 'format!("', 'String.format("',
                     'URI.create("', 'String(format: "', '(URL(string: "'):
            self.assertEqual(good[end(good):], '"', good)
        t = time.time()
        for head, unit in (("to:", "URI(string:to:"), ("(", "URI(string:("), ("Uri(", "URI(string:URI(")):
            end(head + unit * 2000)
        self.assertLess(time.time() - t, 2)


if __name__ == "__main__":
    unittest.main()
