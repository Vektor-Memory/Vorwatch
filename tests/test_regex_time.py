"""Scanned code is untrusted: a crafted line must not make a pattern backtrack for ever (CodeQL py/redos)."""
import re, time, unittest
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"


def pattern(name, start):
    line = next(x for x in (BIN / name).read_text(encoding="utf-8").splitlines() if start in x)
    literal = re.search(r'(r""".*?"""|r"(?:\\.|[^"\\])*")', line).group(1)
    return re.compile(eval(literal))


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
        rx = pattern("vorwatch-blockflow", "m = re.match(r\"\\s*(?:format!")
        for good in ('URI(string: "', 'NSURL(string: "', 'URL(string: "', 'to: "', 'format!("'):
            self.assertTrue(rx.match(good), good)
        for head, unit in (("to:", "URI(string:to:"), ("(", "URI(string:("), ("Uri(", "URI(string:URI(")):
            self.check(rx, "match", head + unit * 40)


if __name__ == "__main__":
    unittest.main()
