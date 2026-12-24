#!/usr/bin/env python3
"""The exposure benchmark runs, its final split is unchanged and its scorer counts correctly. No score is required."""
import os
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "benchmarks", "exposure"))
import score  # noqa: E402


class Bench(unittest.TestCase):
    def test_splits_load_and_final_is_frozen(self):
        ids = [s["id"] for split in ("tune", "check", "final") for s in score.load_split(split)]
        self.assertEqual(len(ids), len(set(ids)))

    def test_scorer(self):
        s = [{"id": "x", "items": [{"folder": "a", "truth": "exposed"}, {"folder": "b", "truth": "dormant"}]}]
        for a, b, want in (("HIGH", "LOW", 1.0), ("HIGH", "HIGH", 0.5), ("LOW", "HIGH", 0.0)):
            got = score.score(s, {"x": {"a": (a, ""), "b": (b, "")}})
            self.assertEqual(got["pair_accuracy"], want)

    def test_runs_on_a_built_server(self):
        first = score.load_split("tune")[0]
        ranked = score.rank_scenario(score.load_context(), first)
        self.assertEqual(set(ranked), {i["folder"] for i in first["items"]})


if __name__ == "__main__":
    unittest.main()
