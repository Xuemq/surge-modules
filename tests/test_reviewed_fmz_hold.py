"""An excluded fmz source is an exact hold, never a general validation bypass."""
import hashlib
import unittest
from unittest.mock import patch

from surge_merge.auto_update import select_fmz_source


class ReviewedFmzHoldTests(unittest.TestCase):
    def test_only_the_exact_reviewed_pair_is_held(self):
        old, held = b"published", b"reviewed candidate"
        digests = (hashlib.sha256(old).hexdigest(), hashlib.sha256(held).hexdigest())
        with patch("surge_merge.auto_update._FMZ_REVIEWED_HOLD", digests):
            self.assertEqual(select_fmz_source(old, held), (old, True))
            self.assertEqual(select_fmz_source(old, held+b"\n"), (held+b"\n", False))
            self.assertEqual(select_fmz_source(old+b"\n", held), (held, False))
            self.assertEqual(select_fmz_source(old, old), (old, False))

    def test_second_hold_keeps_exact_baseline_and_candidate_binding(self):
        old, held = b"published", b"independently reviewed newer candidate"
        sha = lambda value: hashlib.sha256(value).hexdigest()
        with patch("surge_merge.auto_update._FMZ_DEC18_HOLD", (sha(old), sha(held))):
            self.assertEqual(select_fmz_source(old, held), (old, True))
            self.assertEqual(select_fmz_source(old, held + b"?"), (held + b"?", False))
            self.assertEqual(select_fmz_source(old + b"?", held), (held, False))
