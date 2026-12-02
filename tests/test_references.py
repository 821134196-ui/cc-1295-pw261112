"""Tests for reference resolution and release-range computation."""

import unittest

from _helpers import BS, manifest, safety_manifest  # type: ignore
from retire.errors import ManifestError
from retire.references import Interval, analyze_request, coalesce


class TestReferenceAnalysis(unittest.TestCase):
    def test_safety_scenario_classification(self):
        a = analyze_request(safety_manifest(), 8)
        self.assertEqual([[i.start_lbn, i.end_lbn] for i in a.intervals],
                         [[1, 2], [6, 8]])
        self.assertEqual(a.eligible_lbns, [1, 6, 7])
        self.assertEqual(a.pinned_lbns, [0, 2, 3, 4, 5])
        # Block 5 is pinned by the snapshot holder coming from the shared table.
        self.assertTrue(any("active snapshot s1" in r for r in a.blocks[5].pin_reasons))

    def test_deadline_gate_is_enforced(self):
        m = manifest(
            nb=3,
            files=[
                {"path": "/old", "state": "deleted",
                 "deleted_at": "2026-10-01T00:00:00Z",
                 "extents": [{"start": 0, "length": 1}]},
                {"path": "/new", "state": "deleted",
                 "deleted_at": "2026-11-25T00:00:00Z",
                 "extents": [{"start": 1, "length": 1}]},
                {"path": "/nodate", "state": "deleted",
                 "extents": [{"start": 2, "length": 1}]},
            ],
            deadline="2026-11-20T00:00:00Z",
        )
        a = analyze_request(m, 3)
        self.assertEqual(a.eligible_lbns, [0])
        self.assertIn(1, a.pinned_lbns)
        self.assertIn(2, a.pinned_lbns)  # missing deleted_at -> fail closed
        self.assertTrue(any("after deletion_deadline" in r
                            for r in a.blocks[1].pin_reasons))

    def test_no_deadline_means_all_deletions_mature(self):
        m = manifest(
            nb=1, deadline=None,
            files=[{"path": "/x", "state": "deleted",
                    "deleted_at": "2030-01-01T00:00:00Z",
                    "extents": [{"start": 0, "length": 1}]}],
        )
        a = analyze_request(m, 1)
        self.assertEqual(a.eligible_lbns, [0])

    def test_shared_block_all_matured_deleted_is_releasable_once(self):
        m = manifest(
            nb=2,
            files=[
                {"path": "/a", "state": "deleted", "deleted_at": "2026-09-01T00:00:00Z",
                 "extents": [{"start": 0, "length": 1}]},
                {"path": "/b", "state": "deleted", "deleted_at": "2026-09-02T00:00:00Z",
                 "extents": []},
            ],
            shared=[{"block": 0, "holders": ["file:/a", "file:/b"], "refcount": 2}],
        )
        a = analyze_request(m, 2)
        self.assertEqual(a.eligible_lbns, [0, 1])  # block 1 unreferenced free
        self.assertEqual([[i.start_lbn, i.end_lbn] for i in a.intervals], [[0, 2]])

    def test_shared_block_with_live_holder_pinned(self):
        m = manifest(
            nb=1,
            files=[
                {"path": "/live", "state": "live", "extents": []},
                {"path": "/dead", "state": "deleted",
                 "deleted_at": "2026-09-01T00:00:00Z", "extents": []},
            ],
            shared=[{"block": 0, "holders": ["file:/live", "file:/dead"]}],
        )
        a = analyze_request(m, 1)
        self.assertEqual(a.pinned_lbns, [0])
        self.assertFalse(a.intervals)

    def test_inactive_snapshot_ignored_with_warning(self):
        m = manifest(
            nb=1,
            snaps=[{"id": "old", "active": False, "pinned": [{"start": 0, "length": 1}]}],
        )
        a = analyze_request(m, 1)
        self.assertEqual(a.eligible_lbns, [0])
        self.assertTrue(any("inactive" in w for w in a.warnings))

    def test_refcount_mismatch_warns_but_uses_union(self):
        m = manifest(
            nb=1,
            shared=[{"block": 0, "holders": ["file:/a"], "refcount": 5}],
        )
        a = analyze_request(m, 1)
        self.assertTrue(any("refcount" in w for w in a.warnings))
        # Undeclared file holder is still counted (fail-closed pin).
        self.assertEqual(a.pinned_lbns, [0])

    def test_out_of_range_reference_raises(self):
        m = manifest(nb=2, files=[{"path": "/x", "state": "live",
                                   "extents": [{"start": 0, "length": 5}]}])
        with self.assertRaises(ManifestError):
            analyze_request(m, 2)

    def test_duplicate_file_path_rejected_fail_closed(self):
        m = manifest(
            nb=2,
            files=[
                {"path": "/dup", "state": "deleted",
                 "deleted_at": "2026-09-01T00:00:00Z",
                 "extents": [{"start": 0, "length": 1}]},
                {"path": "/dup", "state": "live",
                 "extents": [{"start": 1, "length": 1}]},
            ],
        )
        with self.assertRaises(ManifestError):
            analyze_request(m, 2)

    def test_coalesce(self):
        self.assertEqual(coalesce([0, 1, 2, 5, 7, 8]),
                         [Interval(0, 3), Interval(5, 6), Interval(7, 9)])


if __name__ == "__main__":
    unittest.main()
