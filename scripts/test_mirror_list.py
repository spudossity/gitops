"""Behavior tests for scripts/mirror-list.py (run: python -m unittest scripts/test_mirror_list.py)."""
import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import time
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGES = os.path.join(HERE, "..", "mirror", "images.yaml")

_spec = importlib.util.spec_from_file_location("mirror_list", os.path.join(HERE, "mirror-list.py"))
mirror_list = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mirror_list)
PINNED = mirror_list.PINNED

DIGEST = "sha256:" + "a" * 64


def run_main(images):
    """Run main() on a temp images file; return (exit code, stdout)."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "images.yaml")
        with open(path, "w") as f:
            yaml.safe_dump({"registry": "r", "images": images}, f)
        out = io.StringIO()
        old_argv = sys.argv
        sys.argv = ["mirror-list.py", path]
        try:
            with contextlib.redirect_stdout(out):
                code = mirror_list.main()
        finally:
            sys.argv = old_argv
        return code, out.getvalue()


class PinnedRegexTest(unittest.TestCase):
    def test_every_entry_in_images_yaml_passes(self):
        with open(IMAGES) as f:
            entries = yaml.safe_load(f)["images"]
        self.assertTrue(entries)
        for e in entries:
            for key in ("source", "target"):
                self.assertTrue(PINNED.match(e[key]), f"{key} {e[key]} rejected")
        code, out = run_main(entries)
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), len(entries))

    def test_accepts_tag_and_digest(self):
        self.assertTrue(PINNED.match("quay.io/argoproj/argocd:v3.6.7"))
        self.assertTrue(PINNED.match("ghcr.io/a/b@" + DIGEST))

    def test_rejects_unpinned(self):
        for s in ("quay.io/argoproj/argocd", "redis", "a/b:", "a/b@sha256:abc", "a/b c:1"):
            self.assertFalse(PINNED.match(s), s)
        code, _ = run_main([{"source": "quay.io/a/b", "target": "mirror/quay.io/a/b:1"}])
        self.assertEqual(code, 1)

    def test_rejects_latest(self):
        # The regex accepts :latest as a tag; main() rejects it explicitly.
        code, _ = run_main([{"source": "quay.io/a/b:latest", "target": "mirror/quay.io/a/b:1"}])
        self.assertEqual(code, 1)
        code, _ = run_main([{"source": "quay.io/a/b:1", "target": "mirror/quay.io/a/b:latest"}])
        self.assertEqual(code, 1)

    def test_rejects_bad_target(self):
        code, _ = run_main([{"source": "quay.io/a/b:1", "target": "quay.io/a/b:1"}])
        self.assertEqual(code, 1)
        code, _ = run_main([{"source": "quay.io/a/b:1", "target": "mirror/b"}])
        self.assertEqual(code, 1)

    def test_rejects_duplicate_target(self):
        e = {"source": "quay.io/a/b:1", "target": "mirror/quay.io/a/b:1"}
        code, _ = run_main([e, dict(e)])
        self.assertEqual(code, 1)

    def test_valid_list_passes(self):
        code, out = run_main([{"source": "quay.io/a/b:1", "target": "mirror/quay.io/a/b:1"}])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "quay.io/a/b:1\tmirror/quay.io/a/b:1")

    def test_empty_path_segments_rejected(self):
        # Deviation from the old regex, whose segment class also matched "/":
        # it accepted "a//b:1", "/a/b:1" and "a/b/:1". Those are not valid image names.
        for s in ("a//b:1", "/a/b:1", "a/b/:1"):
            self.assertFalse(PINNED.match(s), s)

    def test_pathological_input_is_fast(self):
        for tail in (":", "@sha256:xyz", ":-bad", " "):
            s = "a/" * 50 + "a" + tail
            start = time.perf_counter()
            self.assertIsNone(PINNED.match(s))
            self.assertLess(time.perf_counter() - start, 0.1, tail)


if __name__ == "__main__":
    unittest.main()
