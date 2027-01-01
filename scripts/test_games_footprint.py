"""Removal footprint of the games feature (AC30): `git grep -il games` matches only the listed paths."""
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Owned and shared paths from the Removal footprint in the games design. Paths for later rows (10b, 10c)
# are listed too, so this test does not change when they land.
ALLOWED = {
    "workloads/games/",
    "clusters/aks-eastus2-01/dev/apps/games.yaml",
    "clusters/aks-eastus2-01/dev/namespaces/games-dev.yaml",
    "clusters/aks-eastus2-01/dev/namespaces/kustomization.yaml",
    "clusters/aks-eastus2-01/platform/projects/games.yaml",
    "clusters/aks-eastus2-01/platform/projects/domain-namespaces.yaml",
    "apps/gateway/overlays/aks-eastus2-01/gateway.yaml",
    "apps/gateway/base/networkpolicy.yaml",
    "scripts/validate-applications.py",
    "scripts/check-gator.py",
    "scripts/test_gateway.py",
    "scripts/test_check_gator.py",
    "scripts/test_projects.py",
    "scripts/test_validate_applications.py",
    "scripts/test_games_footprint.py",
}


def git_grep(pattern):
    result = subprocess.run(["git", "grep", "-il", pattern], cwd=ROOT, capture_output=True, text=True)
    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr)
    return [p for p in result.stdout.splitlines() if p]


class GamesFootprint(unittest.TestCase):
    def test_games_references_are_only_in_listed_paths(self):
        unlisted = [p for p in git_grep("games") if p not in ALLOWED and not p.startswith("workloads/games/")]
        self.assertEqual(unlisted, [])

    def test_no_sudoku_references(self):
        hits = [p for p in git_grep("sudoku") if p != "scripts/test_games_footprint.py"]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
