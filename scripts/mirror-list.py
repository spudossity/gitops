"""Print mirror/images.yaml as '<source>\t<target>' lines for mirror-images.yml.

Fails if an entry is unpinned (:latest or no tag/digest), if a target is not
mirror/<registry>/<repository>:<tag>, or if a target is listed twice.

Usage: mirror-list.py <mirror/images.yaml>
"""
import re
import sys

import yaml

PINNED = re.compile(r"^[^\s@:/]+(/[^\s@:/]+)+(:[\w][\w.-]*|@sha256:[0-9a-f]{64})$")


def main():
    path = sys.argv[1]
    with open(path) as f:
        cfg = yaml.safe_load(f)
    seen = set()
    failed = False
    lines = []
    for entry in cfg["images"]:
        source, target = entry["source"], entry["target"]
        if not PINNED.match(source) or source.endswith(":latest"):
            print(f"::error file={path}::source {source} is not pinned to a tag or digest")
            failed = True
        if not target.startswith("mirror/") or not PINNED.match(target) or target.endswith(":latest"):
            print(f"::error file={path}::target {target} must be mirror/<registry>/<repository>:<pinned-tag>")
            failed = True
        if target in seen:
            print(f"::error file={path}::duplicate target {target}")
            failed = True
        seen.add(target)
        lines.append(f"{source}\t{target}")
    if failed:
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
