"""Fail if rendered manifests pull images from outside the ACR mirror allowlist.

Every container image in the rendered argo-cd chart and in every Kustomize
build must start with <registry>/mirror/ and be listed in mirror/images.yaml.

Usage: check-image-mirror.py <mirror/images.yaml> <rendered.yaml|kustomize-dir>...
"""
import os
import subprocess
import sys

import yaml

MIRROR_PREFIX_PATH = "mirror/"


def container_images(node):
    """Yield every string value under an 'image' key, including CRD spec.image fields."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "image" and isinstance(value, str):
                yield value
            else:
                yield from container_images(value)
    elif isinstance(node, list):
        for item in node:
            yield from container_images(item)


def load_docs(text):
    return [doc for doc in yaml.safe_load_all(text) if doc]


def render(path):
    if os.path.isdir(path):
        out = subprocess.run(["kubectl", "kustomize", path], check=True, capture_output=True, text=True)
        return out.stdout
    with open(path) as f:
        return f.read()


def main():
    allowlist_path, *inputs = sys.argv[1:]
    with open(allowlist_path) as f:
        allowlist = yaml.safe_load(f)
    registry = allowlist["registry"]
    prefix = f"{registry}/{MIRROR_PREFIX_PATH}"
    allowed = {f"{registry}/{entry['target']}" for entry in allowlist["images"]}

    failed = False
    checked = 0
    for path in inputs:
        images = sorted({img for doc in load_docs(render(path)) for img in container_images(doc)})
        if not images and not os.path.isdir(path):
            print(f"::error file={path}::no container images found in rendered output")
            failed = True
        for image in images:
            checked += 1
            if not image.startswith(prefix):
                print(f"::error file={path}::image {image} is not pulled from {prefix}")
                failed = True
            elif image not in allowed:
                print(f"::error file={path}::image {image} is not declared in {allowlist_path}")
                failed = True
            else:
                print(f"ok {path}: {image}")
    print(f"checked {checked} image reference(s) against {len(allowed)} allowlisted image(s)")
    if checked == 0:
        print("::error::no container images found in any rendered input")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
