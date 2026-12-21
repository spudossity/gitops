"""Fail if rendered manifests pull images from outside the allowed ACR paths.

Platform inputs (the rendered argo-cd chart and every Kustomize build outside
workloads/) must pull <registry>/mirror/ images listed in mirror/images.yaml.
Workload Kustomize builds (under workloads/) must pull first-party images
<registry>/apps/<name>:<pinned-tag>: no :latest, no untagged or digest-only
references, and no other registry or repository path.

Usage: check-image-mirror.py <mirror/images.yaml> <rendered.yaml|kustomize-dir>...
"""
import os
import re
import subprocess
import sys

import yaml

MIRROR_PREFIX_PATH = "mirror/"
WORKLOADS_DIR = "workloads"
WORKLOAD_IMAGE = re.compile(
    r"^(?P<registry>[^/]+)/apps/[a-z0-9]+(?:[._-][a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*:(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})$"
)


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


def is_workload(path):
    parts = os.path.normpath(path).split(os.sep)
    return os.path.isdir(path) and WORKLOADS_DIR in parts


def workload_image_error(image, registry):
    match = WORKLOAD_IMAGE.match(image)
    if not match or match.group("registry") != registry:
        return f"image {image} is not a pinned {registry}/apps/<name>:<tag> reference"
    if match.group("tag") == "latest":
        return f"image {image} uses the :latest tag"
    return None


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
        workload = is_workload(path)
        images = sorted({img for doc in load_docs(render(path)) for img in container_images(doc)})
        if not images and not os.path.isdir(path):
            print(f"::error file={path}::no container images found in rendered output")
            failed = True
        for image in images:
            checked += 1
            if workload:
                problem = workload_image_error(image, registry)
            elif not image.startswith(prefix):
                problem = f"image {image} is not pulled from {prefix}"
            elif image not in allowed:
                problem = f"image {image} is not declared in {allowlist_path}"
            else:
                problem = None
            if problem:
                print(f"::error file={path}::{problem}")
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
