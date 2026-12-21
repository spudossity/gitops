"""Validate Argo CD Application manifests against the Application CRD schema
shipped in the rendered argo-cd chart.

Usage: validate-applications.py <rendered-chart.yaml> <manifest.yaml>...
"""
import glob
import sys

import jsonschema
import yaml

rendered, *manifests = sys.argv[1:]
schema = None
for doc in yaml.safe_load_all(open(rendered)):
    if doc and doc.get("kind") == "CustomResourceDefinition" and doc["metadata"]["name"] == "applications.argoproj.io":
        schema = doc["spec"]["versions"][-1]["schema"]["openAPIV3Schema"]
assert schema, "applications.argoproj.io CRD not found in rendered chart"

validator = jsonschema.Draft7Validator(schema)
paths = sorted({p for m in manifests for p in glob.glob(m)})
checked = 0
failed = False
for path in paths:
    for doc in yaml.safe_load_all(open(path)):
        if not doc or doc.get("kind") != "Application":
            continue
        checked += 1
        errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
        for e in errors:
            failed = True
            print(f"::error file={path}::{'/'.join(map(str, e.path))}: {e.message}")
        if not errors:
            print(f"ok {path}: {doc['metadata']['name']}")
print(f"checked {checked} Application manifest(s)")
sys.exit(1 if failed or checked == 0 else 0)
