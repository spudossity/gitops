"""Check rendered workloads against the dev Gatekeeper policies with gator test.

Usage: check-gator.py <gator-binary> [repo-root]

For each cluster overlay apps/gatekeeper-policies/overlays/<cluster>, renders it and every
workload overlay workloads/*/overlays/<cluster>/<env>,
expands pod controllers into Pods (Gatekeeper Pod constraints only match kind Pod),
and runs gator test. Fails on deny violations and on any gator or render error.
warn/dryrun violations are printed as warnings. Then runs the gator verify suites in
tests/gatekeeper/ against the rendered policies of each cluster overlay.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

POLICIES = "apps/gatekeeper-policies/overlays"
SUITES = "tests/gatekeeper"
POD_CONTROLLERS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"}
NON_DENY = {"warn", "dryrun"}


def fail(msg):
    print(f"::error::{msg}")
    return 1


def render(path):
    try:
        proc = subprocess.run(["kubectl", "kustomize", path], capture_output=True, text=True)
    except OSError as exc:
        raise RuntimeError(f"cannot run kubectl kustomize: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"kubectl kustomize {path} failed: {proc.stderr.strip()}")
    return [doc for doc in yaml.safe_load_all(proc.stdout) if doc]


def flatten(docs):
    for doc in docs:
        if doc.get("kind") == "List" and isinstance(doc.get("items"), list):
            yield from flatten([item for item in doc["items"] if item])
        else:
            yield doc


def pod_template(doc):
    spec = doc.get("spec") or {}
    if doc.get("kind") == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec")) or {}
    return spec.get("template")


def expand(docs, namespace):
    out = []
    for doc in flatten(docs):
        meta = doc.setdefault("metadata", {})
        meta.setdefault("namespace", namespace)
        out.append(doc)
        kind = doc.get("kind")
        if kind not in POD_CONTROLLERS and kind != "CronJob":
            continue
        template = pod_template(doc)
        if not isinstance(template, dict) or not isinstance(template.get("spec"), dict):
            raise RuntimeError(f"{kind}/{meta.get('name')} has no pod template")
        pod_meta = dict(template.get("metadata") or {})
        pod_meta["name"] = meta.get("name")
        pod_meta["namespace"] = meta["namespace"]
        out.append({"apiVersion": "v1", "kind": "Pod", "metadata": pod_meta, "spec": template["spec"]})
    return out


def main():
    if len(sys.argv) not in (2, 3):
        return fail("usage: check-gator.py <gator-binary> [repo-root]")
    gator = sys.argv[1]
    root = sys.argv[2] if len(sys.argv) == 3 else "."

    clusters = sorted(
        os.path.basename(p)
        for p in glob.glob(os.path.join(root, POLICIES, "*"))
        if os.path.isfile(os.path.join(p, "kustomization.yaml")) or os.path.isfile(os.path.join(p, "kustomization.yml"))
    )
    if not clusters:
        return fail(f"no {POLICIES}/<cluster> found")
    status = 0
    for cluster in clusters:
        status |= check_cluster(gator, root, cluster)
    return status | check_suites(gator, root, clusters)


def check_cluster(gator, root, cluster):
    policies_dir = os.path.join(POLICIES, cluster)
    try:
        policies = render(os.path.join(root, policies_dir))
    except RuntimeError as exc:
        return fail(str(exc))
    templates = [d for d in policies if d.get("kind") == "ConstraintTemplate"]
    constraints = [d for d in policies if str(d.get("apiVersion", "")).startswith("constraints.gatekeeper.sh/")]
    if not templates or not constraints:
        return fail(f"{policies_dir} rendered {len(templates)} ConstraintTemplates and {len(constraints)} Constraints")

    overlays = sorted(
        os.path.dirname(p)
        for p in glob.glob(os.path.join(root, "workloads", "*", "overlays", cluster, "*", "kustomization.y*ml"))
    )
    if not overlays:
        return fail(f"no workloads/*/overlays/{cluster}/* found")

    objects = []
    checked = []
    for overlay in overlays:
        rel = os.path.relpath(overlay, root)
        app = rel.split(os.sep)[1]
        try:
            docs = expand(render(overlay), app)
        except RuntimeError as exc:
            return fail(str(exc))
        if not docs:
            return fail(f"{rel} rendered no resources")
        pods = sum(1 for d in docs if d.get("kind") == "Pod")
        print(f"{rel}: {len(docs)} objects ({pods} Pods)")
        objects += docs
        checked.append(rel)

    with tempfile.TemporaryDirectory() as tmp:
        policy_file = os.path.join(tmp, "policies.yaml")
        object_file = os.path.join(tmp, "objects.yaml")
        with open(policy_file, "w") as f:
            yaml.safe_dump_all(policies, f)
        with open(object_file, "w") as f:
            yaml.safe_dump_all(objects, f)
        try:
            proc = subprocess.run(
                [gator, "test", "--filename", policy_file, "--filename", object_file, "--output", "json"],
                capture_output=True,
                text=True,
            )
        except OSError as exc:
            return fail(f"cannot run gator {gator}: {exc}")

    try:
        violations = json.loads(proc.stdout) or []
    except json.JSONDecodeError:
        violations = None
    if proc.returncode not in (0, 1) or violations is None or not isinstance(violations, list):
        return fail(f"gator test failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()}")

    denied = 0
    for v in violations:
        constraint = (v.get("constraint") or {}).get("metadata", {}).get("name")
        action = v.get("enforcementAction") or "deny"
        obj = v.get("violatingObject") or {}
        meta = obj.get("metadata") or {}
        where = f"{obj.get('kind')} {meta.get('namespace', '')}/{meta.get('name')}".replace(" /", " ")
        line = f"{action} {constraint} on {where}: {v.get('msg')}"
        if action in NON_DENY:
            print(f"::warning::{line}")
        else:
            denied += 1
            print(f"::error::{line}")

    deny_reported = sum(1 for v in violations if (v.get("enforcementAction") or "deny") not in NON_DENY)
    if proc.returncode == 1 and deny_reported == 0:
        return fail("gator test exited 1 without reporting a deny violation")
    if denied:
        print(f"gator: {denied} deny violation(s) in workloads {checked}")
        return 1
    warned = len(violations)
    print(
        f"ok gator {cluster}: {len(templates)} ConstraintTemplates, {len(constraints)} Constraints, "
        f"workloads {checked}, {warned} warn/dryrun violation(s)"
    )
    return 0


def check_suites(gator, root, clusters):
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    suites = sorted(glob.glob(os.path.join(repo, SUITES, "*-suite.yaml")))
    if not suites:
        return fail(f"no {SUITES}/*-suite.yaml found")
    status = 0
    for cluster in clusters:
        try:
            policies = render(os.path.join(root, POLICIES, cluster))
        except RuntimeError as exc:
            status |= fail(str(exc))
            continue
        rendered = {
            (d["kind"], d["metadata"]["name"]): d
            for d in policies
            if d.get("kind") == "ConstraintTemplate" or str(d.get("apiVersion", "")).startswith("constraints.gatekeeper.sh/")
        }
        for suite in suites:
            rel = os.path.relpath(suite, repo)
            suite_dir = os.path.dirname(suite)
            with open(suite) as f:
                doc = yaml.safe_load(f)
            status_before = status
            with tempfile.TemporaryDirectory() as tmp:
                for test in doc.get("tests", []):
                    for key in ("template", "constraint"):
                        try:
                            with open(os.path.join(suite_dir, test[key])) as f:
                                source = yaml.safe_load(f)
                            ident = (source["kind"], source["metadata"]["name"])
                        except (OSError, KeyError, TypeError, yaml.YAMLError) as exc:
                            status |= fail(f"{rel}: cannot read {key} {test[key]}: {exc}")
                            continue
                        if ident not in rendered:
                            status |= fail(f"{rel}: {ident[0]}/{ident[1]} is not rendered by {POLICIES}/{cluster}")
                            continue
                        name = f"{ident[0]}-{ident[1]}.yaml"
                        with open(os.path.join(tmp, name), "w") as f:
                            yaml.safe_dump(rendered[ident], f)
                        test[key] = name
                if status != status_before:
                    continue
                for name in os.listdir(suite_dir):
                    source = os.path.join(suite_dir, name)
                    if os.path.isdir(source):
                        shutil.copytree(source, os.path.join(tmp, name))
                rewritten = os.path.join(tmp, os.path.basename(suite))
                with open(rewritten, "w") as f:
                    yaml.safe_dump(doc, f)
                proc = subprocess.run([gator, "verify", rewritten, "--verbose"], capture_output=True, text=True)
            if proc.returncode != 0:
                status |= fail(f"gator verify {rel} failed against {cluster}:\n{(proc.stdout + proc.stderr).strip()}")
                continue
            cases = sum(len(t.get("cases", [])) for t in doc.get("tests", []))
            print(f"ok gator verify {rel} against {cluster}: {cases} cases passed")
    return status

if __name__ == "__main__":
    sys.exit(main())
