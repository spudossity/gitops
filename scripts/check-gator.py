"""Check rendered workloads against the dev Gatekeeper policies with gator test.

Usage: check-gator.py <gator-binary> [repo-root]

For each cluster overlay apps/gatekeeper-policies/overlays/<cluster>, renders it, every
workload overlay workloads/*/overlays/<cluster>/<env>, and every add-on overlay
apps/*/overlays/<cluster>,
expands pod controllers into Pods (Gatekeeper Pod constraints only match kind Pod),
and runs gator test. Fails on deny violations and on any gator or render error.
warn/dryrun violations are printed as warnings. Then runs the gator verify suites in
tests/gatekeeper/ against the rendered policies of each cluster overlay.
"""
import glob
import ipaddress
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


PRIVATE = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
NS_NAME = "kubernetes.io/metadata.name"


def is_map(x):
    return isinstance(x, dict)


def valid_labels(x):
    return is_map(x) and all(isinstance(k, str) and k and isinstance(v, str) for k, v in x.items())


def ipv4_cidr(x):
    """IPv4Network, or None for IPv6, a missing prefix, or a malformed CIDR."""
    if not isinstance(x, str) or "/" not in x:
        return None
    try:
        return ipaddress.IPv4Network(x, strict=True)
    except ValueError:
        return None


def allowed_peer(peer, direction, rule):
    if not is_map(peer):
        return False
    keys = set(peer)
    if keys in ({"namespaceSelector"}, {"namespaceSelector", "podSelector"}):
        ns = peer["namespaceSelector"]
        if not (is_map(ns) and set(ns) == {"matchLabels"}):
            return False
        ml = ns["matchLabels"]
        if not (valid_labels(ml) and set(ml) == {NS_NAME} and ml[NS_NAME]):
            return False
        if "podSelector" in peer:
            ps = peer["podSelector"]
            if not (is_map(ps) and (ps == {} or (set(ps) == {"matchLabels"} and valid_labels(ps["matchLabels"])))):
                return False
        return True
    if keys == {"podSelector"}:
        return is_map(peer["podSelector"]) and set(peer["podSelector"]) <= {"matchLabels", "matchExpressions"}
    if keys == {"ipBlock"}:
        ib = peer["ipBlock"]
        if not (is_map(ib) and "cidr" in ib and set(ib) <= {"cidr", "except"}):
            return False
        net = ipv4_cidr(ib["cidr"])
        if net is None:
            return False
        if "except" in ib:
            if not isinstance(ib["except"], list) or any(ipv4_cidr(x) is None for x in ib["except"]):
                return False
        if ib["cidr"] == "0.0.0.0/0":
            exc = ib.get("except", [])
            return (
                direction == "egress"
                and len(exc) == 4
                and set(exc) == PRIVATE
                and rule.get("ports") == [{"protocol": "TCP", "port": 443}]
            )
        return net.prefixlen >= 8
    return False


def selector_matches(sel, labels):
    if not sel:
        return True
    if not is_map(sel) or not set(sel) <= {"matchLabels", "matchExpressions"}:
        return False
    for k, v in (sel.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for expr in sel.get("matchExpressions") or []:
        key, op, vals = expr.get("key"), expr.get("operator"), expr.get("values") or []
        if op == "In":
            ok = key in labels and labels[key] in vals
        elif op == "NotIn":
            ok = key not in labels or labels[key] not in vals
        elif op == "Exists":
            ok = key in labels
        elif op == "DoesNotExist":
            ok = key not in labels
        else:
            ok = False
        if not ok:
            return False
    return True


def effective_policy_types(np):
    spec = np.get("spec") or {}
    if spec.get("policyTypes"):
        return list(spec["policyTypes"])
    return ["Ingress"] + (["Egress"] if spec.get("egress") is not None else [])


CNP_PORTS = [{"ports": [{"port": "443", "protocol": "TCP"}]}]


def check_cilium(rel, doc):
    """Errors for a Cilium policy. Only egress toEntities [kube-apiserver] on TCP 443 is allowed."""
    kind, name = doc.get("kind"), (doc.get("metadata") or {}).get("name")
    if kind == "CiliumClusterwideNetworkPolicy":
        return [f"{rel}: CiliumClusterwideNetworkPolicy {name} is not allowed in workloads"]
    label = f"{rel}: CiliumNetworkPolicy {name}"
    if not set(doc) <= {"apiVersion", "kind", "metadata", "spec", "specs"}:
        return [f"{label}: unknown top-level field"]
    rules = []
    if "spec" in doc:
        rules.append(doc["spec"])
    if "specs" in doc:
        if not isinstance(doc["specs"], list) or not doc["specs"]:
            return [f"{label}: specs must be a non-empty list"]
        rules += doc["specs"]
    if not rules:
        return [f"{label}: has no spec"]
    errors = []
    for spec in rules:
        if not is_map(spec) or not set(spec) <= {"endpointSelector", "egress"}:
            errors.append(f"{label}: spec has ingress or unknown fields")
            continue
        sel = spec.get("endpointSelector")
        if not (is_map(sel) and sel and set(sel) <= {"matchLabels", "matchExpressions"}):
            errors.append(f"{label}: endpointSelector is missing, empty or has unknown fields")
        egress = spec.get("egress")
        if not isinstance(egress, list) or not egress:
            errors.append(f"{label}: egress is missing or empty")
            continue
        for rule in egress:
            if not (
                is_map(rule)
                and set(rule) == {"toEntities", "toPorts"}
                and rule["toEntities"] == ["kube-apiserver"]
                and rule["toPorts"] == CNP_PORTS
            ):
                errors.append(f"{label}: egress rule is not toEntities [kube-apiserver] on TCP 443: {rule}")
    return errors


def check_network_policies(rel, docs):
    """Return a list of error strings for the expanded docs of one overlay."""
    errors = []
    for d in docs:
        if d.get("kind") in ("CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"):
            errors += check_cilium(rel, d)
    pods = [d for d in docs if d.get("kind") == "Pod"]
    nps = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    for np in nps:
        name = (np.get("metadata") or {}).get("name")
        spec = np.get("spec") or {}
        for direction, key in (("ingress", "from"), ("egress", "to")):
            for rule in spec.get(direction) or []:
                if not is_map(rule) or not set(rule) <= {key, "ports"}:
                    errors.append(f"{rel}: NetworkPolicy {name}: invalid {direction} rule or unknown field")
                    continue
                peers = rule.get(key)
                if not isinstance(peers, list) or not peers:
                    errors.append(f"{rel}: NetworkPolicy {name}: {direction} rule has no peers")
                    continue
                for peer in peers:
                    if not allowed_peer(peer, direction, rule):
                        errors.append(f"{rel}: NetworkPolicy {name}: {direction} peer is not in the allowlist: {peer}")
    for pod in pods:
        meta = pod.get("metadata") or {}
        matching = [
            np
            for np in nps
            if (np.get("metadata") or {}).get("namespace") == meta.get("namespace")
            and selector_matches((np.get("spec") or {}).get("podSelector"), meta.get("labels") or {})
        ]
        for ptype in ("Ingress", "Egress"):
            if not any(ptype in effective_policy_types(np) for np in matching):
                errors.append(f"{rel}: Pod {meta.get('name')} has no {ptype} NetworkPolicy")
    return errors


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

    addon_overlays = sorted(
        os.path.dirname(p)
        for p in glob.glob(os.path.join(root, "apps", "*", "overlays", cluster, "kustomization.y*ml"))
    )
    if not addon_overlays:
        return fail(f"no apps/*/overlays/{cluster} found")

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
        np_errors = check_network_policies(rel, docs)
        if np_errors:
            for e in np_errors:
                fail(e)
            return 1
        pods = sum(1 for d in docs if d.get("kind") == "Pod")
        print(f"{rel}: {len(docs)} objects ({pods} Pods)")
        objects += docs
        checked.append(rel)

    addon_checked = []
    for overlay in addon_overlays:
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
        addon_checked.append(rel)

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
        print(f"gator: {denied} deny violation(s) in workloads {checked} and add-ons {addon_checked}")
        return 1
    warned = len(violations)
    print(
        f"ok gator {cluster}: {len(templates)} ConstraintTemplates, {len(constraints)} Constraints, "
        f"workloads {checked}, add-ons {addon_checked}, {warned} warn/dryrun violation(s)"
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
