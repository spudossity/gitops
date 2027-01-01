"""Check rendered Gatekeeper and Gatekeeper policy manifests for the #4 safety invariants.

Usage: check-gatekeeper.py <gatekeeper-rendered.yaml> <policies-rendered.yaml>
"""
import sys

import yaml

WEBHOOK_EXEMPT = {"kube-system", "kube-public", "kube-node-lease", "gatekeeper-system"}
ALLOWED_REPOS_EXEMPT = ["kube-system", "kube-public", "kube-node-lease"]
OTHER_EXEMPT = ALLOWED_REPOS_EXEMPT + [
    "gatekeeper-system",
    "argocd",
    "cert-manager",
    "opentelemetry-operator-system",
    "observability",
]
ACR_PREFIX = "crspudossity.azurecr.io/"


def load(path):
    with open(path) as f:
        return [doc for doc in yaml.safe_load_all(f) if doc]


def main():
    gatekeeper_path, policies_path = sys.argv[1:]
    failed = False

    def error(path, msg):
        nonlocal failed
        failed = True
        print(f"::error file={path}::{msg}")

    gk = load(gatekeeper_path)
    for doc in gk:
        kind = doc.get("kind")
        if kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
            for wh in doc.get("webhooks", []):
                name = f"{kind}/{doc['metadata']['name']} webhook {wh.get('name')}"
                if wh.get("failurePolicy") != "Ignore":
                    error(gatekeeper_path, f"{name} must set failurePolicy: Ignore")
                exempt = set()
                for expr in (wh.get("namespaceSelector") or {}).get("matchExpressions") or []:
                    if expr.get("key") == "kubernetes.io/metadata.name" and expr.get("operator") == "NotIn":
                        exempt |= set(expr.get("values") or [])
                if exempt != WEBHOOK_EXEMPT:
                    error(gatekeeper_path, f"{name} namespaceSelector must exempt exactly {sorted(WEBHOOK_EXEMPT)}, got {sorted(exempt)}")
        if kind == "Service" and doc.get("spec", {}).get("type") in ("LoadBalancer", "NodePort"):
            error(gatekeeper_path, f"Service/{doc['metadata']['name']} must not be LoadBalancer or NodePort")
        if kind == "Deployment":
            for c in doc["spec"]["template"]["spec"]["containers"]:
                exempt = {a.split("=", 1)[1] for a in c.get("args", []) if a.startswith("--exempt-namespace=")}
                if exempt != WEBHOOK_EXEMPT:
                    error(gatekeeper_path, f"Deployment/{doc['metadata']['name']} --exempt-namespace must be exactly {sorted(WEBHOOK_EXEMPT)}, got {sorted(exempt)}")
                if not c.get("image", "").startswith(ACR_PREFIX):
                    error(gatekeeper_path, f"Deployment/{doc['metadata']['name']} image {c.get('image')} is not from {ACR_PREFIX}")

    policies = load(policies_path)
    templates = [d for d in policies if d.get("kind") == "ConstraintTemplate"]
    constraints = [d for d in policies if d.get("apiVersion", "").startswith("constraints.gatekeeper.sh/")]
    template_kinds = {t["spec"]["crd"]["spec"]["names"]["kind"] for t in templates}
    if len(templates) != 12 or len(constraints) != 12:
        error(policies_path, f"expected 12 ConstraintTemplates and 12 Constraints, got {len(templates)} and {len(constraints)}")
    for t in templates:
        if (t["metadata"].get("annotations") or {}).get("argocd.argoproj.io/sync-wave") != "1":
            error(policies_path, "ConstraintTemplate/" + t["metadata"]["name"] + ' must set sync-wave "1"')
    for c in constraints:
        kind, name = c["kind"], c["metadata"]["name"]
        spec = c.get("spec", {})
        if (c["metadata"].get("annotations") or {}).get("argocd.argoproj.io/sync-wave") != "2":
            error(policies_path, f"{kind}/{name} " + 'must set sync-wave "2"')
        if kind not in template_kinds:
            error(policies_path, f"{kind}/{name} has no matching ConstraintTemplate")
        excluded = (spec.get("match") or {}).get("excludedNamespaces")
        if kind == "K8sAllowedRepos":
            if spec.get("enforcementAction") != "deny":
                error(policies_path, f"{kind}/{name} must set enforcementAction: deny")
            if (spec.get("parameters") or {}).get("repos") != [ACR_PREFIX]:
                error(policies_path, f"{kind}/{name} parameters.repos must be [\"{ACR_PREFIX}\"]")
            if excluded != ALLOWED_REPOS_EXEMPT:
                error(policies_path, f"{kind}/{name} excludedNamespaces must be {ALLOWED_REPOS_EXEMPT}, got {excluded}")
        elif kind == "K8sBlockPersistentDisks":
            if spec.get("enforcementAction") != "deny":
                error(policies_path, f"{kind}/{name} must set enforcementAction: deny")
            if excluded != ALLOWED_REPOS_EXEMPT:
                error(policies_path, f"{kind}/{name} excludedNamespaces must be {ALLOWED_REPOS_EXEMPT}, got {excluded}")
        elif kind == "K8sBlockNodePortExternalIPs":
            if spec.get("enforcementAction") != "deny":
                error(policies_path, f"{kind}/{name} must set enforcementAction: deny")
            if excluded:
                error(policies_path, f"{kind}/{name} must not exclude namespaces, got {excluded}")
        elif kind == "K8sBlockLoadBalancer":
            if spec.get("enforcementAction") != "deny":
                error(policies_path, f"{kind}/{name} must set enforcementAction: deny")
            if excluded != OTHER_EXEMPT:
                error(policies_path, f"{kind}/{name} excludedNamespaces must be {OTHER_EXEMPT}, got {excluded}")
        else:
            if spec.get("enforcementAction") != "warn":
                error(policies_path, f"{kind}/{name} must set enforcementAction: warn on dev")
            if excluded != OTHER_EXEMPT:
                error(policies_path, f"{kind}/{name} excludedNamespaces must be {OTHER_EXEMPT}, got {excluded}")

    if not failed:
        print(f"ok Gatekeeper: {len(gk)} resources; policies: {len(templates)} ConstraintTemplates, {len(constraints)} Constraints")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
