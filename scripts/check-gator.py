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



HSTS = "max-age=31536000; includeSubDomains"
REQUIRED_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
ENVOY_PROXY_LABELS = {"app.kubernetes.io/name": "envoy", "app.kubernetes.io/component": "proxy"}


def _labels(doc):
    return (doc.get("metadata") or {}).get("labels") or {}


def _meta(doc):
    return doc.get("metadata") or {}


def is_platform_redirect(route):
    meta = _meta(route)
    return meta.get("namespace") == "gateway" and meta.get("name") in ("https-redirect", "agents-https-redirect")


def redirect_errors(route):
    errors = []
    refs = (route.get("spec") or {}).get("parentRefs") or []
    parent = "agents" if _meta(route).get("name") == "agents-https-redirect" else "public"
    if not any(r.get("sectionName") == "http" and r.get("name") == parent for r in refs):
        errors.append("platform redirect route is not attached to listener http")
    rules = (route.get("spec") or {}).get("rules") or []
    ok = False
    for rule in rules:
        for f in rule.get("filters") or []:
            rr = f.get("requestRedirect") or {}
            if f.get("type") == "RequestRedirect" and rr.get("scheme") == "https" and rr.get("statusCode") == 301:
                ok = True
    if not ok:
        errors.append("platform redirect route does not redirect to https with 301")
    return errors


def header_values(route):
    found = {}
    for rule in (route.get("spec") or {}).get("rules") or []:
        for f in rule.get("filters") or []:
            if f.get("type") != "ResponseHeaderModifier":
                continue
            mod = f.get("responseHeaderModifier") or {}
            for item in (mod.get("set") or []) + (mod.get("add") or []):
                if isinstance(item, dict) and item.get("name"):
                    found[item["name"]] = item.get("value")
    return found


def has_prefix_rewrite(rule):
    for f in rule.get("filters") or []:
        if f.get("type") != "URLRewrite":
            continue
        path = ((f.get("urlRewrite") or {}).get("path") or {})
        if path.get("type") == "ReplacePrefixMatch" and path.get("replacePrefixMatch") == "/":
            return True
    return False


def app_has_gateway_ingress(docs):
    for d in docs:
        if d.get("kind") != "NetworkPolicy":
            continue
        for rule in (d.get("spec") or {}).get("ingress") or []:
            for peer in rule.get("from") or []:
                ns = (peer.get("namespaceSelector") or {}).get("matchLabels") or {}
                if ns.get("kubernetes.io/metadata.name") == "gateway":
                    return True
    return False


def route_prefixes(route):
    prefixes = []
    for rule in (route.get("spec") or {}).get("rules") or []:
        for match in rule.get("matches") or []:
            path = match.get("path") or {}
            if path.get("type") == "PathPrefix" and isinstance(path.get("value"), str):
                prefixes.append(path["value"])
    return prefixes


def prefixes_overlap(a, b):
    # Design test 25 treats /orch and /orchestrator as overlapping, so this is a
    # string prefix check. The same section says /orchestrator and
    # /orchestrator-v2 do not overlap; string prefix disagrees with that sentence.
    return a == b or a.startswith(b) or b.startswith(a)


GAMES_ROUTE = ("games", "games-dev")


def is_games_route(route, app):
    """The games PWA route is the one app route served without a rewrite (design games.md, Route)."""
    return (app, _meta(route).get("namespace")) == GAMES_ROUTE


def check_httproute(route, app, docs, rel):
    name = _meta(route).get("name")
    where = f"{rel}: HTTPRoute {name}"
    if is_platform_redirect(route):
        return [f"{where}: {e}" for e in redirect_errors(route)]
    errors = []
    if _labels(route).get("spudossity.io/expose") != "true":
        errors.append(f"{where}: missing label spudossity.io/expose: \"true\"")
    if not app:
        errors.append(f"{where}: not in a workloads/<app> overlay")
    refs = (route.get("spec") or {}).get("parentRefs")
    agents_chat = _meta(route).get("namespace") == "agents-chat-dev" and name == "agents-chat"
    expected = [{"name": "agents" if agents_chat else "public", "namespace": "gateway", "sectionName": "https"}]
    if refs != expected:
        errors.append(f"{where}: parentRefs must be gateway/{'agents' if agents_chat else 'public'} listener https")
    if (route.get("spec") or {}).get("hostnames"):
        errors.append(f"{where}: spec.hostnames must not be set")
    headers = header_values(route)
    for key, value in REQUIRED_HEADERS.items():
        if headers.get(key) != value:
            errors.append(f"{where}: missing response header {key}: {value}")
    rules = (route.get("spec") or {}).get("rules") or []
    games = is_games_route(route, app)
    if not rules:
        errors.append(f"{where}: has no rules")
    for rule in rules:
        matches = rule.get("matches") or []
        if not matches:
            errors.append(f"{where}: rule has no matches")
            continue
        for match in matches:
            path = match.get("path") or {}
            ptype, value = path.get("type"), path.get("value")
            if ptype == "RegularExpression":
                errors.append(f"{where}: RegularExpression path is not allowed")
            elif agents_chat and ((ptype == "PathPrefix" and value == "/") or (ptype == "Exact" and value == "/logout")):
                continue
            elif ptype != "PathPrefix" or not app or (
                    value not in (f"/{app}", f"/{app}/") if games else value != f"/{app}"):
                errors.append(f"{where}: path must be PathPrefix /{app}" + ("/" if games else ""))
        if games or agents_chat:
            if any(f.get("type") == "URLRewrite" for f in rule.get("filters") or []):
                errors.append(f"{where}: route must not use URLRewrite")
        elif not has_prefix_rewrite(rule):
            errors.append(f"{where}: missing URLRewrite ReplacePrefixMatch /")
    if app and not app_has_gateway_ingress(docs):
        errors.append(f"{where}: app namespace has no ingress NetworkPolicy from gateway")
    return errors



def route_backends(route):
    default_ns = _meta(route).get("namespace")
    backends = []
    for rule in (route.get("spec") or {}).get("rules") or []:
        for backend in rule.get("backendRefs") or []:
            if backend.get("kind", "Service") != "Service":
                continue
            backends.append((backend.get("namespace") or default_ns, backend.get("name"), backend.get("port")))
    return backends


def proxy_egress_allows(policy, namespace, port):
    if not policy or not namespace or port is None:
        return False
    for rule in (policy.get("spec") or {}).get("egress") or []:
        ports = rule.get("ports")
        if ports and not any(
            p.get("port") == port and p.get("protocol", "TCP") == "TCP" for p in ports
        ):
            continue
        peers = rule.get("to")
        if not peers:
            return True
        for peer in peers:
            selector = peer.get("namespaceSelector")
            if selector is None:
                continue
            labels = selector.get("matchLabels") or {}
            if not labels and not selector.get("matchExpressions"):
                return True
            if labels.get("kubernetes.io/metadata.name") == namespace:
                return True
    return False


def check_proxy_egress_for_routes(egress, routes, agents_egress=None):
    errors = []
    for route, rel in routes:
        if is_platform_redirect(route):
            continue
        name = _meta(route).get("name")
        refs = (route.get("spec") or {}).get("parentRefs") or []
        policy = agents_egress if any(r.get("name") == "agents" for r in refs) else egress
        for namespace, backend, port in route_backends(route):
            if not proxy_egress_allows(policy, namespace, port):
                errors.append(
                    f"{rel}: HTTPRoute {name} backend {namespace}/{backend} port {port} "
                    "has no matching gateway/envoy-egress rule"
                )
    return errors



AGENTS_STRIPPED_HEADERS = [
    "X-Auth-Request-Email",
    "X-Auth-Request-User",
    "X-Auth-Request-Preferred-Username",
    "X-Forwarded-User",
    "X-Forwarded-Email",
    "X-Forwarded-Preferred-Username",
    "X-OpenWebUI-User-Email",
    "X-OpenWebUI-User-Name",
    "X-OpenWebUI-User-Id",
    "X-OpenWebUI-User-Role",
    "X-OpenWebUI-User-Groups",
    "X-OpenWebUI-Chat-Id",
]


def check_agents_headers(docs, rel):
    if not rel.startswith("apps/gateway/"):
        return []
    policies = [
        d for d in docs
        if d.get("kind") == "ClientTrafficPolicy"
        and _meta(d).get("name") == "agents-headers"
        and _meta(d).get("namespace") == "gateway"
    ]
    if not policies:
        return [f"{rel}: ClientTrafficPolicy/agents-headers is missing"]
    errors = []
    for policy in policies:
        spec = policy.get("spec") or {}
        removed = ((spec.get("earlyRequestHeaders") or {}).get("remove") or [])
        if removed != AGENTS_STRIPPED_HEADERS:
            errors.append(f"{rel}: ClientTrafficPolicy/agents-headers must remove the 12 identity headers")
        headers = ((spec.get("headers") or {}).get("lateResponseHeaders") or {})
        values = {}
        for item in (headers.get("set") or []) + (headers.get("add") or []):
            if isinstance(item, dict):
                values[item.get("name")] = item.get("value")
        if values.get("Strict-Transport-Security") != HSTS:
            errors.append(f"{rel}: ClientTrafficPolicy/agents-headers missing HSTS")
        refs = spec.get("targetRefs") or []
        if refs != [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "agents"}]:
            errors.append(f"{rel}: ClientTrafficPolicy/agents-headers must target Gateway agents")
    return errors


def check_agents_proxy_egress(docs, rel):
    if not rel.startswith("apps/gateway/"):
        return []
    policy = next(
        (
            d for d in docs
            if d.get("kind") == "NetworkPolicy"
            and _meta(d).get("namespace") == "gateway"
            and _meta(d).get("name") == "agents-proxy-egress"
        ),
        None,
    )
    if not policy:
        return [f"{rel}: NetworkPolicy gateway/agents-proxy-egress is missing"]
    selector = ((policy.get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {}
    errors = []
    if selector.get("gateway.networking.k8s.io/gateway-name") != "agents":
        errors.append(f"{rel}: agents-proxy-egress must select the agents gateway proxy")
    if not proxy_egress_allows(policy, "agents-chat-dev", 8080):
        errors.append(f"{rel}: agents-proxy-egress must allow agents-chat-dev TCP 8080")
    return errors


def check_hsts(docs, rel):
    policies = [
        d for d in docs
        if d.get("kind") == "ClientTrafficPolicy"
        and _meta(d).get("name") == "public-headers"
        and _meta(d).get("namespace") == "gateway"
    ]
    errors = []
    if rel.startswith("apps/gateway/") and not policies:
        errors.append(f"{rel}: ClientTrafficPolicy/public-headers is missing")
    for policy in policies:
        headers = (((policy.get("spec") or {}).get("headers") or {}).get("lateResponseHeaders") or {})
        values = {}
        for item in (headers.get("set") or []) + (headers.get("add") or []):
            if isinstance(item, dict):
                values[item.get("name")] = item.get("value")
        if values.get("Strict-Transport-Security") != HSTS:
            errors.append(f"{rel}: ClientTrafficPolicy/public-headers missing HSTS")
    return errors


def _ports(rule):
    ports = []
    for p in rule.get("ports") or []:
        ports.append((p.get("protocol", "TCP"), p.get("port")))
    return ports


def check_internet_ingress(docs, rel):
    errors = []
    for d in docs:
        if d.get("kind") != "NetworkPolicy":
            continue
        meta = _meta(d)
        ns, name = meta.get("namespace"), meta.get("name")
        for rule in (d.get("spec") or {}).get("ingress") or []:
            world = False
            for peer in rule.get("from") or []:
                ib = peer.get("ipBlock") or {}
                if ib.get("cidr") == "0.0.0.0/0":
                    world = True
            if not world:
                continue
            if ns == "gateway" and name == "gateway-internet-ingress":
                peers = rule.get("from") or []
                only_world = all(
                    set(peer) == {"ipBlock"}
                    and (peer.get("ipBlock") or {}).get("cidr") == "0.0.0.0/0"
                    and "except" not in (peer.get("ipBlock") or {})
                    for peer in peers
                )
                ports = set(_ports(rule))
                if not only_world or ports != {("TCP", 10080), ("TCP", 10443)}:
                    errors.append(f"{rel}: NetworkPolicy gateway/gateway-internet-ingress allows internet ingress outside TCP 10080 and 10443")
            else:
                errors.append(f"{rel}: NetworkPolicy {ns}/{name}: internet ingress is only allowed on gateway/gateway-internet-ingress")
    return errors


PINNED_LOAD_BALANCERS = {
    "public-gateway": ("pip-aks-infra-dev-ingress", (None, "172.206.33.34")),
    "agents-gateway": ("pip-aks-infra-dev-agents", (None,)),
}


def pinned_load_balancer(ns, name, labels, annotations, spec):
    expected = PINNED_LOAD_BALANCERS.get(name)
    if not expected or ns != "gateway":
        return False
    pip, ips = expected
    return (
        labels.get("spudossity.io/ingress-entrypoint") == "true"
        and annotations.get("service.beta.kubernetes.io/azure-pip-name") == pip
        and spec.get("loadBalancerIP") in ips
    )


def check_services(docs, rel):
    errors = []
    for d in docs:
        if d.get("kind") == "Service":
            spec = d.get("spec") or {}
            meta = _meta(d)
            ns, name = meta.get("namespace"), meta.get("name")
            if spec.get("type") == "NodePort":
                errors.append(f"{rel}: Service {ns}/{name} is NodePort")
            if spec.get("externalIPs"):
                errors.append(f"{rel}: Service {ns}/{name} sets externalIPs")
            if spec.get("type") == "LoadBalancer":
                labels = meta.get("labels") or {}
                annotations = meta.get("annotations") or {}
                if not pinned_load_balancer(ns, name, labels, annotations, spec):
                    errors.append(f"{rel}: LoadBalancer Service {ns}/{name} is not a pinned gateway Service")
        if d.get("kind") == "EnvoyProxy":
            svc = ((((d.get("spec") or {}).get("provider") or {}).get("kubernetes") or {}).get("envoyService") or {})
            proxy_name = _meta(d).get("name")
            expected_service = {"gateway": "public-gateway", "agents": "agents-gateway"}.get(proxy_name)
            expected_pip = {"gateway": "pip-aks-infra-dev-ingress", "agents": "pip-aks-infra-dev-agents"}.get(proxy_name)
            if expected_service is None or svc.get("name") != expected_service:
                errors.append(f"{rel}: EnvoyProxy {proxy_name} envoyService.name must be its pinned Service")
            if (svc.get("labels") or {}).get("spudossity.io/ingress-entrypoint") != "true":
                errors.append(f"{rel}: EnvoyProxy {proxy_name} missing label spudossity.io/ingress-entrypoint")
            if expected_pip is None or (svc.get("annotations") or {}).get("service.beta.kubernetes.io/azure-pip-name") != expected_pip:
                errors.append(f"{rel}: EnvoyProxy {proxy_name} missing its pinned azure-pip-name annotation")
            if proxy_name == "agents" and svc.get("loadBalancerIP"):
                errors.append(f"{rel}: EnvoyProxy agents loadBalancerIP must be unset")
            elif proxy_name != "agents" and svc.get("loadBalancerIP") not in (None, "172.206.33.34"):
                errors.append(f"{rel}: EnvoyProxy {proxy_name} loadBalancerIP must be 172.206.33.34 when set")
    return errors


def check_gateway_network_baseline(docs, rel):
    if not rel.startswith("apps/gateway/"):
        return []
    errors = []
    policies = {( _meta(d).get("namespace"), _meta(d).get("name")): d for d in docs if d.get("kind") == "NetworkPolicy"}
    internet = policies.get(("gateway", "gateway-internet-ingress"))
    internet_ports = set()
    if internet:
        for rule in (internet.get("spec") or {}).get("ingress") or []:
            internet_ports.update(_ports(rule))
    if internet_ports != {("TCP", 10080), ("TCP", 10443)}:
        errors.append(f"{rel}: gateway internet ingress must allow TCP 10080 and 10443")
    selfcheck = policies.get(("gateway", "allow-envoy-from-cert-manager"))
    selfcheck_spec = (selfcheck or {}).get("spec") or {}
    selfcheck_ok = (selfcheck_spec.get("podSelector") or {}) == {
        "matchLabels": {"app.kubernetes.io/name": "envoy", "app.kubernetes.io/component": "proxy"}
    } and any(
        (rule.get("from") or []) == [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "cert-manager"}}}]
        and _ports(rule) == [("TCP", 10080)]
        for rule in selfcheck_spec.get("ingress") or []
    )
    if not selfcheck_ok:
        errors.append(f"{rel}: gateway Envoy ingress from cert-manager on TCP 10080 is missing")
    solver = policies.get(("gateway", "allow-solver-from-envoy"))
    if not solver or not _policy_allows_port(solver, "ingress", 8089):
        errors.append(f"{rel}: gateway solver ingress on TCP 8089 from Envoy proxy pods is missing")
    egress = policies.get(("gateway", "envoy-egress"))
    if not egress or not _policy_allows_port(egress, "egress", 18000):
        errors.append(f"{rel}: gateway egress to envoy-gateway-system on TCP 18000 is missing")
    ctrl = policies.get(("envoy-gateway-system", "envoy-gateway-controller-ingress"))
    if not ctrl or not _policy_allows_port(ctrl, "ingress", 18000):
        errors.append(f"{rel}: controller ingress on TCP 18000 is missing")
    for port in (9443, 19001):
        if not ctrl or not _policy_allows_port(ctrl, "ingress", port):
            errors.append(f"{rel}: controller ingress on TCP {port} is missing")
    return errors


def _policy_allows_port(policy, direction, port):
    for rule in (policy.get("spec") or {}).get(direction) or []:
        for p in rule.get("ports") or []:
            if p.get("port") == port and p.get("protocol", "TCP") == "TCP":
                return True
    return False


def check_addon_cilium(rel, docs):
    errors = []
    for d in docs:
        if d.get("kind") in ("CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"):
            errors += check_cilium(rel, d)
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

    addon_dirs = sorted(
        p for p in glob.glob(os.path.join(root, "apps", "*", "overlays", cluster))
        if os.path.isdir(p)
    )
    kustomization_names = ("kustomization.yaml", "kustomization.yml", "Kustomization")
    missing = [
        os.path.relpath(p, root)
        for p in addon_dirs
        if not any(os.path.isfile(os.path.join(p, name)) for name in kustomization_names)
    ]
    if missing:
        return fail("add-on overlay directories have no kustomization file: " + ", ".join(missing))
    addon_overlays = sorted(
        p for p in addon_dirs
        if any(os.path.isfile(os.path.join(p, name)) for name in kustomization_names)
    )
    if not addon_overlays:
        return fail(f"no apps/*/overlays/{cluster} found")

    objects = []
    checked = []
    custom_failed = 0
    exposed_prefixes = []
    exposed_routes = []
    proxy_egress = None
    agents_proxy_egress = None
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
        np_errors += check_services(docs, rel)
        np_errors += check_internet_ingress(docs, rel)
        for route in [d for d in docs if d.get("kind") == "HTTPRoute"]:
            np_errors += check_httproute(route, app, docs, rel)
        if np_errors:
            for e in np_errors:
                fail(e)
            custom_failed = 1
        pods = sum(1 for d in docs if d.get("kind") == "Pod")
        print(f"{rel}: {len(docs)} objects ({pods} Pods)")
        objects += docs
        checked.append(rel)
        for route in [d for d in docs if d.get("kind") == "HTTPRoute" and not is_platform_redirect(route)]:
            exposed_prefixes.append((app, route_prefixes(route), rel))
            exposed_routes.append((route, rel))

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
        addon_errors = check_services(docs, rel)
        addon_errors += check_internet_ingress(docs, rel)
        addon_errors += check_addon_cilium(rel, docs)
        addon_errors += check_hsts(docs, rel)
        addon_errors += check_agents_headers(docs, rel)
        addon_errors += check_agents_proxy_egress(docs, rel)
        addon_errors += check_gateway_network_baseline(docs, rel)
        if rel.startswith("apps/gateway/"):
            proxy_egress = next(
                (
                    d for d in docs
                    if d.get("kind") == "NetworkPolicy"
                    and _meta(d).get("namespace") == "gateway"
                    and _meta(d).get("name") == "envoy-egress"
                ),
                None,
            )
            agents_proxy_egress = next(
                (
                    d for d in docs
                    if d.get("kind") == "NetworkPolicy"
                    and _meta(d).get("namespace") == "gateway"
                    and _meta(d).get("name") == "agents-proxy-egress"
                ),
                None,
            )
        for route in [d for d in docs if d.get("kind") == "HTTPRoute"]:
            addon_errors += check_httproute(route, None, docs, rel)
        if addon_errors:
            for e in addon_errors:
                fail(e)
            custom_failed = 1
        pods = sum(1 for d in docs if d.get("kind") == "Pod")
        print(f"{rel}: {len(docs)} objects ({pods} Pods)")
        objects += docs
        addon_checked.append(rel)

    overlap_errors = []
    flat = [(app, prefix, rel) for app, prefixes, rel in exposed_prefixes for prefix in prefixes if prefix != "/"]
    for i, (app_a, a, rel_a) in enumerate(flat):
        for app_b, b, rel_b in flat[i + 1:]:
            if prefixes_overlap(a, b):
                overlap_errors.append(f"HTTPRoute prefixes overlap: {a} ({rel_a}) and {b} ({rel_b})")
    if overlap_errors:
        for e in overlap_errors:
            fail(e)
        custom_failed = 1

    egress_errors = check_proxy_egress_for_routes(proxy_egress, exposed_routes, agents_proxy_egress)
    if egress_errors:
        for e in egress_errors:
            fail(e)
        custom_failed = 1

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
    return custom_failed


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
