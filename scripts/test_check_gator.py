"""Tests for the NetworkPolicy guard in scripts/check-gator.py (run: python -m unittest scripts/test_check_gator.py)."""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("check_gator", os.path.join(HERE, "check-gator.py"))
check_gator = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_gator)

NS = "app-dev"
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
HTTPS = [{"protocol": "TCP", "port": 443}]


def pod(name, labels=None):
    return {"kind": "Pod", "metadata": {"name": name, "namespace": NS, "labels": labels or {"app": name}}}


def policy(name="np", selector=None, types=("Ingress", "Egress"), ingress=None, egress=None):
    spec = {"podSelector": {} if selector is None else selector}
    if types is not None:
        spec["policyTypes"] = list(types)
    if ingress is not None:
        spec["ingress"] = ingress
    if egress is not None:
        spec["egress"] = egress
    return {"kind": "NetworkPolicy", "metadata": {"name": name, "namespace": NS}, "spec": spec}


def ns_peer(name, **extra):
    return {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": name}}, **extra}


def errors(*docs):
    return check_gator.check_network_policies("overlay", list(docs))


class NetworkPolicyGuard(unittest.TestCase):
    # 1
    def test_uncovered_pod_fails(self):
        errs = errors(pod("a"), pod("b"), policy(selector={"matchLabels": {"app": "a"}}))
        self.assertEqual(len(errs), 2)
        self.assertTrue(all("Pod b" in e for e in errs))

    # 2
    def test_allow_all_empty_rule_fails(self):
        self.assertTrue(errors(pod("a"), policy(ingress=[{}])))
        self.assertTrue(errors(pod("a"), policy(egress=[{}])))

    # 3
    def test_unrestricted_0_0_0_0_egress_fails(self):
        no_except = [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": HTTPS}]
        no_ports = [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": PRIVATE}}]}]
        bare = [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]
        for egress in (no_except, no_ports, bare):
            self.assertTrue(errors(pod("a"), policy(egress=egress)), egress)

    # 4
    def test_missing_egress_policy_type_fails(self):
        errs = errors(pod("a"), policy(types=["Ingress"]))
        self.assertEqual(len(errs), 1)
        self.assertIn("no Egress", errs[0])

    # 5
    def test_covered_pod_with_valid_443_egress_passes(self):
        internet = [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": PRIVATE}}], "ports": HTTPS}]
        self.assertEqual(errors(pod("a"), policy(egress=internet)), [])
        self.assertEqual(errors(pod("a"), policy()), [])
        self.assertEqual(errors(pod("a"), policy(selector={"matchLabels": {"app": "a"}}, egress=internet)), [])
        same_ns = [{"from": [{"podSelector": {}}]}]
        self.assertEqual(errors(pod("a"), policy(ingress=same_ns)), [])

    # 6
    def test_empty_namespace_selector_fails_ingress_and_egress(self):
        peers = [
            {"namespaceSelector": {}},
            {"namespaceSelector": {}, "podSelector": {}},
            {"namespaceSelector": {}, "podSelector": {"matchLabels": {"app": "x"}}},
        ]
        for peer in peers:
            self.assertTrue(errors(pod("a"), policy(ingress=[{"from": [peer]}])), peer)
            self.assertTrue(errors(pod("a"), policy(egress=[{"to": [peer]}])), peer)

    # 7
    def test_ingress_0_0_0_0_fails(self):
        alone = {"ipBlock": {"cidr": "0.0.0.0/0"}}
        excepted = {"ipBlock": {"cidr": "0.0.0.0/0", "except": PRIVATE}}
        self.assertTrue(errors(pod("a"), policy(ingress=[{"from": [alone]}])))
        self.assertTrue(errors(pod("a"), policy(ingress=[{"from": [excepted], "ports": HTTPS}])))

    # 8
    def test_namespace_selector_match_expressions_fails(self):
        peer = {
            "namespaceSelector": {
                "matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "Exists"}]
            }
        }
        self.assertTrue(errors(pod("a"), policy(ingress=[{"from": [peer]}])))
        self.assertTrue(errors(pod("a"), policy(egress=[{"to": [peer]}])))

    # 9
    def test_split_slash_1_cidr_fails(self):
        peers = [{"ipBlock": {"cidr": "0.0.0.0/1"}}, {"ipBlock": {"cidr": "128.0.0.0/1"}}]
        self.assertEqual(len(errors(pod("a"), policy(ingress=[{"from": peers}]))), 2)
        self.assertEqual(len(errors(pod("a"), policy(egress=[{"to": peers}]))), 2)

    # 10
    def test_template_dns_and_otel_peers_pass(self):
        egress = [
            {
                "to": [ns_peer("kube-system")],
                "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
            },
            {
                "to": [
                    ns_peer(
                        "observability",
                        podSelector={"matchLabels": {"app.kubernetes.io/name": "otel-collector-cluster-collector"}},
                    )
                ],
                "ports": [{"protocol": "TCP", "port": 4317}],
            },
        ]
        self.assertEqual(errors(pod("a"), policy(name="default-deny", egress=egress)), [])

    # extras
    def test_rule_with_no_peers_and_ipv6_fail(self):
        self.assertTrue(errors(pod("a"), policy(ingress=[{"from": []}])))
        self.assertTrue(errors(pod("a"), policy(ingress=[{"ports": HTTPS}])))
        self.assertTrue(errors(pod("a"), policy(egress=[{"to": [{"ipBlock": {"cidr": "::/0"}}]}])))

    def test_implicit_policy_types_without_egress_is_uncovered_for_egress(self):
        errs = errors(pod("a"), policy(types=None))
        self.assertEqual(len(errs), 1)
        self.assertIn("no Egress", errs[0])

    def test_template_networkpolicy_file_passes_guard(self):
        import yaml

        path = os.path.join(HERE, "..", "workloads", "_template", "base", "networkpolicy.yaml")
        with open(path) as f:
            np = yaml.safe_load(f)
        np["metadata"]["namespace"] = NS
        self.assertEqual(errors(pod("a"), np), [])


def cnp(spec_key="specs", **spec):
    body = {"endpointSelector": {"matchLabels": {"app": "x"}}, **spec}
    body = [body] if spec_key == "specs" else body
    return {"kind": "CiliumNetworkPolicy", "metadata": {"name": "c", "namespace": NS}, spec_key: body}


APISERVER = {"toEntities": ["kube-apiserver"], "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}]}


class CiliumGuard(unittest.TestCase):
    def test_real_cnp_shape_passes(self):
        self.assertEqual(errors(cnp(egress=[APISERVER])), [])
        self.assertEqual(errors(cnp("spec", egress=[APISERVER])), [])

    def test_real_workload_cnp_files_pass(self):
        import yaml

        for app in ("agent-registry", "mcp-gateway"):
            with open(os.path.join(HERE, "..", "workloads", app, "base", "ciliumnetworkpolicy.yaml")) as f:
                self.assertEqual(errors(yaml.safe_load(f)), [], app)

    def test_clusterwide_cnp_fails(self):
        doc = {"kind": "CiliumClusterwideNetworkPolicy", "metadata": {"name": "c"}, "specs": []}
        self.assertTrue(errors(doc))

    def test_cnp_ingress_fails(self):
        self.assertTrue(errors(cnp(egress=[APISERVER], ingress=[{"fromEntities": ["all"]}])))

    def test_cnp_other_entities_fail(self):
        for ent in ("world", "all", "cluster", "host", "remote-node"):
            self.assertTrue(errors(cnp(egress=[{**APISERVER, "toEntities": [ent]}])), ent)
        self.assertTrue(errors(cnp(egress=[{**APISERVER, "toEntities": ["kube-apiserver", "world"]}])))

    def test_cnp_other_peer_kinds_fail(self):
        for key, val in (
            ("toCIDR", ["0.0.0.0/0"]),
            ("toCIDRSet", [{"cidr": "0.0.0.0/0"}]),
            ("toFQDNs", [{"matchName": "a.com"}]),
            ("toServices", [{"k8sService": {}}]),
            ("toEndpoints", [{}]),
        ):
            self.assertTrue(errors(cnp(egress=[{**APISERVER, key: val}])), key)
            self.assertTrue(errors(cnp(egress=[{"toPorts": APISERVER["toPorts"], key: val}])), key)

    def test_cnp_other_ports_or_protocols_fail(self):
        for ports in (
            [{"port": "80", "protocol": "TCP"}],
            [{"port": "443", "protocol": "UDP"}],
            [{"port": "443", "protocol": "ANY"}],
            [{"port": "443"}],
            [],
        ):
            self.assertTrue(errors(cnp(egress=[{**APISERVER, "toPorts": [{"ports": ports}]}])), ports)
        self.assertTrue(errors(cnp(egress=[{"toEntities": ["kube-apiserver"]}])))

    def test_cnp_unknown_fields_fail(self):
        self.assertTrue(errors(cnp(egress=[APISERVER], enableDefaultDeny={"egress": False})))
        self.assertTrue(errors(cnp(egress=[{**APISERVER, "icmps": []}])))
        doc = cnp(egress=[APISERVER])
        doc["extra"] = 1
        self.assertTrue(errors(doc))

    def test_empty_specs_fails_even_with_valid_spec(self):
        doc = cnp("spec", egress=[APISERVER])
        doc["specs"] = []
        self.assertTrue(any("non-empty" in e for e in errors(doc)), errors(doc))
        self.assertTrue(errors({**cnp(egress=[APISERVER]), "specs": []}))

    def test_bad_second_specs_entry_fails(self):
        doc = cnp(egress=[APISERVER])
        doc["specs"].append({"endpointSelector": {"matchLabels": {"app": "x"}}, "egress": [{"toEntities": ["world"]}]})
        self.assertTrue(errors(doc))

    def test_spec_and_specs_together_are_both_checked(self):
        good = cnp("spec", egress=[APISERVER])
        good["specs"] = cnp(egress=[APISERVER])["specs"]
        self.assertEqual(errors(good), [])
        bad = cnp("spec", egress=[{"toEntities": ["world"]}])
        bad["specs"] = cnp(egress=[APISERVER])["specs"]
        self.assertTrue(errors(bad))

    def test_ingress_deny_fails(self):
        self.assertTrue(errors(cnp(egress=[APISERVER], ingressDeny=[{"fromEntities": ["all"]}])))

    def test_cnp_without_egress_fails(self):
        self.assertTrue(errors(cnp()))
        self.assertTrue(errors(cnp(egress=[])))


class SelectorKeys(unittest.TestCase):
    def test_unknown_selector_key_does_not_cover_pod(self):
        errs = errors(pod("p"), policy(selector={"matchLabel": {"app": "nobody"}}))
        self.assertIn("overlay: Pod p has no Ingress NetworkPolicy", errs)
        self.assertIn("overlay: Pod p has no Egress NetworkPolicy", errs)
        self.assertFalse(check_gator.selector_matches({"matchLabel": {"a": "b"}}, {}))


def games_route(namespace="games-dev", path="/games/", rewrite=False):
    filters = [{"type": "ResponseHeaderModifier", "responseHeaderModifier": {"set": [
        {"name": "X-Content-Type-Options", "value": "nosniff"},
        {"name": "X-Frame-Options", "value": "DENY"},
        {"name": "Referrer-Policy", "value": "no-referrer"},
    ]}}]
    if rewrite:
        filters.insert(0, {"type": "URLRewrite", "urlRewrite": {
            "path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/"}}})
    return {
        "kind": "HTTPRoute",
        "metadata": {"name": "games", "namespace": namespace, "labels": {"spudossity.io/expose": "true"}},
        "spec": {
            "parentRefs": [{"name": "public", "namespace": "gateway", "sectionName": "https"}],
            "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": path}}], "filters": filters,
                       "backendRefs": [{"name": "games", "port": 8080}]}],
        },
    }


def gateway_policy(namespace):
    return {"kind": "NetworkPolicy", "metadata": {"name": "allow-gateway", "namespace": namespace},
            "spec": {"ingress": [{"from": [{"namespaceSelector": {
                "matchLabels": {"kubernetes.io/metadata.name": "gateway"}}}]}]}}


class GamesRouteException(unittest.TestCase):
    def errs(self, route, app="games"):
        return check_gator.check_httproute(route, app, [gateway_policy(route["metadata"]["namespace"])], "fixture")

    def test_games_route_without_rewrite_is_accepted(self):
        self.assertEqual(self.errs(games_route()), [])

    def test_games_route_without_trailing_slash_is_accepted(self):
        self.assertEqual(self.errs(games_route(path="/games")), [])

    def test_games_route_with_rewrite_is_rejected(self):
        self.assertTrue(any("must not use URLRewrite" in e for e in self.errs(games_route(rewrite=True))))

    def test_other_app_without_rewrite_is_rejected(self):
        route = games_route(namespace="orchestrator-dev", path="/orchestrator")
        self.assertTrue(any("missing URLRewrite" in e for e in self.errs(route, app="orchestrator")))

    def test_games_name_in_another_namespace_keeps_rewrite_requirement(self):
        route = games_route(namespace="other-dev")
        self.assertTrue(any("missing URLRewrite" in e for e in self.errs(route)))

    def test_games_route_other_path_is_rejected(self):
        self.assertTrue(any("path must be" in e for e in self.errs(games_route(path="/games/sudoku"))))

    def test_games_route_still_requires_security_headers(self):
        route = games_route()
        route["spec"]["rules"][0]["filters"] = []
        self.assertTrue(any("response header" in e for e in self.errs(route)))


if __name__ == "__main__":
    unittest.main()
