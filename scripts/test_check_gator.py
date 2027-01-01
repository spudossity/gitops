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


if __name__ == "__main__":
    unittest.main()
