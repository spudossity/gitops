"""Ingress checks for gitops#245 (tests 1-28 and the gateway NetworkPolicy baseline)."""
import copy
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_gator", HERE / "check-gator.py")
cg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cg)

APP = "orchestrator"


def valid_route():
    return {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {
            "name": APP,
            "namespace": APP + "-dev",
            "labels": {"spudossity.io/expose": "true"},
        },
        "spec": {
            "parentRefs": [{"name": "public", "namespace": "gateway", "sectionName": "https"}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/" + APP}}],
                "filters": [
                    {"type": "URLRewrite", "urlRewrite": {"path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/"}}},
                    {"type": "ResponseHeaderModifier", "responseHeaderModifier": {"set": [
                        {"name": "X-Content-Type-Options", "value": "nosniff"},
                        {"name": "X-Frame-Options", "value": "DENY"},
                        {"name": "Referrer-Policy", "value": "no-referrer"},
                    ]}},
                ],
            }],
        },
    }


def gateway_ingress_policy():
    return {
        "kind": "NetworkPolicy",
        "metadata": {"name": "allow-gateway", "namespace": APP + "-dev"},
        "spec": {"ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "gateway"}}}]}]},
    }


def route_errors(route, docs=None, app=APP):
    return cg.check_httproute(route, app, docs if docs is not None else [gateway_ingress_policy()], "fixture")


class IngressRouteTests(unittest.TestCase):
    def test_ingress_01_httproute_without_opt_in(self):
        route = valid_route()
        route["metadata"]["labels"].pop("spudossity.io/expose")
        self.assertTrue(route_errors(route))

    def test_ingress_02_httproute_opt_in_false(self):
        route = valid_route()
        route["metadata"]["labels"]["spudossity.io/expose"] = "false"
        self.assertTrue(route_errors(route))

    def test_ingress_03_httproute_other_gateway(self):
        route = valid_route()
        route["spec"]["parentRefs"] = [{"name": "other", "namespace": "gateway", "sectionName": "https"}]
        self.assertTrue(route_errors(route))

    def test_ingress_04_httproute_http_listener(self):
        route = valid_route()
        route["spec"]["parentRefs"][0]["sectionName"] = "http"
        self.assertTrue(route_errors(route))

    def test_ingress_05_httproute_hostnames_set(self):
        route = valid_route()
        route["spec"]["hostnames"] = ["example.com"]
        self.assertTrue(route_errors(route))

    def test_ingress_06_httproute_missing_security_header(self):
        route = valid_route()
        headers = route["spec"]["rules"][0]["filters"][1]["responseHeaderModifier"]["set"]
        route["spec"]["rules"][0]["filters"][1]["responseHeaderModifier"]["set"] = [h for h in headers if h["name"] != "X-Frame-Options"]
        self.assertTrue(route_errors(route))

    def test_ingress_07_httproute_without_app_ingress_policy(self):
        self.assertTrue(route_errors(valid_route(), docs=[]))

    def test_ingress_08_valid_opted_in_httproute(self):
        self.assertEqual(route_errors(valid_route()), [])

    def test_ingress_14_platform_http_redirect(self):
        docs = cg.expand(cg.render(str(ROOT / "apps/gateway/overlays/aks-eastus2-01")), "gateway")
        route = next(d for d in docs if d.get("kind") == "HTTPRoute" and d["metadata"]["name"] == "https-redirect")
        self.assertEqual(cg.check_httproute(route, None, docs, "gateway"), [])

    def test_ingress_21_httproute_root_prefix(self):
        route = valid_route()
        route["spec"]["rules"][0]["matches"][0]["path"]["value"] = "/"
        self.assertTrue(route_errors(route))

    def test_ingress_22_httproute_no_matches(self):
        route = valid_route()
        route["spec"]["rules"][0]["matches"] = []
        self.assertTrue(route_errors(route))

    def test_ingress_23_httproute_regex_path(self):
        route = valid_route()
        route["spec"]["rules"][0]["matches"][0]["path"] = {"type": "RegularExpression", "value": "/orchestrator.*"}
        self.assertTrue(route_errors(route))

    def test_ingress_24_httproute_other_app_prefix(self):
        route = valid_route()
        route["spec"]["rules"][0]["matches"][0]["path"]["value"] = "/specialist"
        self.assertTrue(route_errors(route))

    def test_ingress_25_overlapping_prefixes(self):
        self.assertTrue(cg.prefixes_overlap("/orch", "/orchestrator"))
        self.assertTrue(cg.prefixes_overlap("/orchestrator", "/orchestrator"))

    def test_ingress_26_missing_prefix_rewrite(self):
        route = valid_route()
        route["spec"]["rules"][0]["filters"] = [f for f in route["spec"]["rules"][0]["filters"] if f["type"] != "URLRewrite"]
        self.assertTrue(route_errors(route))

    def test_ingress_27_missing_gateway_hsts(self):
        policy = {
            "kind": "ClientTrafficPolicy",
            "metadata": {"name": "public-headers", "namespace": "gateway"},
            "spec": {"headers": {"lateResponseHeaders": {"set": []}}},
        }
        self.assertTrue(cg.check_hsts([policy], "gateway"))
        policy["spec"]["headers"]["lateResponseHeaders"]["set"] = [
            {"name": "Strict-Transport-Security", "value": cg.HSTS}
        ]
        self.assertEqual(cg.check_hsts([policy], "gateway"), [])


class IngressNetworkAndServiceTests(unittest.TestCase):
    def internet_policy(self, namespace="gateway", name="gateway-internet-ingress", ports=(10080, 10443)):
        return {
            "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {"ingress": [{
                "from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                "ports": [{"protocol": "TCP", "port": p} for p in ports],
            }]},
        }

    def test_ingress_09_gateway_internet_ingress_10080_10443(self):
        self.assertEqual(cg.check_internet_ingress([self.internet_policy()], "gateway"), [])

    def test_ingress_10_gateway_internet_ingress_extra_port(self):
        self.assertTrue(cg.check_internet_ingress([self.internet_policy(ports=(10080, 10443, 8080))], "gateway"))

    def test_ingress_11_internet_ingress_other_namespace(self):
        self.assertTrue(cg.check_internet_ingress([self.internet_policy(namespace="orchestrator-dev")], "other"))

    def test_ingress_12_internet_ingress_other_policy(self):
        self.assertTrue(cg.check_internet_ingress([self.internet_policy(name="other")], "gateway"))

    def svc(self, namespace, name, typ="ClusterIP", labels=None, external=None):
        spec = {"type": typ}
        if external:
            spec["externalIPs"] = external
        return {"kind": "Service", "metadata": {"name": name, "namespace": namespace, "labels": labels or {}}, "spec": spec}

    def test_ingress_13_loadbalancer_in_workload_namespace(self):
        self.assertTrue(cg.check_services([self.svc("orchestrator-dev", "app", "LoadBalancer")], "workload"))

    def test_ingress_15_second_loadbalancer_in_gateway(self):
        self.assertTrue(cg.check_services([self.svc("gateway", "other", "LoadBalancer", {"spudossity.io/ingress-entrypoint": "true"})], "gateway"))

    def test_ingress_16_pinned_loadbalancer_passes(self):
        svc = self.svc("gateway", "public-gateway", "LoadBalancer", {"spudossity.io/ingress-entrypoint": "true"})
        svc["metadata"]["annotations"] = {"service.beta.kubernetes.io/azure-pip-name": "pip-aks-infra-dev-ingress"}
        self.assertEqual(cg.check_services([svc], "gateway"), [])

    def test_ingress_17_pinned_loadbalancer_without_label(self):
        self.assertTrue(cg.check_services([self.svc("gateway", "public-gateway", "LoadBalancer")], "gateway"))

    def test_ingress_18_nodeport_workload_namespace(self):
        self.assertTrue(cg.check_services([self.svc("orchestrator-dev", "app", "NodePort")], "workload"))

    def test_ingress_19_nodeport_kube_system(self):
        self.assertTrue(cg.check_services([self.svc("kube-system", "app", "NodePort")], "kube-system"))

    def test_ingress_20_service_external_ips(self):
        self.assertTrue(cg.check_services([self.svc("orchestrator-dev", "app", external=["203.0.113.10"])], "workload"))


    def test_ingress_27_missing_public_headers_fails(self):
        self.assertTrue(cg.check_hsts([], "apps/gateway/overlays/aks-eastus2-01"))

    def test_public_gateway_missing_pip_annotation_fails(self):
        svc = self.svc("gateway", "public-gateway", "LoadBalancer", {"spudossity.io/ingress-entrypoint": "true"})
        self.assertTrue(cg.check_services([svc], "gateway"))

    def test_public_gateway_pip_annotation_passes(self):
        svc = self.svc("gateway", "public-gateway", "LoadBalancer", {"spudossity.io/ingress-entrypoint": "true"})
        svc["metadata"]["annotations"] = {"service.beta.kubernetes.io/azure-pip-name": "pip-aks-infra-dev-ingress"}
        self.assertEqual(cg.check_services([svc], "gateway"), [])

    def test_public_gateway_wrong_loadbalancerip_fails(self):
        svc = self.svc("gateway", "public-gateway", "LoadBalancer", {"spudossity.io/ingress-entrypoint": "true"})
        svc["metadata"]["annotations"] = {"service.beta.kubernetes.io/azure-pip-name": "pip-aks-infra-dev-ingress"}
        svc["spec"]["loadBalancerIP"] = "203.0.113.10"
        self.assertTrue(cg.check_services([svc], "gateway"))

    def test_public_gateway_matching_loadbalancerip_passes(self):
        svc = self.svc("gateway", "public-gateway", "LoadBalancer", {"spudossity.io/ingress-entrypoint": "true"})
        svc["metadata"]["annotations"] = {"service.beta.kubernetes.io/azure-pip-name": "pip-aks-infra-dev-ingress"}
        svc["spec"]["loadBalancerIP"] = "172.206.33.34"
        self.assertEqual(cg.check_services([svc], "gateway"), [])

    def test_ingress_28_cnp_world_ingress_fails(self):
        cnp = {
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {"name": "world", "namespace": "gateway"},
            "spec": {"endpointSelector": {}, "ingress": [{"fromEntities": ["world"]}]},
        }
        self.assertTrue(cg.check_addon_cilium("apps/gateway/overlays/aks-eastus2-01", [cnp]))


class GatewayBaselineTests(unittest.TestCase):
    def rendered(self):
        return cg.expand(cg.render(str(ROOT / "apps/gateway/overlays/aks-eastus2-01")), "gateway")

    def test_solver_ingress_8089(self):
        docs = self.rendered()
        self.assertEqual(cg.check_gateway_network_baseline(docs, "apps/gateway/overlays/aks-eastus2-01"), [])
        docs = [d for d in docs if not (d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "allow-solver-from-envoy")]
        self.assertTrue(any("8089" in e for e in cg.check_gateway_network_baseline(docs, "apps/gateway/overlays/aks-eastus2-01")))

    def test_envoy_ingress_from_cert_manager_10080(self):
        rel = "apps/gateway/overlays/aks-eastus2-01"
        docs = self.rendered()
        self.assertEqual(cg.check_gateway_network_baseline(docs, rel), [])
        missing = [d for d in docs if not (d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "allow-envoy-from-cert-manager")]
        self.assertTrue(any("cert-manager on TCP 10080" in e for e in cg.check_gateway_network_baseline(missing, rel)))
        mutated = copy.deepcopy(docs)
        policy = next(d for d in mutated if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "allow-envoy-from-cert-manager")
        policy["spec"]["ingress"][0]["ports"] = [{"protocol": "TCP", "port": 10443}]
        self.assertTrue(any("cert-manager on TCP 10080" in e for e in cg.check_gateway_network_baseline(mutated, rel)))

    def test_xds_egress_18000(self):
        docs = self.rendered()
        docs = [d for d in docs if not (d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "envoy-egress")]
        self.assertTrue(any("18000" in e for e in cg.check_gateway_network_baseline(docs, "apps/gateway/overlays/aks-eastus2-01")))

    def test_controller_ingress_9443_and_19001(self):
        docs = self.rendered()
        ctrl = next(d for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "envoy-gateway-controller-ingress")
        for port in (9443, 19001):
            mutated = copy.deepcopy(docs)
            policy = next(d for d in mutated if d is not None and d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "envoy-gateway-controller-ingress")
            for rule in policy["spec"]["ingress"]:
                rule["ports"] = [p for p in rule.get("ports") or [] if p.get("port") != port]
            errors = cg.check_gateway_network_baseline(mutated, "apps/gateway/overlays/aks-eastus2-01")
            self.assertTrue(any(str(port) in e for e in errors), errors)
        self.assertTrue(ctrl)


    def test_shifted_listener_ports_10080_10443(self):
        docs = self.rendered()
        policy = next(d for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "gateway-internet-ingress")
        ports = {p["port"] for rule in policy["spec"]["ingress"] for p in rule["ports"]}
        self.assertEqual(ports, {10080, 10443})
        self.assertEqual(cg.check_internet_ingress(docs, "apps/gateway/overlays/aks-eastus2-01"), [])
        mutated = copy.deepcopy(docs)
        policy = next(d for d in mutated if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "gateway-internet-ingress")
        for rule in policy["spec"]["ingress"]:
            for port in rule["ports"]:
                if port["port"] == 10080:
                    port["port"] = 80
                elif port["port"] == 10443:
                    port["port"] = 443
        self.assertTrue(cg.check_internet_ingress(mutated, "apps/gateway/overlays/aks-eastus2-01"))
        self.assertTrue(any("10080" in e for e in cg.check_gateway_network_baseline(mutated, "apps/gateway/overlays/aks-eastus2-01")))

    def test_dns_egress_scoped_to_kube_dns(self):
        docs = self.rendered()
        policy = next(d for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "envoy-egress")
        dns = policy["spec"]["egress"][0]["to"][0]
        self.assertEqual(dns["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "kube-system")
        self.assertEqual(dns["podSelector"]["matchLabels"]["k8s-app"], "kube-dns")


class ProxyEgressTests(unittest.TestCase):
    def route_with_backend(self):
        route = valid_route()
        route["spec"]["rules"][0]["backendRefs"] = [{"name": "orchestrator", "port": 8080}]
        return route

    def egress(self, namespace=None, port=8080):
        rules = []
        if namespace:
            rules.append({
                "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}}}],
                "ports": [{"protocol": "TCP", "port": port}],
            })
        return {
            "kind": "NetworkPolicy",
            "metadata": {"name": "envoy-egress", "namespace": "gateway"},
            "spec": {"egress": rules},
        }

    def test_httproute_backend_without_proxy_egress_fails(self):
        errors = cg.check_proxy_egress_for_routes(self.egress(), [(self.route_with_backend(), "workloads/orchestrator")])
        self.assertTrue(any("no matching gateway/envoy-egress" in e for e in errors), errors)

    def test_httproute_backend_with_proxy_egress_passes(self):
        errors = cg.check_proxy_egress_for_routes(
            self.egress("orchestrator-dev", 8080),
            [(self.route_with_backend(), "workloads/orchestrator")],
        )
        self.assertEqual(errors, [])

    def test_httproute_backend_wrong_egress_port_fails(self):
        errors = cg.check_proxy_egress_for_routes(
            self.egress("orchestrator-dev", 9090),
            [(self.route_with_backend(), "workloads/orchestrator")],
        )
        self.assertTrue(errors)


class CapitalKustomizationTests(unittest.TestCase):
    def test_addon_overlay_named_Kustomization_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(ROOT / "apps", Path(tmp) / "apps")
            shutil.copytree(ROOT / "workloads", Path(tmp) / "workloads")
            for name in ("policies", "clusters"):
                src = ROOT / name
                if src.exists():
                    shutil.copytree(src, Path(tmp) / name)
            src = Path(tmp) / "apps/temporal/overlays/aks-eastus2-01/kustomization.yaml"
            src.rename(src.with_name("Kustomization"))
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/check-gator.py"), "gator-not-needed", tmp],
                cwd=ROOT, capture_output=True, text=True,
            )
            out = proc.stdout + proc.stderr
            # The overlay is printed before gator runs, so this does not need the gator binary.
            self.assertIn("apps/temporal/overlays/aks-eastus2-01:", out)
            self.assertNotIn("no kustomization file", out)


class MissingKustomizationTests(unittest.TestCase):
    def test_addon_overlay_without_kustomization_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(ROOT / "apps", Path(tmp) / "apps")
            shutil.copytree(ROOT / "workloads", Path(tmp) / "workloads")
            target = Path(tmp) / "apps/temporal/overlays/aks-eastus2-01/kustomization.yaml"
            target.unlink()
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/check-gator.py"), "gator-not-needed", tmp],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertIn("no kustomization file", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()


class AgentsIngressTests(unittest.TestCase):
    def rendered(self):
        return cg.expand(cg.render(str(ROOT / "apps/gateway/overlays/aks-eastus2-01")), "gateway")

    def test_agents_gateway_pin_passes_and_swapped_pip_fails(self):
        ok = {"kind": "Service", "metadata": {"name": "agents-gateway", "namespace": "gateway", "labels": {"spudossity.io/ingress-entrypoint": "true"}, "annotations": {"service.beta.kubernetes.io/azure-pip-name": "pip-aks-infra-dev-agents"}}, "spec": {"type": "LoadBalancer"}}
        self.assertEqual(cg.check_services([ok], "gateway"), [])
        swapped = copy.deepcopy(ok)
        swapped["metadata"]["annotations"]["service.beta.kubernetes.io/azure-pip-name"] = "pip-aks-infra-dev-ingress"
        self.assertTrue(cg.check_services([swapped], "gateway"))
        third = copy.deepcopy(ok)
        third["metadata"]["name"] = "other-gateway"
        self.assertTrue(cg.check_services([third], "gateway"))

    def test_agents_headers_missing_chat_id_fails(self):
        docs = self.rendered()
        rel = "apps/gateway/overlays/aks-eastus2-01"
        self.assertEqual(cg.check_agents_headers(docs, rel), [])
        mutated = copy.deepcopy(docs)
        policy = next(d for d in mutated if d.get("kind") == "ClientTrafficPolicy" and d["metadata"]["name"] == "agents-headers")
        policy["spec"]["earlyRequestHeaders"]["remove"] = [h for h in policy["spec"]["earlyRequestHeaders"]["remove"] if h != "X-OpenWebUI-Chat-Id"]
        self.assertTrue(cg.check_agents_headers(mutated, rel))

    def test_agents_chat_route_root_path_allowed(self):
        route = {
            "kind": "HTTPRoute",
            "metadata": {"name": "agents-chat", "namespace": "agents-chat-dev", "labels": {"spudossity.io/expose": "true"}},
            "spec": {
                "parentRefs": [{"name": "agents", "namespace": "gateway", "sectionName": "https"}],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                    "filters": [{"type": "ResponseHeaderModifier", "responseHeaderModifier": {"set": [
                        {"name": "X-Content-Type-Options", "value": "nosniff"},
                        {"name": "X-Frame-Options", "value": "DENY"},
                        {"name": "Referrer-Policy", "value": "no-referrer"},
                    ]}}],
                    "backendRefs": [{"name": "open-webui", "port": 8080}],
                }],
            },
        }
        docs = [{"kind": "NetworkPolicy", "metadata": {"name": "allow-gateway", "namespace": "agents-chat-dev"}, "spec": {"ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "gateway"}}}]}]}}]
        self.assertEqual(cg.check_httproute(route, "agents-chat", docs, "workloads/agents-chat"), [])
