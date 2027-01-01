import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


class GatewayTest(unittest.TestCase):
    def test_certgen_sync_hook_runs_before_controller(self):
        for directory in ("apps/gateway/base", "apps/gateway/overlays/aks-eastus2-01"):
            with self.subTest(directory=directory):
                rendered = subprocess.run(
                    ["kubectl", "kustomize", str(ROOT / directory)],
                    check=True, capture_output=True, text=True,
                ).stdout
                docs = [d for d in yaml.load_all(rendered, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) if d]
                jobs = [d for d in docs if d["kind"] == "Job" and d["metadata"]["name"] == "envoy-gateway-gateway-helm-certgen"]
                self.assertEqual(len(jobs), 1)
                job = jobs[0]
                annotations = job["metadata"].get("annotations", {})
                self.assertEqual(annotations.get("argocd.argoproj.io/hook"), "Sync")
                self.assertEqual(annotations.get("argocd.argoproj.io/sync-wave"), "0")
                self.assertEqual(annotations.get("argocd.argoproj.io/hook-delete-policy"), "BeforeHookCreation")
                self.assertNotIn("ttlSecondsAfterFinished", job["spec"])

                prerequisites = []
                for d in docs:
                    m = d["metadata"]
                    if d["kind"] != "Job" and (
                        m["name"] in ("envoy-gateway-gateway-helm-certgen", "envoy-gateway-gateway-helm-certgen:envoy-gateway-system")
                        or (d["kind"] == "MutatingWebhookConfiguration" and m["name"] == "envoy-gateway-topology-injector.envoy-gateway-system")
                    ):
                        a = m.get("annotations", {})
                        self.assertNotIn("argocd.argoproj.io/hook", a, (d["kind"], m["name"]))
                        self.assertNotIn("helm.sh/hook", a, (d["kind"], m["name"]))
                        self.assertEqual(a.get("argocd.argoproj.io/sync-wave"), "-1", (d["kind"], m["name"]))
                        prerequisites.append(d["kind"])
                self.assertCountEqual(prerequisites, [
                    "ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding",
                    "MutatingWebhookConfiguration",
                ])

                deployments = [d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "envoy-gateway"]
                self.assertEqual(len(deployments), 1)
                self.assertEqual(deployments[0]["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave"), "1")

    def test_topology_injector_ignores_ca_bundle_and_aks_namespace_selectors(self):
        app = yaml.safe_load((ROOT / "clusters/aks-eastus2-01/platform/apps/gateway.yaml").read_text())
        entries = [
            e for e in app["spec"].get("ignoreDifferences", [])
            if e.get("group") == "admissionregistration.k8s.io"
            and e.get("kind") == "MutatingWebhookConfiguration"
            and e.get("name") == "envoy-gateway-topology-injector.envoy-gateway-system"
        ]
        self.assertEqual(len(entries), 1)
        expressions = entries[0].get("jqPathExpressions", [])
        self.assertIn(".webhooks[]?.clientConfig.caBundle", expressions)
        self.assertIn(
            '.webhooks[]?.namespaceSelector.matchExpressions[]? | select(.key == "control-plane" or .key == "kubernetes.azure.com/managedby")',
            expressions,
        )

    def render(self, directory):
        out = subprocess.run(
            ["kubectl", "kustomize", str(ROOT / directory)],
            check=True, capture_output=True, text=True,
        ).stdout
        return [d for d in yaml.load_all(out, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) if d]

    def test_gateway_hostname_propagates_to_listeners_and_certificate(self):
        gateway = self.render("apps/gateway/overlays/aks-eastus2-01")
        cert_manager = self.render("apps/cert-manager/overlays/aks-eastus2-01")
        hostnames = [
            d for d in gateway
            if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "ingress-hostname"
        ]
        self.assertEqual(len(hostnames), 1)
        hostname = hostnames[0]["data"]["hostname"]

        gateways = [d for d in gateway if d["kind"] == "Gateway"]
        self.assertEqual([(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in gateways], [("gateway", "public")])
        listeners = {l["name"]: l for l in gateways[0]["spec"]["listeners"]}
        self.assertEqual(sorted(listeners), ["http", "https"])
        for listener in listeners.values():
            self.assertEqual(listener.get("hostname"), hostname)

        certificates = [d for d in cert_manager if d["kind"] == "Certificate" and d["metadata"]["name"] == "public-tls"]
        self.assertEqual(len(certificates), 1)
        self.assertEqual(certificates[0]["spec"]["dnsNames"], [hostname])

        proxies = [d for d in gateway if d["kind"] == "EnvoyProxy"]
        self.assertEqual([(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in proxies], [("gateway", "gateway")])
        service = proxies[0]["spec"]["provider"]["kubernetes"]["envoyService"]
        self.assertEqual(service.get("type"), "ClusterIP")
        self.assertEqual(service.get("name"), "public-gateway")
        self.assertEqual(service.get("labels", {}).get("spudossity.io/ingress-entrypoint"), "true")
        self.assertEqual(service.get("annotations", {}).get("service.beta.kubernetes.io/azure-pip-name"), "pip-aks-infra-dev-ingress")
        self.assertEqual(service.get("annotations", {}).get("service.beta.kubernetes.io/azure-load-balancer-resource-group"), "rg-infra-dev")
        self.assertNotIn("loadBalancerIP", service)

        policies = [d for d in gateway if d["kind"] == "ClientTrafficPolicy" and d["metadata"]["name"] == "public-headers"]
        self.assertEqual(len(policies), 1)
        headers = policies[0]["spec"]["headers"]["lateResponseHeaders"]["set"]
        self.assertIn({"name": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains"}, headers)

        for docs in (gateway, cert_manager):
            for d in docs:
                if d["kind"] == "Service":
                    spec = d.get("spec") or {}
                    self.assertNotEqual(spec.get("type", "ClusterIP"), "LoadBalancer", d["metadata"]["name"])
                    self.assertNotEqual(spec.get("type", "ClusterIP"), "NodePort", d["metadata"]["name"])
                    self.assertFalse(spec.get("externalIPs"), d["metadata"]["name"])

    def test_gateway_render_fails_without_hostname_file(self):
        for overlay in ("apps/gateway/overlays/aks-eastus2-01", "apps/cert-manager/overlays/aks-eastus2-01"):
            with self.subTest(overlay=overlay), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "repo"
                shutil.copytree(ROOT / "apps", root / "apps")
                (root / "apps/gateway/hostname/hostname.yaml").unlink()
                result = subprocess.run(
                    ["kubectl", "kustomize", str(root / overlay)],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(result.returncode, 0)

    def test_controller_deployment_has_cpu_limit(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        deployment = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "envoy-gateway")
        container = next(c for c in deployment["spec"]["template"]["spec"]["containers"] if c["name"] == "envoy-gateway")
        self.assertEqual(container["resources"]["limits"].get("cpu"), "500m")


if __name__ == "__main__":
    unittest.main()
