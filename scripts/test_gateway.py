import subprocess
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


if __name__ == "__main__":
    unittest.main()
