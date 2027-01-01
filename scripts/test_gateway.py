import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


class GatewayTest(unittest.TestCase):
    def test_certgen_and_webhook_run_as_presync_hooks(self):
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
                self.assertEqual(annotations.get("argocd.argoproj.io/hook"), "PreSync")
                self.assertEqual(annotations.get("argocd.argoproj.io/hook-delete-policy"), "BeforeHookCreation")
                self.assertNotIn("ttlSecondsAfterFinished", job["spec"])

                hooks = []
                for d in docs:
                    m = d["metadata"]
                    if d["kind"] != "Job" and (
                        m["name"] in ("envoy-gateway-gateway-helm-certgen", "envoy-gateway-gateway-helm-certgen:envoy-gateway-system")
                        or (d["kind"] == "MutatingWebhookConfiguration" and m["name"] == "envoy-gateway-topology-injector.envoy-gateway-system")
                    ):
                        a = m.get("annotations", {})
                        self.assertEqual(a.get("argocd.argoproj.io/hook"), "PreSync", (d["kind"], m["name"]))
                        self.assertEqual(a.get("argocd.argoproj.io/sync-wave"), "-1", (d["kind"], m["name"]))
                        hooks.append(d["kind"])
                self.assertCountEqual(hooks, [
                    "ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding",
                    "MutatingWebhookConfiguration",
                ])


if __name__ == "__main__":
    unittest.main()
