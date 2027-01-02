import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DIGEST = "sha256:8430c859d7af007f7d89dd715a1c8e8cf6fc02e64cda7ca34a91878f5dd77630"
SOLVER = f"crspudossity.azurecr.io/mirror/quay.io/jetstack/cert-manager-acmesolver@{DIGEST}"
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def load(path):
    return yaml.load((ROOT / path).read_text(), Loader=LOADER)


def render(directory):
    out = subprocess.run(
        ["kubectl", "kustomize", str(ROOT / directory)],
        check=True, capture_output=True, text=True,
    ).stdout
    return [d for d in yaml.load_all(out, Loader=LOADER) if d]


class CertManagerTest(unittest.TestCase):
    def test_cert_manager_gateway_api_solver_and_letsencrypt_issuers(self):
        rendered = {
            d: render(d)
            for d in (
                "apps/cert-manager/base",
                "apps/cert-manager/overlays/aks-eastus2-01",
                "apps/gateway/overlays/aks-eastus2-01",
            )
        }
        for directory in ("apps/cert-manager/base", "apps/cert-manager/overlays/aks-eastus2-01"):
            with self.subTest(directory=directory):
                docs = rendered[directory]
                deployment = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cert-manager")
                pod = deployment["spec"]["template"]["spec"]
                controller = next(c for c in pod["containers"] if c["name"] == "cert-manager-controller")
                args = controller["args"]

                configs = [a.split("=", 1)[1] for a in args if a.startswith("--config=")]
                self.assertEqual(len(configs), 1)
                mount_dir, _, filename = configs[0].rpartition("/")
                mounts = [m for m in controller.get("volumeMounts", []) if m["mountPath"] == mount_dir]
                self.assertEqual(len(mounts), 1)
                volume = next(v for v in pod["volumes"] if v["name"] == mounts[0]["name"])
                configmap = next(
                    d for d in docs
                    if d["kind"] == "ConfigMap" and d["metadata"]["name"] == volume["configMap"]["name"]
                    and d["metadata"].get("namespace") == deployment["metadata"]["namespace"]
                )
                config = yaml.safe_load(configmap["data"][filename])
                self.assertIs(config.get("gatewayAPI", {}).get("enabled"), True)

                solver = [a.split("=", 1)[1] for a in args if a.startswith("--acme-http01-solver-image=")]
                self.assertEqual(solver, [SOLVER])
                self.assertIn("--leader-election-namespace=cert-manager", args)

        mirror = load("mirror/images.yaml")
        entries = [e for e in mirror["images"] if "quay.io/jetstack/cert-manager-acmesolver" in e["target"]]
        self.assertEqual(entries, [{
            "source": f"quay.io/jetstack/cert-manager-acmesolver@{DIGEST}",
            "target": "mirror/quay.io/jetstack/cert-manager-acmesolver:v1.22.0",
        }])

        issuers = [
            d for d in rendered["apps/cert-manager/overlays/aks-eastus2-01"] + rendered["apps/gateway/overlays/aks-eastus2-01"]
            if d["kind"] in ("ClusterIssuer", "Issuer")
        ]
        self.assertEqual(sorted((d["kind"], d["metadata"]["name"]) for d in issuers), [("ClusterIssuer", "letsencrypt"), ("ClusterIssuer", "letsencrypt-agents"), ("ClusterIssuer", "letsencrypt-staging")])
        servers = {
            "letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
            "letsencrypt": "https://acme-v02.api.letsencrypt.org/directory",
            "letsencrypt-agents": "https://acme-v02.api.letsencrypt.org/directory",
        }
        secrets = set()
        for issuer in issuers:
            acme = issuer["spec"]["acme"]
            self.assertEqual(acme["server"], servers[issuer["metadata"]["name"]])
            # HTTP-01 solver Services default to NodePort, which Gatekeeper
            # (block-nodeport-externalips) denies; require ClusterIP explicitly.
            parent = "agents" if issuer["metadata"]["name"] == "letsencrypt-agents" else "public"
            self.assertEqual(acme["solvers"], [{"http01": {"gatewayHTTPRoute": {
                "serviceType": "ClusterIP",
                "parentRefs": [
                    {"name": parent, "namespace": "gateway", "kind": "Gateway", "sectionName": "http"}
                ],
            }}}])
            secrets.add(acme["privateKeySecretRef"]["name"])
        self.assertEqual(len(secrets), 3)
        platform = load("clusters/aks-eastus2-01/platform/projects/platform.yaml")["spec"]
        self.assertIn({"group": "cert-manager.io", "kind": "ClusterIssuer"}, platform["clusterResourceWhitelist"])

        def wave(name):
            app = load(f"clusters/aks-eastus2-01/platform/apps/{name}.yaml")
            return int(app["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", "0"))

        self.assertLess(wave("gateway"), wave("cert-manager"))

        for directory in ("apps/cert-manager/base", "apps/cert-manager/overlays/aks-eastus2-01", "apps/gateway/overlays/aks-eastus2-01"):
            for d in rendered[directory]:
                with self.subTest(directory=directory, kind=d["kind"], name=d["metadata"]["name"]):
                    if d["kind"] == "Service":
                        spec = d.get("spec") or {}
                        self.assertEqual(spec.get("type", "ClusterIP"), "ClusterIP")
                        self.assertFalse(spec.get("externalIPs"))

    def test_public_tls_certificate_placement_wave_issuer_and_hostname(self):
        gateway = render("apps/gateway/overlays/aks-eastus2-01")
        cert_manager = render("apps/cert-manager/overlays/aks-eastus2-01")
        self.assertEqual([d for d in gateway if d["kind"] == "Certificate"], [])
        certificates = [d for d in cert_manager if d["kind"] == "Certificate"]
        self.assertEqual(sorted(d["metadata"]["name"] for d in certificates), ["agents-tls", "public-tls"])
        cert = next(d for d in certificates if d["metadata"]["name"] == "public-tls")
        self.assertEqual(cert["metadata"]["name"], "public-tls")
        self.assertEqual(cert["metadata"].get("namespace"), "gateway")
        self.assertEqual(cert["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave"), "2")
        self.assertEqual(cert["spec"]["issuerRef"], {"kind": "ClusterIssuer", "name": "letsencrypt"})
        hostname = load("apps/gateway/hostname/hostname.yaml")["data"]["hostname"]
        self.assertEqual(cert["spec"]["dnsNames"], [hostname])

        for docs in (gateway, cert_manager):
            self.assertEqual(
                [d["metadata"]["name"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].startswith("ingress-hostname")],
                [],
            )


if __name__ == "__main__":
    unittest.main()
