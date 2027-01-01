"""Run gator on a proxy Pod synthesized from the EnvoyProxy the controller uses.

Resolves GatewayClass and Gateway parametersRef the way Envoy Gateway v1.10.1
does (nil mergeType replaces the EnvoyGateway default EnvoyProxy), then checks
a Pod in namespace gateway whose envoy container uses that effective image and
whose shutdown-manager uses the EnvoyGateway shutdownManager image.

Usage: check-gateway-proxy-gator.py <gator-binary>
"""
import copy
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from test_gateway import GatewayTest  # noqa: E402


def render(path):
    out = subprocess.run(["kubectl", "kustomize", str(path)], check=True, capture_output=True, text=True)
    return [d for d in yaml.safe_load_all(out.stdout) if d]


def main():
    if len(sys.argv) != 2:
        print("usage: check-gateway-proxy-gator.py <gator-binary>", file=sys.stderr)
        return 2
    gator = sys.argv[1]
    case = GatewayTest()
    docs = render(ROOT / "apps/gateway/overlays/aks-eastus2-01")
    results = case.effective_images_for_gateways(docs)
    policies = render(ROOT / "apps/gatekeeper-policies/overlays/aks-eastus2-01")
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        policy_file = Path(tmp) / "policies.yaml"
        policy_file.write_text(yaml.safe_dump_all(policies))
        for name, image, eg in results:
            shutdown = eg["provider"]["kubernetes"]["shutdownManager"]["image"]
            kube = (((next(d for d in docs if d.get("kind") == "EnvoyProxy" and d["metadata"]["name"] == "gateway").get("spec") or {}).get("provider") or {}).get("kubernetes") or {})
            envoy_resources = ((kube.get("envoyDeployment") or {}).get("container") or {}).get("resources")
            envoy = {"name": "envoy", "image": image}
            if envoy_resources:
                envoy["resources"] = envoy_resources
            # Envoy Gateway v1.10.1 hardcodes shutdown-manager resources to
            # requests 10m/32Mi and no limits. EnvoyProxy cannot override them.
            shutdown_container = {
                "name": "shutdown-manager",
                "image": shutdown,
                "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}},
            }
            pod = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": name, "namespace": "gateway"},
                "spec": {"containers": [envoy, shutdown_container]},
            }
            object_file = Path(tmp) / "pod.yaml"
            object_file.write_text(yaml.safe_dump(pod))
            proc = subprocess.run(
                [gator, "test", "--filename", str(policy_file), "--filename", str(object_file)],
                capture_output=True, text=True,
            )
            output = (proc.stdout + proc.stderr).strip()
            if proc.returncode != 0 or "allowed-repos" in output:
                print(f"::error::gator rejected synthesized proxy Pod for Gateway {name}: {output}")
                failed = True
            else:
                print(f"ok gator proxy Pod for Gateway {name}: envoy {image}; shutdown-manager {shutdown}")

            bad = copy.deepcopy(pod)
            bad["spec"]["containers"][0]["image"] = case.EG_DEFAULT_ENVOY_IMAGE
            object_file.write_text(yaml.safe_dump(bad))
            proc = subprocess.run(
                [gator, "test", "--filename", str(policy_file), "--filename", str(object_file)],
                capture_output=True, text=True,
            )
            output = (proc.stdout + proc.stderr).strip()
            if proc.returncode == 0 or "allowed-repos" not in output:
                print(f"::error::gator did not reject the upstream docker.io proxy image for Gateway {name}: {output}")
                failed = True
            else:
                print(f"ok gator rejected upstream docker.io proxy image for Gateway {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
