import copy
import shutil
import subprocess
import sys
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
        hostname = yaml.safe_load((ROOT / "apps/gateway/hostname/hostname.yaml").read_text())["data"]["hostname"]

        gateways = [d for d in gateway if d["kind"] == "Gateway"]
        self.assertEqual([(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in gateways], [("gateway", "public")])
        listeners = {l["name"]: l for l in gateways[0]["spec"]["listeners"]}
        self.assertEqual(sorted(listeners), ["http"])
        for listener in listeners.values():
            self.assertEqual(listener.get("hostname"), hostname)

        certificates = [d for d in cert_manager if d["kind"] == "Certificate" and d["metadata"]["name"] == "public-tls"]
        self.assertEqual(len(certificates), 1)
        self.assertEqual(certificates[0]["spec"]["dnsNames"], [hostname])

        for docs in (gateway, cert_manager):
            self.assertEqual(
                [d["metadata"]["name"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].startswith("ingress-hostname")],
                [],
            )

        proxies = [d for d in gateway if d["kind"] == "EnvoyProxy"]
        self.assertEqual([(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in proxies], [("gateway", "gateway")])
        service = proxies[0]["spec"]["provider"]["kubernetes"]["envoyService"]
        self.assertEqual(service.get("type"), "ClusterIP")
        self.assertEqual(service.get("name"), "public-gateway")
        self.assertEqual(service.get("labels", {}).get("spudossity.io/ingress-entrypoint"), "true")
        self.assertEqual(service.get("annotations", {}).get("service.beta.kubernetes.io/azure-pip-name"), "pip-aks-infra-dev-ingress")
        self.assertEqual(service.get("annotations", {}).get("service.beta.kubernetes.io/azure-load-balancer-resource-group"), "rg-infra-dev")
        self.assertNotIn("loadBalancerIP", service)

        for docs in (gateway, cert_manager):
            for d in docs:
                if d["kind"] == "Service":
                    spec = d.get("spec") or {}
                    self.assertNotEqual(spec.get("type", "ClusterIP"), "LoadBalancer", d["metadata"]["name"])
                    self.assertNotEqual(spec.get("type", "ClusterIP"), "NodePort", d["metadata"]["name"])
                    self.assertFalse(spec.get("externalIPs"), d["metadata"]["name"])

    def test_pre_exposure_gateway_has_no_unresolved_tls_listener(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        proxy = next(d for d in docs if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        if proxy["spec"]["provider"]["kubernetes"]["envoyService"].get("type", "LoadBalancer") != "ClusterIP":
            return

        rendered_secrets = {
            (d["metadata"].get("namespace"), d["metadata"]["name"])
            for d in docs if d["kind"] == "Secret"
        }
        for gw in (d for d in docs if d["kind"] == "Gateway"):
            gw_ns = gw["metadata"].get("namespace")
            for listener in gw["spec"].get("listeners", []):
                with self.subTest(gateway=gw["metadata"]["name"], listener=listener["name"]):
                    self.assertNotEqual(listener.get("protocol"), "HTTPS")
                    tls = listener.get("tls") or {}
                    for ref in tls.get("certificateRefs") or []:
                        ref_ns = ref.get("namespace", gw_ns)
                        self.assertIn((ref_ns, ref["name"]), rendered_secrets)
        self.assertEqual([d for d in docs if d["kind"] == "ClientTrafficPolicy"], [])

    def test_gateway_resources_sync_after_controller_deployment(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")

        def wave(doc):
            raw = (doc["metadata"].get("annotations") or {}).get("argocd.argoproj.io/sync-wave")
            return 0 if raw is None else int(raw)

        controller = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "envoy-gateway")
        controller_wave = wave(controller)
        self.assertEqual(controller_wave, 1)

        gateway_ns = next(d for d in docs if d["kind"] == "Namespace" and d["metadata"]["name"] == "gateway")
        self.assertLessEqual(wave(gateway_ns), 0)

        for kind, name in (
            ("GatewayClass", "eg"),
            ("EnvoyProxy", "gateway"),
            ("Gateway", "public"),
            ("HTTPRoute", "https-redirect"),
        ):
            with self.subTest(kind=kind, name=name):
                obj = next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)
                self.assertGreater(wave(obj), controller_wave, f"{kind}/{name} must sync after controller Deployment")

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

    def test_hostname_configmap_is_local_and_not_emitted(self):
        source = yaml.safe_load((ROOT / "apps/gateway/hostname/hostname.yaml").read_text())
        self.assertEqual(source["metadata"].get("annotations", {}).get("config.kubernetes.io/local-config"), "true")
        hostname = source["data"]["hostname"]
        gateway = self.render("apps/gateway/overlays/aks-eastus2-01")
        cert_manager = self.render("apps/cert-manager/overlays/aks-eastus2-01")
        for docs in (gateway, cert_manager):
            self.assertEqual(
                [d["metadata"]["name"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"].get("namespace") == "gateway"],
                [],
            )
        listeners = next(d for d in gateway if d["kind"] == "Gateway")["spec"]["listeners"]
        self.assertEqual([l.get("hostname") for l in listeners], [hostname])
        cert = next(d for d in cert_manager if d["kind"] == "Certificate" and d["metadata"]["name"] == "public-tls")
        self.assertEqual(cert["spec"]["dnsNames"], [hostname])

    def admits(self, listener, gateway_namespace, route_namespace, namespace_labels):
        allowed = (listener.get("allowedRoutes") or {}).get("namespaces") or {}
        source = allowed.get("from", "Same")
        if source == "All":
            return True
        if source == "Same":
            return route_namespace == gateway_namespace
        if source != "Selector":
            return False
        selector = allowed.get("selector") or {}
        labels = namespace_labels.get(route_namespace, {})
        if any(labels.get(k) != v for k, v in (selector.get("matchLabels") or {}).items()):
            return False
        for e in selector.get("matchExpressions") or []:
            key, op, values = e["key"], e["operator"], e.get("values") or []
            if op == "In" and labels.get(key) not in values:
                return False
            if op == "NotIn" and (key not in labels or labels.get(key) in values):
                return False
            if op == "Exists" and key not in labels:
                return False
            if op == "DoesNotExist" and key in labels:
                return False
        return True

    def test_listener_route_admission(self):
        gateway = self.render("apps/gateway/overlays/aks-eastus2-01")
        gw = next(d for d in gateway if d["kind"] == "Gateway" and d["metadata"]["name"] == "public")
        gateway_namespace = gw["metadata"]["namespace"]
        listeners = {l["name"]: l for l in gw["spec"]["listeners"]}

        namespace_labels = {}
        for d in gateway:
            if d["kind"] == "Namespace":
                namespace_labels[d["metadata"]["name"]] = d["metadata"].get("labels") or {}
        rendered = subprocess.run(
            ["kubectl", "kustomize", str(ROOT / "clusters/aks-eastus2-01/dev/namespaces")],
            check=True, capture_output=True, text=True,
        ).stdout
        agents = []
        for d in yaml.load_all(rendered, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
            if d and d["kind"] == "Namespace":
                namespace_labels[d["metadata"]["name"]] = d["metadata"].get("labels") or {}
                if (d["metadata"].get("labels") or {}).get("spudossity.io/domain") == "agents":
                    agents.append(d["metadata"]["name"])
        self.assertTrue(agents)
        namespace_labels.setdefault("cert-manager", {})
        namespace_labels.setdefault("arbitrary", {})

        redirect = next(d for d in gateway if d["kind"] == "HTTPRoute" and d["metadata"]["name"] == "https-redirect")
        self.assertEqual(redirect["metadata"]["namespace"], gateway_namespace)
        self.assertEqual([p.get("sectionName") for p in redirect["spec"]["parentRefs"]], ["http"])

        self.assertTrue(self.admits(listeners["http"], gateway_namespace, gateway_namespace, namespace_labels))
        for ns in sorted(set(namespace_labels) - {gateway_namespace}):
            with self.subTest(listener="http", namespace=ns):
                self.assertFalse(self.admits(listeners["http"], gateway_namespace, ns, namespace_labels))

    def test_https_redirect_route_redirects_http_listener_to_https(self):
        gateway = self.render("apps/gateway/overlays/aks-eastus2-01")
        routes = [d for d in gateway if d["kind"] == "HTTPRoute" and d["metadata"]["name"] == "https-redirect"]
        self.assertEqual(len(routes), 1)
        route = routes[0]
        self.assertEqual(route["metadata"].get("namespace"), "gateway")
        self.assertEqual(route["spec"]["parentRefs"], [{"name": "public", "sectionName": "http"}])
        rules = route["spec"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["matches"], [{"path": {"type": "PathPrefix", "value": "/"}}])
        self.assertEqual(rules[0]["filters"], [{
            "type": "RequestRedirect",
            "requestRedirect": {"scheme": "https", "statusCode": 301},
        }])

    def test_gateway_namespace_deploy_mode_and_rbac(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        config = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "envoy-gateway-config")
        eg = yaml.safe_load(config["data"]["envoy-gateway.yaml"])
        self.assertEqual(eg["provider"]["kubernetes"].get("deploy"), {"type": "GatewayNamespace"})
        self.assertEqual(
            eg["envoyProxy"]["provider"]["kubernetes"]["envoyDeployment"]["container"]["image"],
            "crspudossity.azurecr.io/mirror/docker.io/envoyproxy/envoy:distroless-v1.40.2",
        )

        gateway = next(d for d in docs if d["kind"] == "Gateway" and d["metadata"]["name"] == "public")
        self.assertEqual(gateway["metadata"].get("namespace"), "gateway")
        proxy = next(d for d in docs if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        self.assertEqual(proxy["spec"]["provider"]["kubernetes"]["envoyService"].get("name"), "public-gateway")

        manage = ["create", "get", "list", "delete", "deletecollection", "patch", "watch"]
        infra_rules = [
            {"apiGroups": [""], "resources": ["serviceaccounts", "services", "configmaps"], "verbs": manage},
            {"apiGroups": ["apps"], "resources": ["deployments", "daemonsets"], "verbs": manage},
            {"apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"], "verbs": manage},
            {"apiGroups": ["policy"], "resources": ["poddisruptionbudgets"], "verbs": manage},
        ]
        subject = [{"kind": "ServiceAccount", "name": "envoy-gateway", "namespace": "envoy-gateway-system"}]

        def one(kind, name, namespace=None):
            found = [
                d for d in docs
                if d["kind"] == kind and d["metadata"]["name"] == name and d["metadata"].get("namespace") == namespace
            ]
            self.assertEqual(len(found), 1, (kind, namespace, name))
            return found[0]

        role = one("Role", "envoy-gateway-gateway-namespace-infra-manager", "gateway")
        self.assertEqual(role["rules"], infra_rules)
        binding = one("RoleBinding", "envoy-gateway-gateway-namespace-infra-manager", "gateway")
        self.assertEqual(binding["roleRef"], {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "envoy-gateway-gateway-namespace-infra-manager",
        })
        self.assertEqual(binding["subjects"], subject)

        cluster_role = one("ClusterRole", "envoy-gateway-gateway-namespace-tokenreview")
        self.assertEqual(cluster_role["rules"], [{
            "apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"],
        }])
        cluster_binding = one("ClusterRoleBinding", "envoy-gateway-gateway-namespace-tokenreview")
        self.assertEqual(cluster_binding["roleRef"], {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "envoy-gateway-gateway-namespace-tokenreview",
        })
        self.assertEqual(cluster_binding["subjects"], subject)

        read_only = ["get", "list", "watch"]
        reader_role = one("ClusterRole", "envoy-gateway-gateway-namespace-infra-reader")
        self.assertEqual(reader_role["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": read_only},
            {"apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"], "verbs": read_only},
            {"apiGroups": ["policy"], "resources": ["poddisruptionbudgets"], "verbs": read_only},
        ])
        reader_binding = one("ClusterRoleBinding", "envoy-gateway-gateway-namespace-infra-reader")
        self.assertEqual(reader_binding["roleRef"], {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "envoy-gateway-gateway-namespace-infra-reader",
        })
        self.assertEqual(reader_binding["subjects"], subject)

        project = yaml.safe_load((ROOT / "clusters/aks-eastus2-01/platform/projects/platform.yaml").read_text())["spec"]
        self.assertIn({"server": "https://kubernetes.default.svc", "namespace": "gateway"}, project["destinations"])
        for kind in ("ClusterRole", "ClusterRoleBinding"):
            self.assertIn({"group": "rbac.authorization.k8s.io", "kind": kind}, project["clusterResourceWhitelist"])
        self.assertNotIn(
            "Role",
            [e.get("kind") for e in project.get("namespaceResourceBlacklist") or [] if e.get("group") == "rbac.authorization.k8s.io"],
        )

    def test_stale_controller_namespace_proxy_cleanup_hook(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        jobs = [d for d in docs if d["kind"] == "Job" and d["metadata"]["name"] == "prune-stale-controller-ns-proxy"]
        self.assertEqual(len(jobs), 1)
        job = jobs[0]
        self.assertEqual(job["metadata"].get("namespace"), "envoy-gateway-system")
        ann = job["metadata"].get("annotations") or {}
        self.assertEqual(ann.get("argocd.argoproj.io/hook"), "PostSync")
        self.assertEqual(ann.get("argocd.argoproj.io/hook-delete-policy"), "BeforeHookCreation,HookSucceeded")

        role = next(
            d for d in docs
            if d["kind"] == "Role" and d["metadata"]["name"] == "prune-stale-controller-ns-proxy"
            and d["metadata"].get("namespace") == "envoy-gateway-system"
        )
        for rule in role["rules"]:
            self.assertEqual(rule["verbs"], ["delete"])
            self.assertTrue(rule.get("resourceNames"), rule)

    def ci_gateway_check(self, base, overlay):
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        steps = [s for job in workflow["jobs"].values() for s in job.get("steps", [])]
        step = next(s for s in steps if s.get("name") == "Check Envoy Gateway add-on renders pinned images and standard CRDs")
        lines = step["run"].splitlines()
        start = next(i for i, line in enumerate(lines) if line.endswith("<<'PY'")) + 1
        end = lines.index("PY", start)
        return subprocess.run(
            [sys.executable, "-", str(base), str(overlay)],
            input=chr(10).join(lines[start:end]), cwd=ROOT, capture_output=True, text=True,
        )

    def test_prune_hook_ci_allowance_is_limited_to_renovate_and_envoy_namespace(self):
        base_docs = self.render("apps/gateway/base")
        overlay_docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        cfg = yaml.safe_load((ROOT / "mirror/images.yaml").read_text())
        entry = next(e for e in cfg["images"] if e["target"].startswith("mirror/ghcr.io/renovatebot/renovate:"))
        expected = cfg["registry"] + "/" + entry["target"] + "@" + entry["digest"]
        self.assertRegex(expected, r"@sha256:[0-9a-f]{64}$")

        def prune_job(docs):
            return next(d for d in docs if d["kind"] == "Job" and d["metadata"]["name"] == "prune-stale-controller-ns-proxy")

        job = prune_job(overlay_docs)
        self.assertEqual(job["metadata"].get("namespace"), "envoy-gateway-system")
        self.assertEqual(job["spec"]["template"]["spec"]["containers"][0]["image"], expected)

        # Keep the actual CRD definitions and non-CRD resources, dropping CRD schemas to speed up mutations.
        def compact(docs):
            result = []
            for d in docs:
                if d["kind"] == "CustomResourceDefinition":
                    d = {**d, "spec": {"group": d["spec"]["group"]}}
                result.append(d)
            return result

        base_docs = compact(base_docs)
        without_job = [d for d in compact(overlay_docs) if d is not job]
        dumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
        base_text = yaml.dump_all(base_docs, Dumper=dumper)
        prefix = yaml.dump_all(without_job, Dumper=dumper)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "gateway-base.yaml"
            overlay = Path(tmp) / "gateway-rendered.yaml"
            base.write_text(base_text)

            def check(candidate):
                overlay.write_text(prefix + "---" + chr(10) + yaml.dump(candidate, Dumper=dumper))
                return self.ci_gateway_check(base, overlay)

            ok = check(job)
            self.assertEqual(ok.returncode, 0, ok.stderr)

            mutations = []
            for image in (
                "crspudossity.azurecr.io/mirror/quay.io/argoproj/argocd:v3.6.7",
                cfg["registry"] + "/" + entry["target"],
                cfg["registry"] + "/" + entry["target"] + "@sha256:" + "0" * 64,
                "ghcr.io/renovatebot/renovate:45.48.4",
            ):
                mutations.append(("image " + image, lambda j, image=image: j["spec"]["template"]["spec"]["containers"][0].update(image=image)))
            mutations.extend([
                ("other namespace", lambda j: j["metadata"].update(namespace="gateway")),
                ("missing namespace", lambda j: j["metadata"].pop("namespace")),
                ("not a hook", lambda j: j["metadata"]["annotations"].pop("argocd.argoproj.io/hook")),
                ("other job", lambda j: j["metadata"].update(name="another-job")),
            ])
            for name, mutate in mutations:
                with self.subTest(mutation=name):
                    candidate = copy.deepcopy(job)
                    mutate(candidate)
                    result = check(candidate)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertRegex(result.stderr, r"AssertionError|KeyError")

            check(job)
            base.write_text(base_text + "---" + chr(10) + yaml.dump(job, Dumper=dumper))
            result = self.ci_gateway_check(base, overlay)
            self.assertNotEqual(result.returncode, 0, result.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "image.yaml"
            checker = [sys.executable, str(ROOT / "scripts/check-image-mirror.py"), str(ROOT / "mirror/images.yaml"), str(manifest)]
            for image, success in (
                (expected, True),
                (cfg["registry"] + "/" + entry["target"] + "@sha256:" + "0" * 64, False),
                (cfg["registry"] + "/" + entry["target"] + "@invalid", False),
            ):
                with self.subTest(mirror_image=image):
                    manifest.write_text(yaml.safe_dump({"image": image}))
                    result = subprocess.run(checker, cwd=ROOT, capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
