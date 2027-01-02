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
        self.assertEqual([(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in gateways], [("gateway", "agents"), ("gateway", "public")])
        gateways = [d for d in gateways if d["metadata"]["name"] == "public"]
        listeners = {l["name"]: l for l in gateways[0]["spec"]["listeners"]}
        self.assertEqual(sorted(listeners), ["http", "https"])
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
        self.assertEqual([(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in proxies], [("gateway", "agents"), ("gateway", "gateway")])
        proxies = [d for d in proxies if d["metadata"]["name"] == "gateway"]
        service = proxies[0]["spec"]["provider"]["kubernetes"]["envoyService"]
        self.assertEqual(service.get("type"), "LoadBalancer")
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
        listeners = next(d for d in gateway if d["kind"] == "Gateway" and d["metadata"]["name"] == "public")["spec"]["listeners"]
        self.assertEqual([l.get("hostname") for l in listeners], [hostname, hostname])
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
        # The games-dev namespace lands in a later change; model its label from the design.
        namespace_labels.setdefault("games-dev", {"spudossity.io/domain": "games"})
        namespace_labels.setdefault("unlisted-domain", {"spudossity.io/domain": "other"})
        admitted_domains = {"agents", "games"}

        redirect = next(d for d in gateway if d["kind"] == "HTTPRoute" and d["metadata"]["name"] == "https-redirect")
        self.assertEqual(redirect["metadata"]["namespace"], gateway_namespace)
        self.assertEqual([p.get("sectionName") for p in redirect["spec"]["parentRefs"]], ["http"])

        self.assertTrue(self.admits(listeners["http"], gateway_namespace, gateway_namespace, namespace_labels))
        for ns in sorted(set(namespace_labels) - {gateway_namespace}):
            with self.subTest(listener="http", namespace=ns):
                self.assertFalse(self.admits(listeners["http"], gateway_namespace, ns, namespace_labels))

        self.assertTrue(self.admits(listeners["https"], gateway_namespace, "games-dev", namespace_labels))
        for ns in sorted(set(namespace_labels) - {gateway_namespace}):
            expected = namespace_labels[ns].get("spudossity.io/domain") in admitted_domains
            with self.subTest(listener="https", namespace=ns):
                self.assertEqual(self.admits(listeners["https"], gateway_namespace, ns, namespace_labels), expected)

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



    # Envoy Gateway v1.10.1 MergeEnvoyProxyConfigs (internal/gatewayapi/envoyproxy_merge.go):
    # a nil mergeType means Replace, so a referenced EnvoyProxy discards the
    # EnvoyGateway default envoyProxy spec instead of inheriting its image.
    EG_DEFAULT_ENVOY_IMAGE = (
        "docker.io/envoyproxy/envoy:distroless-v1.40.2"
        "@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"
    )
    ACR_PREFIX = "crspudossity.azurecr.io/"

    def envoy_proxy_index(self, docs):
        return {
            (d["metadata"].get("namespace"), d["metadata"]["name"]): d
            for d in docs if d.get("kind") == "EnvoyProxy"
        }

    def lookup_envoy_proxy(self, index, namespace, ref, owner):
        if ref.get("group") != "gateway.envoyproxy.io" or ref.get("kind") != "EnvoyProxy":
            raise AssertionError(f"{owner}: unsupported parametersRef {ref}")
        ns = ref.get("namespace") or namespace
        key = (ns, ref["name"])
        if key not in index:
            raise AssertionError(f"{owner}: parametersRef points at missing EnvoyProxy {ns}/{ref['name']}")
        return index[key]

    def merge_type(self, *proxies):
        for ep in proxies:
            if ep is not None and (ep.get("spec") or {}).get("mergeType"):
                return ep["spec"]["mergeType"]
        return "Replace"

    def merge_specs(self, base, override, merge_type):
        if override is None:
            return copy.deepcopy(base)
        if base is None or merge_type == "Replace":
            return copy.deepcopy(override)
        if merge_type not in ("StrategicMerge", "JSONMerge"):
            raise AssertionError(f"unsupported mergeType {merge_type}")
        merged = copy.deepcopy(base)
        for key, value in override.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = self.merge_specs(merged[key], value, merge_type)
            else:
                merged[key] = copy.deepcopy(value)
        return merged

    def effective_envoy_proxy_spec(self, default_spec, gateway_class_proxy, gateway_proxy):
        # Step 1: Gateway over GatewayClass. The Gateway proxy mergeType controls it.
        if gateway_proxy is None:
            step1 = copy.deepcopy(gateway_class_proxy["spec"]) if gateway_class_proxy else None
        elif gateway_class_proxy is None:
            step1 = copy.deepcopy(gateway_proxy["spec"])
        else:
            step1 = self.merge_specs(
                gateway_class_proxy["spec"], gateway_proxy["spec"], self.merge_type(gateway_proxy)
            )
        # Step 2: step 1 over EnvoyGateway defaults. GatewayClass mergeType, else Gateway.
        if step1 is None:
            return copy.deepcopy(default_spec)
        if default_spec is None:
            return step1
        return self.merge_specs(default_spec, step1, self.merge_type(gateway_class_proxy, gateway_proxy))

    def resolved_proxy_image(self, spec):
        container = (
            (((spec or {}).get("provider") or {}).get("kubernetes") or {})
            .get("envoyDeployment") or {}
        ).get("container") or {}
        if container.get("imageRepository"):
            return container["imageRepository"]
        if container.get("image"):
            return container["image"]
        return self.EG_DEFAULT_ENVOY_IMAGE

    def default_envoy_proxy_spec(self, docs):
        config = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "envoy-gateway-config")
        eg = yaml.safe_load(config["data"]["envoy-gateway.yaml"])
        return eg.get("envoyProxy"), eg

    def effective_images_for_gateways(self, docs):
        index = self.envoy_proxy_index(docs)
        default_spec, eg = self.default_envoy_proxy_spec(docs)
        classes = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "GatewayClass"}
        results = []
        for gw in [d for d in docs if d.get("kind") == "Gateway"]:
            class_name = gw["spec"]["gatewayClassName"]
            if class_name not in classes:
                raise AssertionError(f"Gateway {gw['metadata']['name']} references missing GatewayClass {class_name}")
            gc = classes[class_name]
            gc_proxy = None
            gc_ref = (gc.get("spec") or {}).get("parametersRef")
            if gc_ref:
                # GatewayClass parametersRef is cluster-scoped; namespace must be explicit.
                if not gc_ref.get("namespace"):
                    raise AssertionError(f"GatewayClass {class_name}: parametersRef has no namespace")
                gc_proxy = self.lookup_envoy_proxy(index, gc_ref["namespace"], gc_ref, f"GatewayClass {class_name}")
            gw_proxy = None
            gw_ref = ((gw.get("spec") or {}).get("infrastructure") or {}).get("parametersRef")
            if gw_ref:
                gw_proxy = self.lookup_envoy_proxy(
                    index, gw["metadata"].get("namespace"), gw_ref, f"Gateway {gw['metadata']['namespace']}/{gw['metadata']['name']}"
                )
            spec = self.effective_envoy_proxy_spec(default_spec, gc_proxy, gw_proxy)
            results.append((gw["metadata"]["name"], self.resolved_proxy_image(spec), eg))
        return results

    def test_referenced_envoy_proxy_effective_image_is_acr_mirror(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        results = self.effective_images_for_gateways(docs)
        self.assertTrue(results, "no Gateway rendered")
        cfg = yaml.safe_load((ROOT / "mirror/images.yaml").read_text())
        entry = next(e for e in cfg["images"] if e["target"] == "mirror/docker.io/envoyproxy/envoy:distroless-v1.40.2")
        digest = entry["source"].split("@", 1)[1]
        expected = f"{cfg['registry']}/{entry['target']}@{digest}"
        for name, image, eg in results:
            with self.subTest(gateway=name):
                self.assertTrue(image.startswith(self.ACR_PREFIX), image)
                self.assertEqual(image, expected)
            shutdown = (((eg.get("provider") or {}).get("kubernetes") or {}).get("shutdownManager") or {}).get("image")
            self.assertTrue(shutdown and shutdown.startswith(self.ACR_PREFIX), shutdown)

        gateway = next(d for d in docs if d["kind"] == "Gateway" and d["metadata"]["name"] == "public")
        proxy = next(d for d in docs if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        service = proxy["spec"]["provider"]["kubernetes"]["envoyService"]
        self.assertEqual(service["type"], "LoadBalancer")
        self.assertEqual(service["name"], "public-gateway")
        self.assertEqual(service["annotations"]["service.beta.kubernetes.io/azure-pip-name"], "pip-aks-infra-dev-ingress")
        self.assertEqual(service["annotations"]["service.beta.kubernetes.io/azure-load-balancer-resource-group"], "rg-infra-dev")
        self.assertEqual(gateway["spec"]["infrastructure"]["parametersRef"]["name"], "gateway")

    def assert_effective_image_rejected(self, docs):
        try:
            results = self.effective_images_for_gateways(docs)
        except AssertionError:
            return
        bad = [image for _, image, _ in results if not image.startswith(self.ACR_PREFIX)]
        self.assertTrue(bad, results)

    def test_effective_envoy_proxy_image_mutations_fail(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")

        missing_image = copy.deepcopy(docs)
        proxy = next(d for d in missing_image if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        del proxy["spec"]["provider"]["kubernetes"]["envoyDeployment"]
        self.assert_effective_image_rejected(missing_image)

        docker_image = copy.deepcopy(docs)
        proxy = next(d for d in docker_image if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        proxy["spec"]["provider"]["kubernetes"]["envoyDeployment"]["container"]["image"] = self.EG_DEFAULT_ENVOY_IMAGE
        self.assert_effective_image_rejected(docker_image)

        missing_ref = copy.deepcopy(docs)
        gateway = next(d for d in missing_ref if d["kind"] == "Gateway" and d["metadata"]["name"] == "public")
        gateway["spec"]["infrastructure"]["parametersRef"]["name"] = "does-not-exist"
        with self.assertRaises(AssertionError):
            self.effective_images_for_gateways(missing_ref)

        missing_class_ref = copy.deepcopy(docs)
        gc = next(d for d in missing_class_ref if d["kind"] == "GatewayClass" and d["metadata"]["name"] == "eg")
        gc["spec"]["parametersRef"] = {
            "group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": "missing", "namespace": "gateway",
        }
        with self.assertRaises(AssertionError):
            self.effective_images_for_gateways(missing_class_ref)


class GamesGatewayPortPairTest(unittest.TestCase):
    """gateway/envoy-egress and games-dev ingress must name games-dev/gateway and the container port."""

    @staticmethod
    def load_docs(rel):
        with open(ROOT / rel) as f:
            return [d for d in yaml.safe_load_all(f) if d]

    def container_ports(self):
        deployment = self.load_docs("workloads/games/base/deployment.yaml")[0]
        containers = deployment["spec"]["template"]["spec"]["containers"]
        return {p["containerPort"] for c in containers for p in c.get("ports", [])}

    def egress_ports(self, docs):
        policy = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "envoy-egress")
        found = set()
        for rule in policy["spec"]["egress"]:
            for peer in rule.get("to", []):
                if peer.get("namespaceSelector", {}).get("matchLabels", {}).get(
                        "kubernetes.io/metadata.name") == "games-dev":
                    found |= {p["port"] for p in rule.get("ports", []) if p.get("protocol", "TCP") == "TCP"}
        return found

    def ingress_ports(self, docs):
        found = set()
        for policy in docs:
            if policy["kind"] != "NetworkPolicy":
                continue
            for rule in policy["spec"].get("ingress", []):
                for peer in rule.get("from", []):
                    if peer.get("namespaceSelector", {}).get("matchLabels", {}).get(
                            "kubernetes.io/metadata.name") == "gateway":
                        found |= {p["port"] for p in rule.get("ports", []) if p.get("protocol", "TCP") == "TCP"}
        return found

    def gateway_docs(self):
        return self.load_docs("apps/gateway/base/networkpolicy.yaml")

    def games_docs(self):
        return self.load_docs("workloads/games/base/networkpolicy.yaml")

    def test_games_gateway_egress_and_ingress_ports_agree_with_container_port(self):
        container = self.container_ports()
        self.assertEqual(len(container), 1, container)
        self.assertEqual(self.egress_ports(self.gateway_docs()), container)
        self.assertEqual(self.ingress_ports(self.games_docs()), container)

    def test_games_missing_gateway_egress_peer_fails(self):
        docs = self.gateway_docs()
        policy = next(d for d in docs if d["metadata"]["name"] == "envoy-egress")
        policy["spec"]["egress"] = [
            r for r in policy["spec"]["egress"]
            if not any(p.get("namespaceSelector", {}).get("matchLabels", {}).get(
                "kubernetes.io/metadata.name") == "games-dev" for p in r.get("to", []))
        ]
        self.assertNotEqual(self.egress_ports(docs), self.container_ports())

    def test_games_missing_ingress_from_gateway_fails(self):
        docs = self.games_docs()
        for d in docs:
            d["spec"]["ingress"] = []
        self.assertNotEqual(self.ingress_ports(docs), self.container_ports())

    def test_games_port_mismatch_fails(self):
        docs = self.gateway_docs()
        policy = next(d for d in docs if d["metadata"]["name"] == "envoy-egress")
        for rule in policy["spec"]["egress"]:
            for p in rule.get("to", []):
                if p.get("namespaceSelector", {}).get("matchLabels", {}).get(
                        "kubernetes.io/metadata.name") == "games-dev":
                    rule["ports"] = [{"protocol": "TCP", "port": 9090}]
        self.assertNotEqual(self.egress_ports(docs), self.container_ports())


if __name__ == "__main__":
    unittest.main()

    def test_gateway_loadbalancer_uses_static_ingress_ip(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        proxy = next(d for d in docs if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        service = proxy["spec"]["provider"]["kubernetes"]["envoyService"]
        self.assertEqual(service["type"], "LoadBalancer")
        self.assertEqual(service["name"], "public-gateway")
        self.assertEqual(service["labels"]["spudossity.io/ingress-entrypoint"], "true")
        self.assertEqual(service["externalTrafficPolicy"], "Local")
        self.assertEqual(service["annotations"]["service.beta.kubernetes.io/azure-pip-name"], "pip-aks-infra-dev-ingress")
        self.assertEqual(service["annotations"]["service.beta.kubernetes.io/azure-load-balancer-resource-group"], "rg-infra-dev")
        self.assertNotIn("loadBalancerIP", service)
        self.assertNotIn("service.beta.kubernetes.io/azure-dns-label-name", service["annotations"])

    def test_https_listener_allows_agents_only(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        gateway = next(d for d in docs if d["kind"] == "Gateway" and d["metadata"]["name"] == "public")
        https = next(l for l in gateway["spec"]["listeners"] if l["name"] == "https")
        self.assertEqual(https["protocol"], "HTTPS")
        self.assertEqual(https["tls"]["certificateRefs"], [{"name": "public-tls"}])
        self.assertEqual(
            https["allowedRoutes"]["namespaces"]["selector"]["matchExpressions"],
            [{"key": "spudossity.io/domain", "operator": "In", "values": ["agents"]}],
        )
        policy = next(d for d in docs if d["kind"] == "ClientTrafficPolicy" and d["metadata"]["name"] == "public-headers")
        self.assertEqual(policy["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"], "2")

    def test_proxy_container_has_resource_limits(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        proxy = next(d for d in docs if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        resources = proxy["spec"]["provider"]["kubernetes"]["envoyDeployment"]["container"]["resources"]
        for side in ("requests", "limits"):
            self.assertIn("cpu", resources[side])
            self.assertIn("memory", resources[side])


class GamesRouteRenderTest(unittest.TestCase):
    """Row 10c: the rendered games overlay exposes /games/ with no URL rewrite."""

    def test_games_httproute_renders_public_prefix_route_without_rewrite(self):
        rendered = subprocess.run(
            ["kubectl", "kustomize", str(ROOT / "workloads/games/overlays/aks-eastus2-01/dev")],
            check=True, capture_output=True, text=True,
        ).stdout
        routes = [d for d in yaml.safe_load_all(rendered) if d and d["kind"] == "HTTPRoute"]
        self.assertEqual(len(routes), 1)
        route = routes[0]
        self.assertEqual(route["metadata"]["name"], "games")
        self.assertEqual(route["metadata"]["namespace"], "games-dev")
        self.assertEqual(route["metadata"]["labels"]["spudossity.io/expose"], "true")
        self.assertNotIn("hostnames", route["spec"])
        self.assertEqual(route["spec"]["parentRefs"], [{"name": "public", "namespace": "gateway", "sectionName": "https"}])
        (rule,) = route["spec"]["rules"]
        self.assertEqual(rule["matches"], [{"path": {"type": "PathPrefix", "value": "/games/"}}])
        self.assertEqual([f["type"] for f in rule["filters"]], ["ResponseHeaderModifier"])
        headers = {h["name"]: h["value"] for h in rule["filters"][0]["responseHeaderModifier"]["set"]}
        self.assertEqual(
            headers,
            {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"},
        )
        self.assertEqual(rule["backendRefs"], [{"name": "games", "port": 8080}])


class AgentsGatewayTests(unittest.TestCase):
    def render(self, path):
        return GatewayTest().render(path)

    def test_agents_gateway_loadbalancer_uses_agents_pip(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        proxy = next(d for d in docs if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "agents")
        kube = proxy["spec"]["provider"]["kubernetes"]
        service = kube["envoyService"]
        self.assertEqual(service["type"], "LoadBalancer")
        self.assertEqual(service["name"], "agents-gateway")
        self.assertEqual(service["labels"]["spudossity.io/ingress-entrypoint"], "true")
        self.assertEqual(service["externalTrafficPolicy"], "Local")
        self.assertEqual(service["annotations"]["service.beta.kubernetes.io/azure-pip-name"], "pip-aks-infra-dev-agents")
        self.assertEqual(service["annotations"]["service.beta.kubernetes.io/azure-load-balancer-resource-group"], "rg-infra-dev")
        self.assertNotIn("loadBalancerIP", service)
        public = next(d for d in docs if d["kind"] == "EnvoyProxy" and d["metadata"]["name"] == "gateway")
        self.assertEqual(kube["envoyDeployment"]["container"]["image"], public["spec"]["provider"]["kubernetes"]["envoyDeployment"]["container"]["image"])
        self.assertEqual(kube["envoyDeployment"]["container"]["resources"], public["spec"]["provider"]["kubernetes"]["envoyDeployment"]["container"]["resources"])
        gateway = next(d for d in docs if d["kind"] == "Gateway" and d["metadata"]["name"] == "agents")
        self.assertEqual(gateway["spec"]["infrastructure"]["parametersRef"]["name"], "agents")
        listeners = {l["name"]: l for l in gateway["spec"]["listeners"]}
        self.assertEqual(sorted(listeners), ["http", "https"])
        host = "spudossity-aks-eastus2-01-agents.eastus2.cloudapp.azure.com"
        self.assertEqual(listeners["http"]["hostname"], host)
        self.assertEqual(listeners["https"]["hostname"], host)
        self.assertEqual(listeners["https"]["tls"]["certificateRefs"], [{"name": "agents-tls"}])
        self.assertEqual(listeners["http"]["allowedRoutes"]["namespaces"]["from"], "Same")
        self.assertEqual(
            listeners["https"]["allowedRoutes"]["namespaces"]["selector"]["matchExpressions"],
            [{"key": "spudossity.io/domain", "operator": "In", "values": ["agents"]}],
        )

    def test_agents_headers_strip_identity_and_set_hsts(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        import importlib.util
        spec = importlib.util.spec_from_file_location("check_gator", ROOT / "scripts/check-gator.py")
        cg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cg)
        self.assertEqual(cg.check_agents_headers(docs, "apps/gateway/overlays/aks-eastus2-01"), [])
        policy = next(d for d in docs if d["kind"] == "ClientTrafficPolicy" and d["metadata"]["name"] == "agents-headers")
        self.assertIn("X-OpenWebUI-Chat-Id", policy["spec"]["earlyRequestHeaders"]["remove"])
        self.assertEqual(len(policy["spec"]["earlyRequestHeaders"]["remove"]), 12)

    def test_agents_allowlist_has_justin_and_qa_account(self):
        data = yaml.safe_load((ROOT / "apps/gateway/agents-chat/allowlist.yaml").read_text())
        self.assertEqual(data["emails"], "spudoss@gmail.com,spudossity@gmail.com")

    def test_agents_proxy_egress_reaches_open_webui_and_google(self):
        docs = self.render("apps/gateway/overlays/aks-eastus2-01")
        import importlib.util
        spec = importlib.util.spec_from_file_location("check_gator", ROOT / "scripts/check-gator.py")
        cg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cg)
        self.assertEqual(cg.check_agents_proxy_egress(docs, "apps/gateway/overlays/aks-eastus2-01"), [])
        policy = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "agents-proxy-egress")
        shared = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "envoy-egress")
        self.assertFalse(any(
            any((peer.get("ipBlock") or {}).get("cidr") == "0.0.0.0/0" for peer in rule.get("to") or [])
            for rule in shared["spec"]["egress"]
        ))
        self.assertEqual(policy["spec"]["podSelector"]["matchLabels"]["gateway.networking.k8s.io/gateway-name"], "agents")
