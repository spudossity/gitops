"""Domain tests for scripts/validate-applications.py (run: python -m unittest scripts/test_validate_applications.py)."""
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
_spec = importlib.util.spec_from_file_location("validate_applications", os.path.join(HERE, "validate-applications.py"))
va = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(va)

APPSET = os.path.join(ROOT, "clusters/aks-eastus2-01/dev/apps/workloads.yaml")
GAMES_APPSET = os.path.join(ROOT, "clusters/aks-eastus2-01/dev/apps/games.yaml")
PROJECTS = os.path.join(ROOT, "clusters/aks-eastus2-01/platform/projects")


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


class DomainChecks(unittest.TestCase):
    def setUp(self):
        self.appset = load(APPSET)
        self.projects = {
            n: (f"{n}.yaml", load(os.path.join(PROJECTS, f"{n}.yaml")))
            for n in ("agents", "games", "domain-namespaces")
        }
        self.games_appset = load(GAMES_APPSET)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.apps = [
            d for d in os.listdir(os.path.join(ROOT, "workloads"))
            if os.path.isdir(os.path.join(ROOT, "workloads", d)) and not d.startswith("_") and d != "games"
        ]
        for app in self.apps:
            self.write_domain(app, "agents")
        self.write_domain("games", "games")

    def write_domain(self, app, domain):
        os.makedirs(os.path.join(self.root, "workloads", app), exist_ok=True)
        with open(os.path.join(self.root, "workloads", app, "domain.json"), "w") as f:
            json.dump({"domain": domain}, f)

    def run_checks(self, appset=None, projects=None):
        errors = []
        va.check_appsets(
            [("workloads.yaml", appset or self.appset), ("games.yaml", self.games_appset)],
            projects or self.projects,
            lambda path, msg: errors.append(f"{path}: {msg}"),
            root=self.root,
        )
        return errors

    def test_repo_passes(self):
        self.assertEqual(self.run_checks(), [])

    def test_repo_domain_json_files_exist(self):
        domains, problems = va.load_domains(ROOT)
        self.assertEqual(problems, [])
        self.assertEqual(sorted(domains), sorted(self.apps + ["games"]))
        self.assertEqual({a for a, d in domains.items() if d == "agents"}, set(self.apps))
        self.assertEqual(domains["games"], "games")
        self.assertEqual(load_json(os.path.join(ROOT, "workloads/_template/domain.json")), {"domain": "agents"})

    def test_all_six_applications_render_under_agents(self):
        tpl = self.appset["spec"]["template"]
        self.assertEqual(tpl["spec"]["project"], "agents")
        self.assertEqual(tpl["metadata"]["labels"]["spudossity.io/domain"], "agents")
        paths = [d["path"] for d in self.appset["spec"]["generators"][0]["git"]["directories"] if not d.get("exclude")]
        self.assertEqual(len(paths), 6)
        self.assertEqual(sorted(p.split("/")[1] for p in paths), sorted(self.apps))

    def test_games_appset_generates_only_dev_games(self):
        self.assertEqual(self.games_appset["metadata"]["name"], "dev-games")
        tpl = self.games_appset["spec"]["template"]
        self.assertEqual(tpl["spec"]["project"], "games")
        self.assertEqual(tpl["metadata"]["labels"]["spudossity.io/domain"], "games")
        dirs = self.games_appset["spec"]["generators"][0]["git"]["directories"]
        paths = [d["path"] for d in dirs if not d.get("exclude")]
        self.assertEqual(paths, ["workloads/games/overlays/aks-eastus2-01/dev"])
        self.assertIn({"path": "workloads/_*/overlays/*/*", "exclude": True}, dirs)

    def test_agents_appset_does_not_list_games(self):
        paths = [d["path"] for d in self.appset["spec"]["generators"][0]["git"]["directories"]]
        self.assertFalse(any("games" in p for p in paths), paths)

    def test_appset_project_differs_from_domain_json_fails(self):
        self.write_domain("specialist", "erp")
        errors = self.run_checks()
        self.assertTrue(any("specialist" in e and "domain.json" in e and "project" in e for e in errors), errors)

    def test_appset_project_apps_fails(self):
        appset = copy.deepcopy(self.appset)
        appset["spec"]["template"]["spec"]["project"] = "apps"
        errors = self.run_checks(appset)
        self.assertTrue(any("project 'apps'" in e for e in errors), errors)

    def test_appset_label_differs_from_domain_json_fails(self):
        appset = copy.deepcopy(self.appset)
        appset["spec"]["template"]["metadata"]["labels"]["spudossity.io/domain"] = "workloads"
        errors = self.run_checks(appset)
        self.assertTrue(any("label" in e for e in errors), errors)

    def test_domain_project_lists_other_domain_namespace_fails(self):
        self.write_domain("specialist", "erp")
        appset = copy.deepcopy(self.appset)
        appset["spec"]["template"]["spec"]["project"] = "agents"
        errors = self.run_checks(appset)
        self.assertTrue(any("AppProject/agents lists namespace specialist-dev" in e for e in errors), errors)

    def test_overlay_in_no_appset_fails(self):
        appset = copy.deepcopy(self.appset)
        dirs = appset["spec"]["generators"][0]["git"]["directories"]
        dirs[:] = [d for d in dirs if "orchestrator" not in d["path"]]
        errors = self.run_checks(appset)
        self.assertTrue(any("orchestrator" in e and "exactly one" in e for e in errors), errors)

    def test_overlay_in_two_appsets_fails(self):
        errors = []
        va.check_appsets(
            [("a.yaml", self.appset), ("b.yaml", copy.deepcopy(self.appset))],
            self.projects, lambda p, m: errors.append(m), root=self.root,
        )
        self.assertTrue(any("exactly one" in e for e in errors), errors)

    def test_wildcard_overlay_path_fails(self):
        appset = copy.deepcopy(self.appset)
        appset["spec"]["generators"][0]["git"]["directories"].insert(0, {"path": "workloads/*/overlays/aks-eastus2-01/dev"})
        errors = self.run_checks(appset)
        self.assertTrue(any("explicit" in e for e in errors), errors)

    def test_missing_domain_json_fails(self):
        os.remove(os.path.join(self.root, "workloads", "specialist", "domain.json"))
        errors = self.run_checks()
        self.assertTrue(any("workloads/specialist/domain.json" in e and "missing" in e for e in errors), errors)

    def test_agents_project_prune_false(self):
        for n in ("agents", "domain-namespaces"):
            self.assertTrue(va.has_prune_false(self.projects[n][1]), n)

    def test_games_project_prune_false(self):
        games = load(os.path.join(PROJECTS, "games.yaml"))
        self.assertTrue(va.has_prune_false(games))


def load_json(path):
    with open(path) as f:
        return json.load(f)


class NamespaceChecks(unittest.TestCase):
    def setUp(self):
        self.projects = {
            n: (f"{n}.yaml", load(os.path.join(PROJECTS, f"{n}.yaml")))
            for n in ("agents", "games", "domain-namespaces")
        }
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.apps = ["orchestrator", "specialist"]
        for app in self.apps:
            self.write_domain(app, "agents")
            self.write_ns(f"{app}-dev", "agents")

    def write_domain(self, app, domain):
        os.makedirs(os.path.join(self.root, "workloads", app), exist_ok=True)
        with open(os.path.join(self.root, "workloads", app, "domain.json"), "w") as f:
            json.dump({"domain": domain}, f)

    def write_ns(self, name, domain=None, fname=None, quota=True, limitrange=True):
        d = os.path.join(self.root, "clusters", "c1", "dev", "namespaces")
        os.makedirs(d, exist_ok=True)
        meta = {"name": name}
        if domain:
            meta["labels"] = {"spudossity.io/domain": domain}
        with open(os.path.join(d, (fname or name) + ".yaml"), "w") as f:
            yaml.safe_dump({"apiVersion": "v1", "kind": "Namespace", "metadata": meta}, f)
        docs = []
        if quota:
            docs.append({"apiVersion": "v1", "kind": "ResourceQuota",
                         "metadata": {"name": "compute", "namespace": name}})
        if limitrange:
            docs.append({"apiVersion": "v1", "kind": "LimitRange",
                         "metadata": {"name": "container-defaults", "namespace": name}})
        if docs:
            with open(os.path.join(d, name + "-quota.yaml"), "w") as f:
                yaml.safe_dump_all(docs, f)
        self.write_kustomization()

    def extra_doc(self, ns, doc):
        """Append a second document to <ns>-quota.yaml."""
        with open(os.path.join(self.root, "clusters/c1/dev/namespaces", ns + "-quota.yaml"), "a") as f:
            f.write("---\n")
            yaml.safe_dump(doc, f)

    def write_kustomization(self, exclude=()):
        d = os.path.join(self.root, "clusters", "c1", "dev", "namespaces")
        files = sorted(f for f in os.listdir(d) if f != "kustomization.yaml" and f not in exclude)
        with open(os.path.join(d, "kustomization.yaml"), "w") as f:
            yaml.safe_dump({"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization",
                            "resources": files}, f)

    def test_workload_namespace_without_quota_fails(self):
        self.write_ns("specialist-dev", "agents", quota=False)
        os.remove(os.path.join(self.root, "clusters/c1/dev/namespaces/specialist-dev-quota.yaml"))
        self.write_kustomization()
        errors = self.run_checks()
        self.assertTrue(any("specialist-dev has no ResourceQuota" in e for e in errors), errors)

    def test_quota_not_listed_in_kustomization_fails(self):
        self.write_kustomization(exclude=("specialist-dev-quota.yaml",))
        errors = self.run_checks()
        self.assertTrue(any("specialist-dev has no ResourceQuota" in e for e in errors), errors)

    def test_repo_every_workload_namespace_has_quota_and_limitrange(self):
        expected = {f"{a}-dev" for a in va.load_domains(ROOT)[0]}
        policies = va.load_policies(ROOT)
        for kind in ("ResourceQuota", "LimitRange"):
            self.assertEqual({ns: len(v) for ns, v in policies[kind].items()}, {ns: 1 for ns in expected}, kind)

    def test_namespace_with_quota_but_no_limitrange_fails(self):
        self.write_ns("specialist-dev", "agents", limitrange=False)
        errors = self.run_checks()
        self.assertTrue(any("specialist-dev has no LimitRange" in e for e in errors), errors)
        self.assertFalse(any("no ResourceQuota" in e for e in errors), errors)

    def test_namespace_with_limitrange_but_no_quota_fails(self):
        self.write_ns("specialist-dev", "agents", quota=False)
        errors = self.run_checks()
        self.assertTrue(any("specialist-dev has no ResourceQuota" in e for e in errors), errors)

    def test_duplicate_resourcequota_fails(self):
        self.extra_doc("specialist-dev", {"apiVersion": "v1", "kind": "ResourceQuota",
                                          "metadata": {"name": "second", "namespace": "specialist-dev"}})
        errors = self.run_checks()
        self.assertTrue(any("specialist-dev has 2 ResourceQuotas" in e for e in errors), errors)

    def test_duplicate_limitrange_fails(self):
        self.extra_doc("specialist-dev", {"apiVersion": "v1", "kind": "LimitRange",
                                          "metadata": {"name": "second", "namespace": "specialist-dev"}})
        errors = self.run_checks()
        self.assertTrue(any("specialist-dev has 2 LimitRanges" in e for e in errors), errors)

    def test_quota_requests_storage_fails(self):
        path =os.path.join(self.root, "clusters/c1/dev/namespaces/specialist-dev-quota.yaml")
        with open(path, "w") as f:
            yaml.safe_dump_all([
                {"kind": "ResourceQuota", "metadata": {"name": "compute", "namespace": "specialist-dev"},
                 "spec": {"hard": {"requests.storage": "10Gi"}}},
                {"kind": "LimitRange", "metadata": {"name": "d", "namespace": "specialist-dev"}},
            ], f)
        errors = self.run_checks()
        self.assertTrue(any("requests.storage" in e for e in errors), errors)

    def test_repo_quotas_do_not_request_storage(self):
        for docs in va.load_policies(ROOT)["ResourceQuota"].values():
            for doc in docs:
                self.assertNotIn("requests.storage", doc["spec"]["hard"])

    def test_workload_without_namespace_file_fails(self):
        self.write_domain("billing", "agents")
        errors = self.run_checks()
        self.assertTrue(any("workloads/billing has a domain.json but no Namespace" in e for e in errors), errors)

    def test_duplicate_namespace_name_fails(self):
        self.write_ns("specialist-dev", "agents", fname="specialist-dev-copy")
        errors = self.run_checks()
        self.assertTrue(any("duplicate Namespace/specialist-dev" in e for e in errors), errors)

    def run_checks(self, projects=None, root=None):
        errors = []
        va.check_namespaces(root or self.root, projects or self.projects, lambda p, m: errors.append(f"{p}: {m}"))
        return errors

    def test_valid_namespaces_pass(self):
        self.assertEqual(self.run_checks(), [])

    def test_repo_all_seven_namespaces_carry_their_domain_label(self):
        found = va.load_namespaces(ROOT)
        self.assertEqual(len(found), 7)
        for path, doc in found:
            name = doc["metadata"]["name"]
            expected = "games" if name == "games-dev" else "agents"
            self.assertEqual(doc["metadata"]["labels"]["spudossity.io/domain"], expected, path)
        self.assertEqual(self.run_checks(root=ROOT), [])

    def test_namespace_label_differs_from_domain_json_fails(self):
        self.write_ns("specialist-dev", "workloads")
        errors = self.run_checks()
        self.assertTrue(any("specialist-dev" in e and "domain.json" in e for e in errors), errors)

    def test_namespace_missing_label_fails(self):
        self.write_ns("specialist-dev")
        errors = self.run_checks()
        self.assertTrue(any("must set label" in e for e in errors), errors)

    def test_namespace_not_destination_of_own_domain_project_fails(self):
        projects = copy.deepcopy(self.projects)
        dests = projects["agents"][1]["spec"]["destinations"]
        dests[:] = [d for d in dests if d["namespace"] != "specialist-dev"]
        errors = self.run_checks(projects)
        self.assertTrue(any("specialist-dev must be a destination of AppProject/agents" in e for e in errors), errors)

    def test_namespace_destination_of_other_domain_project_fails(self):
        projects = copy.deepcopy(self.projects)
        projects["erp"] = ("erp.yaml", {"spec": {"destinations": [{"namespace": "specialist-dev"}]}})
        self.write_domain("billing", "erp")
        errors = self.run_checks(projects)
        self.assertTrue(any("must not be a destination of AppProject/erp" in e for e in errors), errors)

    def test_namespace_matching_is_exact_app_env_not_prefix(self):
        # 'mcp-gateway-dev' must resolve to app 'mcp-gateway', not to app 'mcp' by prefix.
        self.assertEqual(va.namespace_app("mcp-gateway-dev"), "mcp-gateway")
        self.write_domain("mcp", "erp")
        self.write_domain("mcp-gateway", "agents")
        self.write_ns("mcp-gateway-dev", "agents")
        self.write_ns("mcp-dev", "erp")
        projects = copy.deepcopy(self.projects)
        projects["agents"][1]["spec"]["destinations"].append({"namespace": "mcp-gateway-dev"})
        projects["erp"] = ("erp.yaml", {"spec": {"destinations": [{"namespace": "mcp-dev"}]}})
        errors = self.run_checks(projects)
        self.assertEqual(errors, [])

    def test_domain_project_prefix_namespace_of_other_app_not_flagged(self):
        self.write_domain("mcp", "erp")
        projects = copy.deepcopy(self.projects)
        projects["agents"][1]["spec"]["destinations"].append({"namespace": "mcp-gateway-dev"})
        errors = []
        va.check_domain_projects(projects, {"mcp": "erp", "mcp-gateway": "agents"}, lambda p, m: errors.append(m))
        self.assertEqual(errors, [])

    def test_namespace_of_unknown_app_fails(self):
        self.write_ns("ghost-dev", "agents")
        errors = self.run_checks()
        self.assertTrue(any("ghost-dev" in e and "not <app>-<env>" in e for e in errors), errors)

    def test_root_resolved_from_file_not_cwd(self):
        self.assertEqual(va.ROOT, os.path.abspath(ROOT))
        old = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, old)
        errors = []
        va.check_appsets(
            [("w.yaml", load(APPSET)), ("g.yaml", load(GAMES_APPSET))],
            self.projects, lambda p, m: errors.append(m),
        )
        self.assertEqual(errors, [])

    def test_no_namespace_manifests_fails_instead_of_skipping(self):
        empty = tempfile.TemporaryDirectory()
        self.addCleanup(empty.cleanup)
        os.makedirs(os.path.join(empty.name, "workloads", "orchestrator"))
        with open(os.path.join(empty.name, "workloads", "orchestrator", "domain.json"), "w") as f:
            json.dump({"domain": "agents"}, f)
        errors = self.run_checks(root=empty.name)
        self.assertTrue(any("no Namespace manifests" in e for e in errors), errors)

    def test_files_are_closed_no_resource_warnings(self):
        import warnings
        import gc
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            va.load_domains(ROOT)
            va.load_namespaces(ROOT)
            load_json(os.path.join(ROOT, "workloads/_template/domain.json"))
            gc.collect()
        self.assertEqual([w for w in caught if issubclass(w.category, ResourceWarning)], [])


class DomainNamespacesApp(unittest.TestCase):
    """Application/dev-namespaces: rendered resources must set metadata.namespace within permitted namespaces."""

    def setUp(self):
        self.app = load(os.path.join(ROOT, "clusters/aks-eastus2-01/dev/apps/namespaces.yaml"))
        self.project = load(os.path.join(PROJECTS, "domain-namespaces.yaml"))

    @staticmethod
    def resource(kind, namespace=None, name="x"):
        meta = {"name": name}
        if namespace:
            meta["namespace"] = namespace
        return {"apiVersion": "v1", "kind": kind, "metadata": meta}

    def check(self, docs):
        errors = []
        dest = self.app["spec"]["destination"]
        va.check_rendered_namespaces(
            "namespaces.yaml", "dev-namespaces", "domain-namespaces", self.project["spec"], dest,
            "clusters/aks-eastus2-01/dev/namespaces", lambda p, m: errors.append(m), render=lambda _: docs,
        )
        return errors

    def test_domain_namespaces_app_resources_in_permitted_namespaces_pass(self):
        self.assertEqual(self.app["spec"]["destination"]["namespace"], "agent-registry-dev")
        docs = [self.resource("Namespace", name="specialist-dev"),
                self.resource("ResourceQuota", "specialist-dev"),
                self.resource("LimitRange", "orchestrator-dev")]
        self.assertEqual(self.check(docs), [])

    def test_domain_namespaces_app_resource_in_nonpermitted_namespace_fails(self):
        docs = [self.resource("ResourceQuota", "specialist-dev"),
                self.resource("ResourceQuota", "kube-system")]
        errors = self.check(docs)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("kube-system", errors[0])

    def test_domain_namespaces_app_resource_without_namespace_fails(self):
        errors = self.check([self.resource("LimitRange")])
        self.assertTrue(any("must set metadata.namespace" in e for e in errors), errors)

    def test_domain_namespaces_app_other_kind_fails(self):
        errors = self.check([self.resource("ConfigMap", "specialist-dev")])
        self.assertTrue(any("ConfigMap" in e and "not allowed" in e for e in errors), errors)

    def test_render_error_fails(self):
        def boom(_):
            raise subprocess.CalledProcessError(1, "kubectl", stderr="bad kustomization")
        errors = []
        va.check_rendered_namespaces("n.yaml", "a", "p", self.project["spec"], {"server": va.IN_CLUSTER},
                                     "x", lambda p, m: errors.append(m), render=boom)
        self.assertTrue(any("bad kustomization" in e for e in errors), errors)

    def test_omitted_destination_namespace_fails(self):
        dests = self.project["spec"]["destinations"]
        self.assertFalse(va.destination_permitted(dests, va.IN_CLUSTER, "", ""))
        self.assertFalse(va.destination_permitted([], va.IN_CLUSTER, "", ""))
        self.assertTrue(va.destination_permitted(dests, va.IN_CLUSTER, "", "agent-registry-dev"))
        app = copy.deepcopy(self.app)
        del app["spec"]["destination"]["namespace"]
        self.assertFalse(va.destination_permitted(
            dests, app["spec"]["destination"]["server"], "", app["spec"]["destination"].get("namespace", "")))

    @unittest.skipUnless(shutil.which("kubectl"), "kubectl not installed")
    def test_repo_namespaces_dir_renders_and_passes(self):
        errors = []
        va.check_rendered_namespaces(
            "namespaces.yaml", "dev-namespaces", "domain-namespaces", self.project["spec"],
            self.app["spec"]["destination"], self.app["spec"]["source"]["path"], lambda p, m: errors.append(m))
        self.assertEqual(errors, [])

    def test_repo_dev_namespaces_app_uses_domain_namespaces_project(self):
        self.assertEqual(self.app["spec"]["project"], "domain-namespaces")
        self.assertNotIn("directory", self.app["spec"]["source"])


class DomainProjectBoundaries(unittest.TestCase):
    """Every domain AppProject (all but platform and default) is pinned to the gitops repo, the in-cluster
    server, no platform namespace, and a fixed clusterResourceWhitelist."""

    def setUp(self):
        names = sorted(f[:-5] for f in os.listdir(PROJECTS) if f.endswith(".yaml"))
        self.projects = {n: (f"{n}.yaml", load(os.path.join(PROJECTS, f"{n}.yaml"))) for n in names}
        self.domains = [n for n in names if n not in ("platform", "default")]

    def check(self, projects=None):
        errors = []
        va.check_domain_boundaries(projects or self.projects, lambda p, m: errors.append(f"{p}: {m}"))
        return errors

    def mutated(self, name, fn):
        projects = copy.deepcopy(self.projects)
        fn(projects[name][1]["spec"])
        return projects

    def test_repo_domain_projects_pass(self):
        self.assertEqual(sorted(self.domains), ["agents", "domain-namespaces", "games"])
        self.assertEqual(self.check(), [])

    def test_extra_source_repo_fails_for_every_domain_project(self):
        for n in self.domains:
            for repo in ("https://github.com/other/repo.git", "https://github.com/spudossity/other.git",
                         "https://github.com/spudossity/gitops", "*"):
                errors = self.check(self.mutated(n, lambda s: s["sourceRepos"].append(repo)))
                self.assertTrue(any("sourceRepos" in e for e in errors), (n, repo, errors))

    def test_foreign_destination_server_fails_for_every_domain_project(self):
        for n in self.domains:
            for server in ("https://other-cluster.example.com", "*"):
                errors = self.check(self.mutated(
                    n, lambda s: s["destinations"].append({"server": server, "namespace": "specialist-dev"})))
                self.assertTrue(any("must use server" in e for e in errors), (n, server, errors))
            errors = self.check(self.mutated(
                n, lambda s: s["destinations"].append({"name": "other", "namespace": "specialist-dev"})))
            self.assertTrue(any("must use server" in e for e in errors), (n, errors))

    def test_platform_namespace_destination_fails_for_every_domain_project(self):
        platform = self.projects["platform"][1]["spec"]["destinations"]
        namespaces = {d["namespace"] for d in platform} | {"kube-system", "default"}
        self.assertIn("argocd", namespaces)
        for n in self.domains:
            for ns in sorted(namespaces):
                errors = self.check(self.mutated(
                    n, lambda s: s["destinations"].append({"server": va.IN_CLUSTER, "namespace": ns})))
                self.assertTrue(any("platform namespace" in e for e in errors), (n, ns, errors))

    def test_future_domain_project_is_checked(self):
        projects = copy.deepcopy(self.projects)
        projects["erp"] = ("erp.yaml", {"spec": {
            "sourceRepos": ["https://github.com/other/repo.git"],
            "destinations": [{"server": "https://x", "namespace": "argocd"}]}})
        errors = self.check(projects)
        for needle in ("sourceRepos", "must use server", "platform namespace"):
            self.assertTrue(any(needle in e for e in errors), (needle, errors))

    def test_glob_destination_namespace_fails_for_every_domain_project(self):
        for n in self.domains:
            for ns in ("*", "kube-*", "team-?", "[a-z]*", "!argocd"):
                errors = self.check(self.mutated(
                    n, lambda s: s["destinations"].append({"server": va.IN_CLUSTER, "namespace": ns})))
                self.assertTrue(any("glob character" in e for e in errors), (n, ns, errors))

    def test_unlisted_project_with_wide_cluster_whitelist_fails(self):
        projects = copy.deepcopy(self.projects)
        projects["erp"] = ("erp.yaml", {"spec": {
            "sourceRepos": [va.GITOPS_REPO],
            "destinations": [{"server": va.IN_CLUSTER, "namespace": "erp-dev"}],
            "clusterResourceWhitelist": [{"group": "*", "kind": "*"}]}})
        errors = self.check(projects)
        self.assertTrue(any("AppProject/erp" in e and "DOMAIN_CLUSTER_RESOURCES" in e for e in errors), errors)

    def test_cluster_resource_whitelist_order_does_not_matter(self):
        pinned = va.DOMAIN_CLUSTER_RESOURCES
        va.DOMAIN_CLUSTER_RESOURCES = {**pinned, "agents": [
            {"group": "", "kind": "Namespace"}, {"group": "rbac.authorization.k8s.io", "kind": "ClusterRole"}]}
        self.addCleanup(setattr, va, "DOMAIN_CLUSTER_RESOURCES", pinned)
        reordered = [{"kind": "ClusterRole", "group": "rbac.authorization.k8s.io"}, {"group": "", "kind": "Namespace"}]
        self.assertEqual(self.check(self.mutated("agents", lambda s: s.update(clusterResourceWhitelist=reordered))), [])

    def test_agents_cluster_resource_whitelist_is_empty(self):
        self.assertEqual(self.projects["agents"][1]["spec"]["clusterResourceWhitelist"], [])
        for extra in ([{"group": "", "kind": "Namespace"}], [{"group": "*", "kind": "*"}]):
            errors = self.check(self.mutated("agents", lambda s: s.update(clusterResourceWhitelist=extra)))
            self.assertTrue(any("clusterResourceWhitelist" in e for e in errors), (extra, errors))
        errors = self.check(self.mutated("agents", lambda s: s.pop("clusterResourceWhitelist")))
        self.assertEqual(errors, [])

    def test_games_cluster_resource_whitelist_is_empty(self):
        self.assertEqual(va.DOMAIN_CLUSTER_RESOURCES["games"], [])
        self.assertEqual(self.projects["games"][1]["spec"]["clusterResourceWhitelist"], [])
        extra = [{"group": "", "kind": "Namespace"}]
        errors = self.check(self.mutated("games", lambda s: s.update(clusterResourceWhitelist=extra)))
        self.assertTrue(any("AppProject/games" in e and "clusterResourceWhitelist" in e for e in errors), errors)

    def test_domain_namespaces_cluster_resource_whitelist_is_namespace_only(self):
        self.assertEqual(self.projects["domain-namespaces"][1]["spec"]["clusterResourceWhitelist"],
                         [{"group": "", "kind": "Namespace"}])
        for wl in (
            [],
            [{"group": "", "kind": "Namespace"}, {"group": "rbac.authorization.k8s.io", "kind": "ClusterRole"}],
            [{"group": "*", "kind": "*"}],
        ):
            errors = self.check(self.mutated("domain-namespaces", lambda s: s.update(clusterResourceWhitelist=wl)))
            self.assertTrue(any("clusterResourceWhitelist" in e for e in errors), (wl, errors))


class RetireAppsProject(unittest.TestCase):
    """Design row 7: the legacy `apps` project and `workloads` domain value are gone."""

    def test_no_apps_appproject_manifest(self):
        self.assertFalse(os.path.exists(os.path.join(PROJECTS, "apps.yaml")))
        names = {load(os.path.join(PROJECTS, f))["metadata"]["name"] for f in os.listdir(PROJECTS) if f.endswith(".yaml")}
        self.assertNotIn("apps", names)

    def test_no_application_or_appset_uses_project_apps(self):
        for base, _, files in os.walk(os.path.join(ROOT, "clusters")):
            for fname in files:
                if not fname.endswith((".yaml", ".yml")):
                    continue
                with open(os.path.join(base, fname)) as f:
                    for doc in yaml.safe_load_all(f):
                        if not isinstance(doc, dict) or doc.get("kind") not in ("Application", "ApplicationSet"):
                            continue
                        spec = doc.get("spec") or {}
                        project = spec.get("project") or ((spec.get("template") or {}).get("spec") or {}).get("project")
                        self.assertNotEqual(project, "apps", os.path.join(base, fname))

    def test_no_workloads_domain_label_value_in_repo(self):
        needle = "spudossity.io/domain: " + "workloads"  # concatenated so this file does not match itself
        out = subprocess.run(["git", "grep", "-n", "-F", needle], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertEqual(out.stdout, "")

    def test_temporal_ingress_allows_only_agents_domain(self):
        policy = load(os.path.join(ROOT, "apps/temporal/base/networkpolicy.yaml"))
        values = [
            peer["namespaceSelector"]["matchLabels"]["spudossity.io/domain"]
            for rule in policy["spec"]["ingress"] for peer in rule["from"]
            if "spudossity.io/domain" in ((peer.get("namespaceSelector") or {}).get("matchLabels") or {})
        ]
        self.assertEqual(values, ["agents"])


if __name__ == "__main__":
    unittest.main()
