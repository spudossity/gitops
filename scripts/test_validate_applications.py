"""Domain tests for scripts/validate-applications.py (run: python -m unittest scripts/test_validate_applications.py)."""
import copy
import importlib.util
import json
import os
import tempfile
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
_spec = importlib.util.spec_from_file_location("validate_applications", os.path.join(HERE, "validate-applications.py"))
va = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(va)

APPSET = os.path.join(ROOT, "clusters/aks-eastus2-01/dev/apps/workloads.yaml")
PROJECTS = os.path.join(ROOT, "clusters/aks-eastus2-01/platform/projects")


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


class DomainChecks(unittest.TestCase):
    def setUp(self):
        self.appset = load(APPSET)
        self.projects = {
            n: (f"{n}.yaml", load(os.path.join(PROJECTS, f"{n}.yaml")))
            for n in ("agents", "apps", "domain-namespaces")
        }
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.apps = [
            d for d in os.listdir(os.path.join(ROOT, "workloads"))
            if os.path.isdir(os.path.join(ROOT, "workloads", d)) and not d.startswith("_")
        ]
        for app in self.apps:
            self.write_domain(app, "agents")

    def write_domain(self, app, domain):
        os.makedirs(os.path.join(self.root, "workloads", app), exist_ok=True)
        with open(os.path.join(self.root, "workloads", app, "domain.json"), "w") as f:
            json.dump({"domain": domain}, f)

    def run_checks(self, appset=None, projects=None):
        errors = []
        va.check_appsets(
            [("workloads.yaml", appset or self.appset)],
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
        self.assertEqual(sorted(domains), sorted(self.apps))
        self.assertEqual(set(domains.values()), {"agents"})
        self.assertEqual(load_json(os.path.join(ROOT, "workloads/_template/domain.json")), {"domain": "agents"})

    def test_all_six_applications_render_under_agents(self):
        tpl = self.appset["spec"]["template"]
        self.assertEqual(tpl["spec"]["project"], "agents")
        self.assertEqual(tpl["metadata"]["labels"]["spudossity.io/domain"], "agents")
        paths = [d["path"] for d in self.appset["spec"]["generators"][0]["git"]["directories"] if not d.get("exclude")]
        self.assertEqual(len(paths), 6)
        self.assertEqual(sorted(p.split("/")[1] for p in paths), sorted(self.apps))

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


def load_json(path):
    with open(path) as f:
        return json.load(f)


class NamespaceChecks(unittest.TestCase):
    def setUp(self):
        self.projects = {
            n: (f"{n}.yaml", load(os.path.join(PROJECTS, f"{n}.yaml"))) for n in ("agents", "apps", "domain-namespaces")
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

    def write_ns(self, name, domain=None, fname=None):
        d = os.path.join(self.root, "clusters", "c1", "dev", "namespaces")
        os.makedirs(d, exist_ok=True)
        meta = {"name": name}
        if domain:
            meta["labels"] = {"spudossity.io/domain": domain}
        with open(os.path.join(d, (fname or name) + ".yaml"), "w") as f:
            yaml.safe_dump({"apiVersion": "v1", "kind": "Namespace", "metadata": meta}, f)

    def run_checks(self, projects=None, root=None):
        errors = []
        va.check_namespaces(root or self.root, projects or self.projects, lambda p, m: errors.append(f"{p}: {m}"))
        return errors

    def test_valid_namespaces_pass(self):
        self.assertEqual(self.run_checks(), [])

    def test_repo_all_six_namespaces_carry_agents_label(self):
        found = va.load_namespaces(ROOT)
        self.assertEqual(len(found), 6)
        for path, doc in found:
            self.assertEqual(doc["metadata"]["labels"]["spudossity.io/domain"], "agents", path)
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
        projects = copy.deepcopy(self.projects)
        projects["erp"] = ("erp.yaml", {"spec": {"destinations": []}})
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
        va.check_appsets([("w.yaml", load(APPSET))], self.projects, lambda p, m: errors.append(m))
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


if __name__ == "__main__":
    unittest.main()
