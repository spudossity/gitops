"""Validate Argo CD Application, ApplicationSet and AppProject manifests against the
CRD schemas shipped in the rendered argo-cd chart, and enforce AppProject policy invariants.

Usage: validate-applications.py <rendered-chart.yaml> <manifest.yaml>...
"""
import fnmatch
import glob
import re
import sys

import jsonschema
import yaml

CRDS = ("applications.argoproj.io", "applicationsets.argoproj.io", "appprojects.argoproj.io")
PRUNE_FALSE = "argocd.argoproj.io/sync-options"
GITOPS_REPO = "https://github.com/spudossity/gitops.git"
IN_CLUSTER = "https://kubernetes.default.svc"
APPS_DENIED_REPOS = (
    "https://github.com/attacker/evil.git",
    "https://evil.example/helm-charts",
    "https://github.com/spudossity/infra.git",
    "https://github.com/spudossity/infra",
)
APPS_UNKNOWN_SERVERS = ("https://other-cluster.example.com", "https://untrusted.example.com")


def normalize(url):
    # Mirrors argo-cd util/git.NormalizeGitURL for https URLs.
    return url.strip().lower().removesuffix(".git")


def glob_match(pattern, value, separator=None):
    if pattern == "*":
        return True
    if separator:
        # '*' does not cross the separator (gobwas/glob with separators).
        rx = "".join("[^/]*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
        return re.fullmatch(rx, value) is not None
    return fnmatch.fnmatchcase(value, pattern)


def pattern_match(pattern, value, separator=None):
    if pattern.startswith("!"):
        return not glob_match(pattern[1:], value, separator)
    return glob_match(pattern, value, separator)


def source_permitted(patterns, repo):
    repo = normalize(repo)
    any_matched = False
    for p in patterns or []:
        deny = p.startswith("!")
        p = "!" + normalize(p[1:]) if deny else normalize(p)
        matched = pattern_match(p, repo, "/")
        if matched:
            any_matched = True
        elif deny:
            return False
    return any_matched


def destination_permitted(destinations, server, name, namespace):
    any_matched = False
    for d in destinations or []:
        d_name, d_server, d_ns = d.get("name", ""), d.get("server", ""), d.get("namespace", "")
        name_ok = bool(name) and pattern_match(d_name, name)
        server_ok = bool(server) and pattern_match(d_server, server)
        ns_ok = pattern_match(d_ns, namespace)
        if ns_ok:
            if name and d_name.startswith("!") and glob_match(d_name[1:], name):
                return False
            if server and d_server.startswith("!") and glob_match(d_server[1:], server):
                return False
        if (server_ok or name_ok) and ns_ok:
            any_matched = True
        elif ((not name_ok and d_name.startswith("!")) or (not server_ok and d_server.startswith("!"))) and ns_ok:
            return False
        elif not ns_ok and d_ns.startswith("!") and (server_ok or name_ok):
            return False
    return any_matched


def has_prune_false(doc):
    opts = (doc.get("metadata", {}).get("annotations") or {}).get(PRUNE_FALSE, "")
    return "Prune=false" in [o.strip() for o in opts.split(",")]


def main():
    rendered, *manifests = sys.argv[1:]
    schemas = {}
    for doc in yaml.safe_load_all(open(rendered)):
        if doc and doc.get("kind") == "CustomResourceDefinition":
            name = doc["metadata"]["name"]
            if name in CRDS:
                schemas[name] = doc["spec"]["versions"][-1]["schema"]["openAPIV3Schema"]
    for name in CRDS:
        assert name in schemas, f"{name} CRD not found in rendered chart"
    validators = {k: jsonschema.Draft7Validator(v) for k, v in schemas.items()}

    failed = False

    def error(path, msg):
        nonlocal failed
        failed = True
        print(f"::error file={path}::{msg}")

    apps, projects, appsets = [], {}, []
    paths = sorted({p for m in manifests for p in glob.glob(m)})
    for path in paths:
        for doc in yaml.safe_load_all(open(path)):
            if not doc:
                continue
            kind = doc.get("kind")
            crd = {
                "Application": "applications.argoproj.io",
                "ApplicationSet": "applicationsets.argoproj.io",
                "AppProject": "appprojects.argoproj.io",
            }.get(kind)
            if not crd:
                continue
            errors = sorted(validators[crd].iter_errors(doc), key=lambda e: list(e.path))
            for e in errors:
                error(path, f"{'/'.join(map(str, e.path))}: {e.message}")
            name = doc.get("metadata", {}).get("name")
            if not errors:
                print(f"ok {path}: {kind}/{name}")
            if kind == "Application":
                apps.append((path, doc))
            elif kind == "ApplicationSet":
                appsets.append((path, doc))
            elif name in projects:
                error(path, f"duplicate AppProject {name}")
            else:
                projects[name] = (path, doc)

    # default must exist and deny everything.
    if "default" not in projects:
        error("<manifests>", "AppProject/default is missing")
    else:
        path, doc = projects["default"]
        spec = doc.get("spec", {})
        for field in ("sourceRepos", "destinations", "clusterResourceWhitelist"):
            if spec.get(field) != []:
                error(path, f"AppProject/default spec.{field} must be [] (deny all)")
        if {"group": "*", "kind": "*"} not in (spec.get("namespaceResourceBlacklist") or []):
            error(path, "AppProject/default must blacklist all namespaced resources ({group: '*', kind: '*'})")
        if not has_prune_false(doc):
            error(path, "AppProject/default must set argocd.argoproj.io/sync-options: Prune=false")

    # apps must not reach cluster scope, external/platform repos, other clusters, or platform namespaces.
    if "apps" in projects:
        path, doc = projects["apps"]
        spec = doc.get("spec", {})
        if spec.get("clusterResourceWhitelist"):
            error(path, "AppProject/apps spec.clusterResourceWhitelist must be empty")
        repos = spec.get("sourceRepos") or []
        for repo in repos:
            if repo.startswith("!") or any(c in repo for c in "*?"):
                error(path, f"AppProject/apps sourceRepos entry {repo!r} must be an explicit repo URL "
                            "(no '!' negations or wildcards)")
        for url in APPS_DENIED_REPOS:
            if source_permitted(repos, url):
                error(path, f"AppProject/apps must deny source repo {url}")
        apps_dests = spec.get("destinations") or []
        for d in apps_dests:
            if d.get("server") != IN_CLUSTER:
                error(path, f"AppProject/apps destination {d} must set server: {IN_CLUSTER}")
        for server in APPS_UNKNOWN_SERVERS:
            if destination_permitted(apps_dests, server, "", "workloads"):
                error(path, f"AppProject/apps must deny unknown cluster server {server}")
        if "platform" in projects:
            for d in projects["platform"][1].get("spec", {}).get("destinations") or []:
                ns = d.get("namespace", "")
                if not ns or "*" in ns or "?" in ns or ns.startswith("!"):
                    continue
                server = d.get("server") or IN_CLUSTER
                if destination_permitted(apps_dests, server, d.get("name", ""), ns):
                    error(path, f"AppProject/apps must deny platform namespace {ns}")

    for path, doc in apps:
        name = doc.get("metadata", {}).get("name")
        spec = doc.get("spec", {})
        project = spec.get("project")
        if not project or project == "default":
            error(path, f"Application/{name} must set spec.project to a scoped project (not default)")
            continue
        if project not in projects:
            error(path, f"Application/{name} references unknown AppProject {project}")
            continue
        pspec = projects[project][1].get("spec", {})
        sources = spec.get("sources") or ([spec["source"]] if spec.get("source") else [])
        for src in sources:
            repo = src.get("repoURL", "")
            if not source_permitted(pspec.get("sourceRepos"), repo):
                error(path, f"Application/{name}: repo {repo} is not permitted by AppProject/{project}")
        dest = spec.get("destination", {})
        ns = dest.get("namespace", "")
        if not destination_permitted(pspec.get("destinations"), dest.get("server", ""), dest.get("name", ""), ns):
            error(path, f"Application/{name}: destination {dest.get('server') or dest.get('name')} namespace {ns} "
                        f"is not permitted by AppProject/{project}")

    check_appsets(appsets, projects, error)

    print(f"checked {len(apps)} Application, {len(appsets)} ApplicationSet and {len(projects)} AppProject manifest(s)")
    return 1 if failed or not apps else 0


def check_appsets(appsets, projects, error):
    """ApplicationSets that generate project apps Applications must only scan workloads/*."""
    for path, doc in appsets:
        name = doc.get("metadata", {}).get("name")
        spec = doc.get("spec", {})
        template_spec = (spec.get("template") or {}).get("spec") or {}
        generators = spec.get("generators") or []
        dirs = [d for g in generators for d in (g.get("git") or {}).get("directories") or []]
        scans_workloads = any(str(d.get("path", "")).startswith("workloads/") and not d.get("exclude") for d in dirs)
        if template_spec.get("project") != "apps" and not scans_workloads:
            continue
        if template_spec.get("project") != "apps":
            error(path, f"ApplicationSet/{name} scans workloads/ but template spec.project is not apps")
        if "apps" in projects and not source_permitted(
            projects["apps"][1].get("spec", {}).get("sourceRepos"), GITOPS_REPO
        ):
            error(path, f"ApplicationSet/{name}: repo {GITOPS_REPO} is not permitted by AppProject/apps")
        if not generators or any("git" not in g for g in generators):
            error(path, f"ApplicationSet/{name} must use only git generators")
        for g in generators:
            git = g.get("git") or {}
            if normalize(git.get("repoURL", "")) != normalize(GITOPS_REPO):
                error(path, f"ApplicationSet/{name} git generator repoURL must be {GITOPS_REPO}")
            if not git.get("directories"):
                error(path, f"ApplicationSet/{name} git generator must select directories")
        included = [d for d in dirs if not d.get("exclude")]
        excluded = [str(d.get("path", "")) for d in dirs if d.get("exclude")]
        if not included:
            error(path, f"ApplicationSet/{name} must include a workloads/ directory")
        for d in included:
            if not str(d.get("path", "")).startswith("workloads/"):
                error(path, f"ApplicationSet/{name} directory {d.get('path')!r} must be under workloads/ "
                            "(never apps/ or clusters/)")
        if not any(fnmatch.fnmatchcase("workloads/_template/overlays/dev", p) for p in excluded):
            error(path, f"ApplicationSet/{name} must exclude workloads/_template")



if __name__ == "__main__":
    sys.exit(main())
