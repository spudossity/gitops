"""Validate Argo CD Application and AppProject manifests against the CRD schemas
shipped in the rendered argo-cd chart, and enforce AppProject policy invariants.

Usage: validate-applications.py <rendered-chart.yaml> <manifest.yaml>...
"""
import fnmatch
import glob
import re
import sys

import jsonschema
import yaml

PRUNE_FALSE = "argocd.argoproj.io/sync-options"
IN_CLUSTER = "https://kubernetes.default.svc"
APPS_DENIED_REPOS = (
    "https://github.com/attacker/evil.git",
    "https://evil.example/helm-charts",
    "https://github.com/spudossity/gitops.git",
    "https://github.com/spudossity/gitops",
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
            if name in ("applications.argoproj.io", "appprojects.argoproj.io"):
                schemas[name] = doc["spec"]["versions"][-1]["schema"]["openAPIV3Schema"]
    for name in ("applications.argoproj.io", "appprojects.argoproj.io"):
        assert name in schemas, f"{name} CRD not found in rendered chart"
    validators = {k: jsonschema.Draft7Validator(v) for k, v in schemas.items()}

    failed = False

    def error(path, msg):
        nonlocal failed
        failed = True
        print(f"::error file={path}::{msg}")

    apps, projects = [], {}
    paths = sorted({p for m in manifests for p in glob.glob(m)})
    for path in paths:
        for doc in yaml.safe_load_all(open(path)):
            if not doc:
                continue
            kind = doc.get("kind")
            crd = {"Application": "applications.argoproj.io", "AppProject": "appprojects.argoproj.io"}.get(kind)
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

    print(f"checked {len(apps)} Application and {len(projects)} AppProject manifest(s)")
    return 1 if failed or not apps else 0


if __name__ == "__main__":
    sys.exit(main())
