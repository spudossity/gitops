"""Validate Argo CD Application, ApplicationSet and AppProject manifests against the
CRD schemas shipped in the rendered argo-cd chart, and enforce AppProject policy invariants.

Usage: validate-applications.py <rendered-chart.yaml> <manifest.yaml>...
"""
import fnmatch
import glob
import json
import os
import re
import subprocess
import sys

import jsonschema
import yaml

# Repo root comes from this file, not the cwd, so running from another directory cannot skip checks.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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


RFC1123_SUBDOMAIN = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")
NAME_SEGMENT = re.compile(r"{{\s*index\s+\.path\.segments\s+(\d+)\s*}}")
NAME_FIELD = re.compile(r"{{\s*\.path\.(path|basename)\s*}}")


class BadPattern(Exception):
    pass


def path_match(pattern, name):
    """Go path.Match: '*', '?' and '[...]' never match '/'."""
    while pattern:
        star = pattern.startswith("*")
        pattern = pattern.lstrip("*")
        end, in_class = 0, False
        while end < len(pattern) and (in_class or pattern[end] != "*"):
            if pattern[end] == "\\":
                end += 1
            elif pattern[end] == "[":
                in_class = True
            elif pattern[end] == "]":
                in_class = False
            end += 1
        chunk, pattern = pattern[:end], pattern[end:]
        if star and not chunk:
            return "/" not in name
        rest, ok = match_chunk(chunk, name)
        if ok and (not rest or pattern):
            name = rest
            continue
        if star:
            for i, c in enumerate(name):
                if c == "/":
                    break
                rest, ok = match_chunk(chunk, name[i + 1:])
                if ok and (not rest or pattern):
                    name = rest
                    break
            else:
                return False
            continue
        return False
    return not name


def match_chunk(chunk, s):
    while chunk:
        if not s:
            return s, False
        c = chunk[0]
        if c == "[":
            r, s = s[0], s[1:]
            chunk = chunk[1:]
            negated = chunk.startswith("^")
            chunk = chunk[1:] if negated else chunk
            matched, ranges = False, 0
            while True:
                if chunk.startswith("]") and ranges:
                    chunk = chunk[1:]
                    break
                lo, chunk = class_char(chunk)
                hi = lo
                if chunk.startswith("-"):
                    hi, chunk = class_char(chunk[1:])
                matched = matched or lo <= r <= hi
                ranges += 1
            if matched == negated:
                return s, False
            continue
        if c == "?":
            if s[0] == "/":
                return s, False
            s, chunk = s[1:], chunk[1:]
            continue
        if c == "\\":
            chunk = chunk[1:]
            if not chunk:
                raise BadPattern(chunk)
        if chunk[0] != s[0]:
            return s, False
        s, chunk = s[1:], chunk[1:]
    return s, True


def class_char(chunk):
    if not chunk or chunk[0] in "-]":
        raise BadPattern(chunk)
    if chunk[0] == "\\":
        chunk = chunk[1:]
        if not chunk:
            raise BadPattern(chunk)
    if len(chunk) == 1:
        raise BadPattern(chunk)
    return chunk[0], chunk[1:]


def generated_name(template, path):
    """Render the goTemplate metadata.name of a directory generator, or None if unsupported."""
    segments = path.split("/")
    fields = {"path": path, "basename": segments[-1]}

    def segment(m):
        i = int(m.group(1))
        return segments[i] if i < len(segments) else "\0"

    out = NAME_SEGMENT.sub(segment, template)
    out = NAME_FIELD.sub(lambda m: fields[m.group(1)], out)
    return None if "{{" in out else out


def repo_directories(root):
    dirs = []
    for dirpath, dirnames, _ in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for d in dirnames:
            dirs.append(os.path.relpath(os.path.join(dirpath, d), root))
    return sorted(dirs)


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


def omitted_namespace_permitted(destinations, server, name):
    """An omitted destination.namespace is safe only when the project has at least one destination and
    every destination names an explicit namespace (no '*', '?' or '!') on the Application's cluster."""
    if not destinations:
        return False
    for d in destinations:
        d_name, d_server, d_ns = d.get("name", ""), d.get("server", ""), d.get("namespace", "")
        if not d_ns or any(c in d_ns for c in "*?!"):
            return False
        on_cluster = (bool(server) and pattern_match(d_server, server)) or (bool(name) and pattern_match(d_name, name))
        if not on_cluster or d_server.startswith("!") or d_name.startswith("!"):
            return False
    return True


def destination_permitted(destinations, server, name, namespace):
    if namespace == "":
        return omitted_namespace_permitted(destinations, server, name)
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
    with open(rendered) as f:
        rendered_docs = list(yaml.safe_load_all(f))
    for doc in rendered_docs:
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
        with open(path) as f:
            docs = list(yaml.safe_load_all(f))
        for doc in docs:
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
        elif ns == "":
            for src in sources:
                if normalize(src.get("repoURL", "")) == normalize(GITOPS_REPO) and src.get("path"):
                    check_rendered_namespaces(path, name, project, pspec, dest, src["path"], error)

    check_appsets(appsets, projects, error, root=ROOT)
    check_namespaces(ROOT, projects, error)

    print(f"checked {len(apps)} Application, {len(appsets)} ApplicationSet and {len(projects)} AppProject manifest(s)")
    return 1 if failed or not apps else 0


def kustomize_render(directory):
    """Render a kustomization directory with kubectl; returns the parsed documents."""
    out = subprocess.run(["kubectl", "kustomize", directory], capture_output=True, text=True, check=True)
    return [d for d in yaml.safe_load_all(out.stdout) if d]


CLUSTER_SCOPED_OK = ("Namespace",)
NAMESPACED_OK = ("ResourceQuota", "LimitRange")


def check_rendered_namespaces(path, name, project, pspec, dest, source_path, error, render=kustomize_render, root=None):
    """Application omits destination.namespace, so every rendered namespaced resource must set
    metadata.namespace to a namespace the AppProject permits. Only Namespace may be cluster-scoped."""
    try:
        docs = render(os.path.join(root or ROOT, source_path))
    except (subprocess.CalledProcessError, OSError, yaml.YAMLError) as e:
        detail = getattr(e, "stderr", None) or str(e)
        error(path, f"Application/{name}: kubectl kustomize {source_path} failed: {detail.strip()}")
        return
    for doc in docs:
        kind = doc.get("kind")
        meta = doc.get("metadata") or {}
        label = f"{kind}/{meta.get('name')}"
        if kind in CLUSTER_SCOPED_OK:
            continue
        if kind not in NAMESPACED_OK:
            error(path, f"Application/{name} omits destination.namespace, so {label} in {source_path} "
                        f"is not allowed (only {', '.join(CLUSTER_SCOPED_OK + NAMESPACED_OK)})")
            continue
        ns = meta.get("namespace")
        if not ns:
            error(path, f"Application/{name} omits destination.namespace, so {label} in {source_path} "
                        "must set metadata.namespace")
        elif not destination_permitted(pspec.get("destinations"), dest.get("server", ""), dest.get("name", ""), ns):
            error(path, f"Application/{name}: {label} in {source_path} has namespace {ns}, which is not "
                        f"permitted by AppProject/{project}")


def load_domains(root):
    """Map workload app name -> domain from workloads/<app>/domain.json; _* directories are skipped."""
    domains, problems = {}, []
    for d in sorted(glob.glob(os.path.join(root, "workloads", "*", ""))):
        app = os.path.basename(os.path.dirname(d))
        if app.startswith("_"):
            continue
        f = os.path.join(d, "domain.json")
        if not os.path.exists(f):
            problems.append((f"workloads/{app}/domain.json", "missing; every workload must declare its domain"))
            continue
        try:
            with open(f) as fh:
                value = json.load(fh).get("domain")
        except (ValueError, AttributeError):
            value = None
        if not isinstance(value, str) or not value:
            problems.append((f"workloads/{app}/domain.json", 'must be a JSON object {"domain": "<name>"}'))
            continue
        domains[app] = value
    return domains, problems


def namespace_app(ns):
    """Exact <app>-<env> split: env is the last hyphen-free segment, so 'mcp-gateway-dev' is app
    'mcp-gateway', never app 'mcp'. Returns None when ns has no '-'."""
    app, sep, env = ns.rpartition("-")
    return app if sep and app and env else None


def load_namespaces(root):
    """Namespace manifests in clusters/*/dev/namespaces/*.yaml (.example files are not matched)."""
    found = []
    for path in sorted(glob.glob(os.path.join(root, "clusters", "*", "dev", "namespaces", "*.yaml"))):
        with open(path) as f:
            docs = list(yaml.safe_load_all(f))
        rel = os.path.relpath(path, root)
        found += [(rel, d) for d in docs if d and d.get("kind") == "Namespace"]
    return found


def check_namespaces(root, projects, error):
    """Each workload namespace carries the domain label from workloads/<app>/domain.json and is a
    destination of AppProject/<domain> and of no other domain project."""
    domains, _ = load_domains(root)
    namespaces = load_namespaces(root)
    if domains and not namespaces:
        error("clusters/*/dev/namespaces", "no Namespace manifests found; workload namespaces must be declared")
    domain_projects = set(domains.values())
    seen = set()
    for path, doc in namespaces:
        ns = (doc.get("metadata") or {}).get("name", "")
        if ns in seen:
            error(path, f"duplicate Namespace/{ns}")
            continue
        seen.add(ns)
        app = namespace_app(ns)
        if app not in domains:
            error(path, f"Namespace/{ns} is not <app>-<env> of any workloads/<app> with a domain.json")
            continue
        domain = domains[app]
        label = ((doc.get("metadata") or {}).get("labels") or {}).get("spudossity.io/domain")
        if not label:
            error(path, f"Namespace/{ns} must set label spudossity.io/domain")
        elif label != domain:
            error(path, f"Namespace/{ns} label spudossity.io/domain is {label!r} but "
                        f"workloads/{app}/domain.json says {domain!r}")
        for project in sorted(domain_projects | ({label} if label else set())):
            listed = project in projects and any(
                d.get("namespace") == ns for d in projects[project][1].get("spec", {}).get("destinations") or []
            )
            if project == domain and not listed:
                error(path, f"Namespace/{ns} must be a destination of AppProject/{domain}")
            elif project != domain and listed:
                error(path, f"Namespace/{ns} (domain {domain!r}) must not be a destination of "
                            f"AppProject/{project}")

    declared = {namespace_app((d.get("metadata") or {}).get("name", "")) for _, d in namespaces}
    for app in sorted(domains):
        if app not in declared:
            error("clusters/*/dev/namespaces", f"workloads/{app} has a domain.json but no Namespace "
                                               f"<{app}>-<env> manifest")

    quotas = load_quotas(root)
    for path, doc in namespaces:
        ns = (doc.get("metadata") or {}).get("name", "")
        if namespace_app(ns) in domains and ns not in quotas:
            error(path, f"Namespace/{ns} has no ResourceQuota: add {ns}-quota.yaml with a ResourceQuota "
                        "(metadata.namespace set) and list it in the directory's kustomization.yaml")


def load_quotas(root):
    """Namespaces that have a ResourceQuota in a file listed by the sibling kustomization.yaml."""
    found = set()
    for k in sorted(glob.glob(os.path.join(root, "clusters", "*", "dev", "namespaces", "kustomization.yaml"))):
        d = os.path.dirname(k)
        with open(k) as f:
            resources = (yaml.safe_load(f) or {}).get("resources") or []
        for r in resources:
            p = os.path.join(d, str(r))
            if not p.endswith(".yaml") or not os.path.isfile(p):
                continue
            with open(p) as f:
                for doc in yaml.safe_load_all(f):
                    if doc and doc.get("kind") == "ResourceQuota":
                        found.add((doc.get("metadata") or {}).get("namespace"))
    return found


def check_domain_projects(projects, domains, error):
    """A domain project lists only namespaces (<app>-<env>) of apps in its own domain."""
    for domain in sorted(set(domains.values())):
        if domain not in projects:
            continue
        path, doc = projects[domain]
        for d in doc.get("spec", {}).get("destinations") or []:
            ns = d.get("namespace", "")
            if not ns or any(c in ns for c in "*?!"):
                error(path, f"AppProject/{domain} destination namespace {ns!r} must be an explicit namespace")
                continue
            for app, app_domain in domains.items():
                if namespace_app(ns) == app and app_domain != domain:
                    error(path, f"AppProject/{domain} lists namespace {ns} of app {app}, whose "
                                f"domain.json says {app_domain!r}")


def check_appsets(appsets, projects, error, root=None):
    """ApplicationSets that generate workload Applications must list explicit overlays whose
    domain.json names the ApplicationSet's project and domain label; each overlay is listed once."""
    root = root or ROOT
    domains, problems = load_domains(root)
    for path, msg in problems:
        error(path, msg)
    listed = {}
    for path, doc in appsets:
        name = doc.get("metadata", {}).get("name")
        spec = doc.get("spec", {})
        template = spec.get("template") or {}
        template_spec = template.get("spec") or {}
        project = template_spec.get("project")
        generators = spec.get("generators") or []
        dirs = [d for g in generators for d in (g.get("git") or {}).get("directories") or []]
        scans_workloads = any(str(d.get("path", "")).startswith("workloads/") and not d.get("exclude") for d in dirs)
        if project != "apps" and not scans_workloads:
            continue
        if project in projects and not source_permitted(
            projects[project][1].get("spec", {}).get("sourceRepos"), GITOPS_REPO
        ):
            error(path, f"ApplicationSet/{name}: repo {GITOPS_REPO} is not permitted by AppProject/{project}")
        label = ((template.get("metadata") or {}).get("labels") or {}).get("spudossity.io/domain")
        for d in dirs:
            p = str(d.get("path", ""))
            if d.get("exclude") or not p.startswith("workloads/"):
                continue
            parts = p.split("/")
            if len(parts) < 2 or any(c in parts[1] for c in "*?[{"):
                error(path, f"ApplicationSet/{name} directory {p!r} must name one explicit workloads/<app> "
                            "overlay (no wildcard in the app segment)")
                continue
            app = parts[1]
            listed.setdefault(app, []).append(name)
            domain = domains.get(app)
            if domain is None:
                continue
            if project != domain:
                error(path, f"ApplicationSet/{name} lists {app} with project {project!r} but "
                            f"workloads/{app}/domain.json says domain {domain!r}")
            if label != domain:
                error(path, f"ApplicationSet/{name} lists {app} with label spudossity.io/domain {label!r} but "
                            f"workloads/{app}/domain.json says domain {domain!r}")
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
        if not any(path_match(p, "workloads/_template/overlays/aks-eastus2-01/dev") for p in excluded):
            error(path, f"ApplicationSet/{name} must exclude workloads/_template")

    if appsets:
        for app in domains:
            names = listed.get(app, [])
            if len(names) != 1:
                error("<manifests>", f"workloads/{app} overlay must be listed in exactly one domain "
                                     f"ApplicationSet, found {len(names)}: {names}")

    check_domain_projects(projects, domains, error)
    check_directory_generators(appsets, error, root)


def check_directory_generators(appsets, error, root=ROOT):
    """ApplicationSet git directory generators match with Go path.Match, where '**' is not recursive."""
    directories = None
    for path, doc in appsets:
        name = doc.get("metadata", {}).get("name")
        spec = doc.get("spec", {})
        name_template = str((spec.get("template") or {}).get("metadata", {}).get("name", ""))
        for g in spec.get("generators") or []:
            dirs = (g.get("git") or {}).get("directories")
            if not dirs:
                continue
            bad = False
            for d in dirs:
                p = str(d.get("path", ""))
                if "**" in p:
                    error(path, f"ApplicationSet/{name} directory {p!r} uses '**', which Go path.Match does not "
                                "match across '/'; use one '*' per path segment")
                    bad = True
            if bad:
                continue
            if directories is None:
                directories = repo_directories(root)
            for directory in directories:
                try:
                    included = any(path_match(str(d.get("path", "")), directory) for d in dirs if not d.get("exclude"))
                    excluded = any(path_match(str(d.get("path", "")), directory) for d in dirs if d.get("exclude"))
                except BadPattern as e:
                    error(path, f"ApplicationSet/{name} has a malformed directory pattern: {e}")
                    break
                if not included or excluded:
                    continue
                generated = generated_name(name_template, directory) if spec.get("goTemplate") else None
                if generated is None or "\0" in generated:
                    continue
                if len(generated) > 253 or not RFC1123_SUBDOMAIN.fullmatch(generated):
                    error(path, f"ApplicationSet/{name} directory {directory!r} generates Application name "
                                f"{generated!r}, which is not a valid RFC 1123 subdomain")



if __name__ == "__main__":
    sys.exit(main())
