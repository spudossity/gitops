import fnmatch
import unittest
from pathlib import Path

import yaml

PROJECTS = Path(__file__).resolve().parent.parent / "clusters/aks-eastus2-01/platform/projects"


def matches(entries, group, kind):
    return any(
        fnmatch.fnmatchcase(group, e["group"]) and fnmatch.fnmatchcase(kind, e["kind"])
        for e in entries
    )


def namespaced_permitted(spec, group, kind):
    whitelist = spec.get("namespaceResourceWhitelist")
    allowed = whitelist is None or matches(whitelist, group, kind)
    return allowed and not matches(spec.get("namespaceResourceBlacklist") or [], group, kind)


class ProjectsTest(unittest.TestCase):
    def test_agents_project_blacklists_gateway_kinds_except_httproute(self):
        spec = yaml.safe_load((PROJECTS / "agents.yaml").read_text())["spec"]
        denied = [
            ("gateway.networking.k8s.io", kind)
            for kind in (
                "Gateway",
                "GRPCRoute",
                "TLSRoute",
                "TCPRoute",
                "UDPRoute",
                "ReferenceGrant",
                "BackendTLSPolicy",
                "ListenerSet",
            )
        ]
        denied += [
            ("gateway.envoyproxy.io", kind)
            for kind in (
                "Backend",
                "BackendTrafficPolicy",
                "ClientTrafficPolicy",
                "EnvoyExtensionPolicy",
                "EnvoyPatchPolicy",
                "EnvoyProxy",
                "HTTPRouteFilter",
                "SecurityPolicy",
            )
        ]
        for group, kind in denied:
            with self.subTest(group=group, kind=kind):
                self.assertFalse(namespaced_permitted(spec, group, kind))
        self.assertTrue(namespaced_permitted(spec, "gateway.networking.k8s.io", "HTTPRoute"))



    def test_agents_project_blacklists_cert_manager_resources(self):
        spec = yaml.safe_load((PROJECTS / "agents.yaml").read_text())["spec"]
        for group, kind in (
            ("cert-manager.io", "Certificate"),
            ("cert-manager.io", "Issuer"),
            ("cert-manager.io", "CertificateRequest"),
            ("acme.cert-manager.io", "Order"),
            ("acme.cert-manager.io", "Challenge"),
        ):
            with self.subTest(group=group, kind=kind):
                self.assertFalse(namespaced_permitted(spec, group, kind))


    def test_games_project_permissions(self):
        spec = yaml.safe_load((PROJECTS / "games.yaml").read_text())["spec"]
        self.assertEqual(spec["sourceRepos"], ["https://github.com/spudossity/gitops.git"])
        self.assertEqual(spec["destinations"], [{"namespace": "games-dev", "server": "https://kubernetes.default.svc"}])
        self.assertEqual(spec["clusterResourceWhitelist"], [])
        self.assertTrue(namespaced_permitted(spec, "gateway.networking.k8s.io", "HTTPRoute"))
        self.assertTrue(namespaced_permitted(spec, "", "Service"))
        for group, kind in (
            ("gateway.networking.k8s.io", "Gateway"),
            ("gateway.envoyproxy.io", "SecurityPolicy"),
            ("", "ResourceQuota"),
            ("", "LimitRange"),
            ("argoproj.io", "Application"),
            ("cert-manager.io", "Certificate"),
            ("cert-manager.io", "Issuer"),
            ("cert-manager.io", "CertificateRequest"),
            ("acme.cert-manager.io", "Order"),
            ("acme.cert-manager.io", "Challenge"),
        ):
            with self.subTest(group=group, kind=kind):
                self.assertFalse(namespaced_permitted(spec, group, kind))

    def test_games_blacklist_covers_agents_blacklist(self):
        agents = yaml.safe_load((PROJECTS / "agents.yaml").read_text())["spec"]["namespaceResourceBlacklist"]
        games = yaml.safe_load((PROJECTS / "games.yaml").read_text())["spec"]["namespaceResourceBlacklist"]
        self.assertEqual(games, agents)

    def test_domain_namespaces_lists_games_dev(self):
        spec = yaml.safe_load((PROJECTS / "domain-namespaces.yaml").read_text())["spec"]
        self.assertIn("games-dev", [d["namespace"] for d in spec["destinations"]])


if __name__ == "__main__":
    unittest.main()
