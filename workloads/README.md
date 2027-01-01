# workloads/

Workload apps for the dev environment on aks-eastus2-01. Platform add-ons (Gatekeeper, network policies, ...) stay in `apps/`.

Each app is deployed by the `dev-workloads` ApplicationSet (`clusters/aks-eastus2-01/dev/apps/workloads.yaml`), which generates one Argo CD Application (project `agents`) per explicitly listed `workloads/<app>/overlays/aks-eastus2-01/dev` directory. Each app declares its domain in `workloads/<app>/domain.json`; the ApplicationSet project must equal that domain. `workloads/_template/` is excluded and only serves as the starting point.

## Onboard an app

1. Copy the template: `cp -r workloads/_template workloads/<app>`, then rename `template-app` and set the image to `crspudossity.azurecr.io/apps/<app>:<pinned-tag>`.
2. Add the app namespace: copy `clusters/aks-eastus2-01/dev/namespaces/_template.yaml.example` to `clusters/aks-eastus2-01/dev/namespaces/<app>-dev.yaml` and set `metadata.name: <app>-dev`. The destination namespace is `<app>-dev` (`<app>-<env>`).
3. Add one `path:` line for the overlay to `dev/apps/workloads.yaml` and the namespace to `platform/projects/agents.yaml`; `domain.json` is copied from the template.
4. Open a PR to `main`. After merge, Argo CD creates the namespace (wave 0) and syncs the app (wave 5).

The template passes all 10 Gatekeeper policies: ACR-only pinned image, non-root, no privilege escalation, all capabilities dropped, read-only root filesystem, RuntimeDefault seccomp, CPU/memory requests and limits, and a ClusterIP service.
