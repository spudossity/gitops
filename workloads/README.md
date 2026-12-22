# workloads/

Workload apps for the dev environment on aks-infra-dev. Platform add-ons (Gatekeeper, network policies, ...) stay in `apps/`.

Each app is deployed by the `dev-workloads` ApplicationSet (`clusters/aks-infra-dev/dev/apps/workloads.yaml`), which generates one Argo CD Application (project `apps`) per `workloads/<app>/overlays/aks-infra-dev/dev` directory. `workloads/_template/` is excluded and only serves as the starting point.

## Onboard an app

1. Copy the template: `cp -r workloads/_template workloads/<app>`, then rename `template-app` and set the image to `crspudossity.azurecr.io/apps/<app>:<pinned-tag>`.
2. Add the app namespace: copy `clusters/aks-infra-dev/dev/namespaces/_template.yaml.example` to `clusters/aks-infra-dev/dev/namespaces/<app>.yaml` and set `metadata.name: <app>`. The directory name under `workloads/` is the destination namespace.
3. Open a PR to `main`. After merge, Argo CD creates the namespace (wave 0) and syncs the app (wave 5).

The template passes all 10 Gatekeeper policies: ACR-only pinned image, non-root, no privilege escalation, all capabilities dropped, read-only root filesystem, RuntimeDefault seccomp, CPU/memory requests and limits, and a ClusterIP service.
