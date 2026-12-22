# gitops

Argo CD bootstrap and Kubernetes GitOps manifests for spudossity. This repo is public: **never commit secrets** here.

## Layout

```
.
├── bootstrap/argocd/values.yaml     # non-HA values for the official argo/argo-cd Helm chart
├── clusters/aks-eastus2-01/
│   ├── root-app.yaml                # root app-of-apps -> clusters/aks-eastus2-01/*/apps (applied by the bootstrap workflow)
│   ├── platform/
│   │   ├── projects/                # AppProjects (platform, apps, default)
│   │   └── apps/                    # platform Applications, env-free names (e.g. argocd, gatekeeper)
│   └── dev/
│       ├── namespaces/              # workload Namespaces for dev on aks-eastus2-01
│       └── apps/                    # dev-namespaces and the dev-workloads ApplicationSet
├── apps/                            # platform add-ons, cluster-scoped overlays in <addon>/overlays/<cluster>/
├── workloads/                       # workload apps, cluster+env overlays in <app>/overlays/<cluster>/<env>/
├── scripts/validate-applications.py # CI: Application manifests vs the chart's CRD schema
└── .github/workflows/
    ├── bootstrap-argocd.yml         # workflow_dispatch: install/upgrade Argo CD and apply the root app
    └── ci.yml                       # YAML lint, helm template checks, CRD schema check, kustomize, actionlint
```

## How bootstrap works

1. Run **Actions → Bootstrap Argo CD → Run workflow** on `main`. Optional inputs: `cluster_name`, `resource_group` (defaults: `vars.AKS_CLUSTER_NAME` / `vars.AKS_RESOURCE_GROUP`, then `aks-infra-dev` / `rg-infra-dev`), and `dry_run`.
2. The workflow signs in to Azure with the `dev` environment OIDC identity, checks the cluster is `Running`, and gets credentials (`kubelogin convert-kubeconfig -l azurecli` handles Entra-enabled clusters and is a no-op for local-account kubeconfigs).
3. It runs `helm upgrade --install argocd argo/argo-cd --version 10.20.12 -f bootstrap/argocd/values.yaml --atomic`. Re-running is safe.
4. It applies `clusters/aks-eastus2-01/root-app.yaml`. The root app syncs `clusters/aks-eastus2-01/*/apps/`, which includes `argocd.yaml`, so Argo CD then manages its own chart and values from Git.

After bootstrap, change Argo CD by PR to `bootstrap/argocd/values.yaml`. Use the workflow only for first install or recovery. The cluster must be running; it is stopped nights and weekends by the schedule in `spudossity/infra`.

Argo CD settings: chart `10.20.12` with image `v3.6.7`, single replica, Dex and notifications off, `ClusterIP` server service, no ingress, no admission webhooks.

## Access the UI

```sh
az aks get-credentials --resource-group rg-infra-dev --name aks-infra-dev
kubectl port-forward svc/argocd-server -n argocd 8080:443
```

Open https://localhost:8080 and log in as `admin`.

Initial password:

```sh
kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath="{.data.password}" | base64 -d; echo
```

Change the password after first login (User Info → Update Password), then delete the initial secret:

```sh
kubectl -n argocd delete secret argocd-initial-admin-secret
```

## Rollback

Revert the commit in this repo and merge to `main`; Argo CD syncs back to the reverted state. For a broken Argo CD install during recovery, `helm -n argocd rollback argocd` or re-run the bootstrap workflow from a known-good commit.

## Required GitHub setup

The bootstrap workflow uses the `dev` environment in this repo:

- Environment `dev` with secrets `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` (same OIDC app registration as `spudossity/infra`).
- A federated credential on that app registration with subject `repo:spudossity/gitops:environment:dev`.
- Optional environment variables `AKS_CLUSTER_NAME` and `AKS_RESOURCE_GROUP`.
- The identity needs permission to read the cluster and its credentials (`Contributor` on `rg-infra-dev` covers this while local accounts are enabled). If the cluster later uses Entra ID with Azure RBAC for Kubernetes authorization, it also needs a Kubernetes data-plane role such as `Azure Kubernetes Service RBAC Cluster Admin`.
