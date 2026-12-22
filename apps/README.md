# apps/

Platform add-on manifests live here, one directory per add-on:

```
apps/
  <addon>/
    base/
    overlays/<cluster>/   # cluster-scoped overlay, e.g. overlays/aks-eastus2-01
```

Each add-on is deployed by an Argo CD `Application` in `clusters/<cluster>/platform/apps/` that points at its cluster overlay. The root app-of-apps (`clusters/<cluster>/root-app.yaml`) syncs those `Application` resources from `main`.

This repository is public. Never commit secrets, tokens, kubeconfigs, or passwords. App secrets will come from the cluster (for example Key Vault via workload identity), not from Git.

Platform add-ons live here. Workload apps (project `apps`) live in `workloads/`; see `workloads/README.md`.
