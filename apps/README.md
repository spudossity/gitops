# apps/

Workload manifests for the dev cluster live here, one directory per app:

```
apps/
  <app-name>/     # plain YAML or a Kustomize overlay
```

Each app is deployed by an Argo CD `Application` in `clusters/dev/apps/` that points at its directory here. The root app-of-apps (`clusters/dev/root-app.yaml`) syncs those `Application` resources from `main`.

This repository is public. Never commit secrets, tokens, kubeconfigs, or passwords. App secrets will come from the cluster (for example Key Vault via workload identity), not from Git.

Platform add-ons live here. Workload apps (project `apps`) live in `workloads/`; see `workloads/README.md`.
