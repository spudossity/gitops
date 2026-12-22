#!/usr/bin/env bash
# Port-forward the ClusterIP-only UIs to localhost. Requires kubectl credentials for the cluster.
set -euo pipefail

pids=()
cleanup() {
  trap - EXIT INT TERM
  [ "${#pids[@]}" -eq 0 ] || kill "${pids[@]}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

forward() {
  kubectl port-forward -n "$1" "svc/$2" "$3:$4" &
  pids+=("$!")
}

forward argocd argocd-server 8080 443
forward observability otel-lgtm 3000 3000
forward temporal temporal 8233 8233

cat <<'MSG'
Argo CD          https://localhost:8080
Grafana          http://localhost:3000
Temporal Web UI  http://localhost:8233
Press Ctrl-C to stop.
MSG

wait
