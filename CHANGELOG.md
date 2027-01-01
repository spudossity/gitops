# Changelog

## [0.8.0](https://github.com/spudossity/gitops/compare/v0.7.2...v0.8.0) (2027-01-01)


### Features

* **cert-manager:** Let's Encrypt production issuer for public-tls ([#279](https://github.com/spudossity/gitops/issues/279)) ([1f1ec15](https://github.com/spudossity/gitops/commit/1f1ec1514320cce734296c275161d1826ccd6b68))
* **games:** add games domain project and admission checks ([#280](https://github.com/spudossity/gitops/issues/280)) ([ea7bffc](https://github.com/spudossity/gitops/commit/ea7bffc28209d898452961fcc34400a3d03b10a5))
* **games:** add games-dev namespace and private workload ([#281](https://github.com/spudossity/gitops/issues/281)) ([4d7e3da](https://github.com/spudossity/gitops/commit/4d7e3da77a6c03b81fe53d41e970beb89aec9783))
* **games:** expose games HTTPRoute at /games/ ([#285](https://github.com/spudossity/gitops/issues/285)) ([ea7c67f](https://github.com/spudossity/gitops/commit/ea7c67f59321154c159025bec9fa7329cbba6617))
* **gateway:** add gateway NetworkPolicy, LoadBalancer pin, and NodePort denial ([#245](https://github.com/spudossity/gitops/issues/245)) ([#274](https://github.com/spudossity/gitops/issues/274)) ([63d788f](https://github.com/spudossity/gitops/commit/63d788f4ac7a88ed8ff74e2fc61c525e532286f2))
* **gateway:** expose Envoy Service as LoadBalancer on the static IP ([#246](https://github.com/spudossity/gitops/issues/246)) ([#277](https://github.com/spudossity/gitops/issues/277)) ([d65c176](https://github.com/spudossity/gitops/commit/d65c1766c1b8633a72231410c0af7ab37def98bc))


### Bug Fixes

* **gateway:** allow cert-manager HTTP-01 self-check to reach Envoy ([#282](https://github.com/spudossity/gitops/issues/282)) ([3068803](https://github.com/spudossity/gitops/commit/3068803710731eafd44a1f88170a99717ffa8aeb)), refs [#278](https://github.com/spudossity/gitops/issues/278) [#246](https://github.com/spudossity/gitops/issues/246)

## [0.7.2](https://github.com/spudossity/gitops/compare/v0.7.1...v0.7.2) (2027-01-01)


### Bug Fixes

* **gateway:** pin referenced EnvoyProxy image to the ACR mirror ([#260](https://github.com/spudossity/gitops/issues/260)) ([#270](https://github.com/spudossity/gitops/issues/270)) ([2585e66](https://github.com/spudossity/gitops/commit/2585e6696f15de001d34a2de061febd87cad4644))

## [0.7.1](https://github.com/spudossity/gitops/compare/v0.7.0...v0.7.1) (2027-01-01)


### Bug Fixes

* **gateway:** unblock pre-exposure sync deadlock (wave order, RBAC, HTTP-only, stale proxy prune) ([#263](https://github.com/spudossity/gitops/issues/263)) ([cefa48f](https://github.com/spudossity/gitops/commit/cefa48fc4bd5a4f195b372fc38880e79612e5939))

## [0.7.0](https://github.com/spudossity/gitops/compare/v0.6.0...v0.7.0) (2027-01-01)


### Features

* require LimitRange with quota, pin domain project boundaries, reject empty CNP specs ([#252](https://github.com/spudossity/gitops/issues/252)) ([e223072](https://github.com/spudossity/gitops/commit/e223072b7a197796c34fb5139f09e96c4e135569))

## [0.6.0](https://github.com/spudossity/gitops/compare/v0.5.0...v0.6.0) (2027-01-01)


### Features

* move dev-namespaces to domain-namespaces and add per-namespace quotas ([#240](https://github.com/spudossity/gitops/issues/240)) ([0876be1](https://github.com/spudossity/gitops/commit/0876be1790ac9ee6b404eec068d3a6ca4c95bf40))
* retire apps project and workloads label value ([#250](https://github.com/spudossity/gitops/issues/250)) ([50e3b0a](https://github.com/spudossity/gitops/commit/50e3b0a827cdd82b4b9065ebff9dcc4025055c11))
* template default-deny NetworkPolicy and check-gator guard ([#241](https://github.com/spudossity/gitops/issues/241)) ([76dc9ff](https://github.com/spudossity/gitops/commit/76dc9ffffeac4c0975fcdb943559904997866bc2))

## [0.5.0](https://github.com/spudossity/gitops/compare/v0.4.0...v0.5.0) (2027-01-01)


### Features

* relabel namespaces to agents and validate namespace domain labels ([#239](https://github.com/spudossity/gitops/issues/239)) ([7098810](https://github.com/spudossity/gitops/commit/709881050be271e77e939f1218ec88bcb4c3feb7))
* switch dev-workloads to agents project with domain.json ([#237](https://github.com/spudossity/gitops/issues/237)) ([9585763](https://github.com/spudossity/gitops/commit/95857636eaa01e27dc306cebfcb32140395384cf))

## [0.4.0](https://github.com/spudossity/gitops/compare/v0.3.3...v0.4.0) (2027-01-01)


### Features

* add agents and domain-namespaces AppProjects; Temporal accepts agents ([#235](https://github.com/spudossity/gitops/issues/235)) ([240c7c0](https://github.com/spudossity/gitops/commit/240c7c05bdf72566e3bdf958fc7bc33e60b5930b)), refs [#229](https://github.com/spudossity/gitops/issues/229)

## [0.3.3](https://github.com/spudossity/gitops/compare/v0.3.2...v0.3.3) (2027-01-01)


### Bug Fixes

* **temporal:** raise frontend keepAliveMaxConnectionAge to 1h in dev ([#224](https://github.com/spudossity/gitops/issues/224)) ([60aaee7](https://github.com/spudossity/gitops/commit/60aaee7e10c90e8b5686ed9f6f3269c311776010))

## [0.3.2](https://github.com/spudossity/gitops/compare/v0.3.1...v0.3.2) (2026-12-31)


### Bug Fixes

* **otel-collector:** set k8s.node.name on node metrics ([#214](https://github.com/spudossity/gitops/issues/214)) ([c4e6a73](https://github.com/spudossity/gitops/commit/c4e6a73f87c69dfdca6050a0ddd9a76061760da2))

## [0.3.1](https://github.com/spudossity/gitops/compare/v0.3.0...v0.3.1) (2026-12-31)


### Bug Fixes

* remove ReDoS in mirror-list image pin regex ([#203](https://github.com/spudossity/gitops/issues/203)) ([2fd152f](https://github.com/spudossity/gitops/commit/2fd152fb62acb7fe17d5cd1136bd0b74b657e156))

## [0.3.0](https://github.com/spudossity/gitops/compare/v0.2.0...v0.3.0) (2026-12-31)


### Features

* **dependency-steward:** deploy to aks-eastus2-01 dev ([#163](https://github.com/spudossity/gitops/issues/163)) ([e6b9536](https://github.com/spudossity/gitops/commit/e6b95369fa6f29c06831cbdc001570d90db7f6ac))
* **dependency-steward:** schedule interval 180m and missed-run alert ([#190](https://github.com/spudossity/gitops/issues/190)) ([71a2fe7](https://github.com/spudossity/gitops/commit/71a2fe79fcc605620728d8788345dd44ef2d11c4))


### Bug Fixes

* **dependency-steward:** keep AGENT_VERSION in sync with image tag ([#196](https://github.com/spudossity/gitops/issues/196)) ([461a001](https://github.com/spudossity/gitops/commit/461a001d736f6467ac72f5fffb0210b4b0e4ce04))
* **otel:** filter high-cardinality metrics and export collector self-metrics ([#182](https://github.com/spudossity/gitops/issues/182)) ([c00a6cc](https://github.com/spudossity/gitops/commit/c00a6cc802767445aadcc5aad571af2f8c9fdef8)), refs [#181](https://github.com/spudossity/gitops/issues/181)

## [0.2.0](https://github.com/spudossity/gitops/compare/v0.1.0...v0.2.0) (2026-12-24)


### Features

* **observability:** pause otel-lgtm alert rules (cutover step 2) ([#179](https://github.com/spudossity/gitops/issues/179)) ([339f763](https://github.com/spudossity/gitops/commit/339f7633ce9f4261341bb89873c92b92e7f7679d))
* **orchestrator:** wire agent-registry discovery env in dev overlay ([#157](https://github.com/spudossity/gitops/issues/157)) ([6d7f421](https://github.com/spudossity/gitops/commit/6d7f421fec1480f14f9df97a07dfa361fb6ed2c3))
* **otel:** dual-export collector telemetry to Grafana Cloud ([#161](https://github.com/spudossity/gitops/issues/161)) ([ffeb1ef](https://github.com/spudossity/gitops/commit/ffeb1ef1b39bb301cf5ae68905c910ad2e718850))


### Bug Fixes

* **otel:** set service.name=k8s-events on Kubernetes event logs ([#169](https://github.com/spudossity/gitops/issues/169)) ([67b6400](https://github.com/spudossity/gitops/commit/67b6400c457db8973e41c3b4fe590aa8b226efc8)), refs [#162](https://github.com/spudossity/gitops/issues/162)

## 0.1.0 (2026-12-23)


### Features

* **argocd:** enable HA values for the 3-node dev cluster ([#9](https://github.com/spudossity/gitops/issues/9)) ([8d96f4a](https://github.com/spudossity/gitops/commit/8d96f4a7aad40d1c7bb2fbae5ba0d1b71ea589a8))
* deploy Agent Framework Phase 2 (agent-registry, RBAC, ToolPolicy, Cilium NetPols, GenAI dashboard) ([#136](https://github.com/spudossity/gitops/issues/136)) ([df39813](https://github.com/spudossity/gitops/commit/df398138a508d780bedcd37e62e0413f00fca7da))
* **gatekeeper:** add K8sBlockPersistentDisks deny policy ([#93](https://github.com/spudossity/gitops/issues/93)) ([d4ff7a9](https://github.com/spudossity/gitops/commit/d4ff7a9ca43191edc3a5972ded75cd593705364d)), refs [#92](https://github.com/spudossity/gitops/issues/92)
* **mirror:** mirror Argo CD images into crspudossity.azurecr.io ([#19](https://github.com/spudossity/gitops/issues/19)) ([0744745](https://github.com/spudossity/gitops/commit/07447457fd9090477a688b73bac2bf2e6d44e504))
* **observability:** add cert-manager, otel-operator, and mirror images ([#54](https://github.com/spudossity/gitops/issues/54)) ([66c6dcc](https://github.com/spudossity/gitops/commit/66c6dcc019701e6141f40d31fa2ff22f2f459bed))
* **observability:** add Cluster & Pod Health and Argo CD Grafana dashboards ([#97](https://github.com/spudossity/gitops/issues/97)) ([c0ab2e1](https://github.com/spudossity/gitops/commit/c0ab2e1460a90f8f8345e1fe41367fd3dd899836))
* **observability:** alert on failed Renovate Jobs via Loki k8sobjects events ([#117](https://github.com/spudossity/gitops/issues/117)) ([2d46afd](https://github.com/spudossity/gitops/commit/2d46afd4443662909df11b8a9656f475fbefbe48))
* **observability:** Gatekeeper violations Grafana dashboard and Lead Engineer alert webhook ([#74](https://github.com/spudossity/gitops/issues/74)) ([a408e09](https://github.com/spudossity/gitops/commit/a408e097173c3f3007c2cafddf3263cfe05b4d5c))
* **observability:** scrape External Secrets metrics and alert on ExternalSecret not Ready ([#108](https://github.com/spudossity/gitops/issues/108)) ([e5e9ea7](https://github.com/spudossity/gitops/commit/e5e9ea7b667dc8b2337d266bb89cc4cfaab8fdc2))
* **observability:** scrape Temporal metrics and add Temporal Grafana dashboard ([#113](https://github.com/spudossity/gitops/issues/113)) ([d41a53b](https://github.com/spudossity/gitops/commit/d41a53ba09d75b0a9f33c39595dfec34f273aa0e)), refs [#103](https://github.com/spudossity/gitops/issues/103)
* **observability:** wire lead-engineer-webhook via ExternalSecret ([#91](https://github.com/spudossity/gitops/issues/91)) ([cc4ed3d](https://github.com/spudossity/gitops/commit/cc4ed3d9f02441b588fca30eebdd23fd85d618d0))
* **otel-backend:** enable Grafana Explore for anonymous Viewers ([#99](https://github.com/spudossity/gitops/issues/99)) ([ee295c8](https://github.com/spudossity/gitops/commit/ee295c8f077616dec026baf4f408e1af74a7ed2d))
* **platform:** deploy External Secrets Operator with Azure Key Vault stores ([#86](https://github.com/spudossity/gitops/issues/86)) ([e788906](https://github.com/spudossity/gitops/commit/e788906c7256cb3950d1039bba8655902c5bc9ea))
* **renovate:** deploy stateless self-hosted Renovate CronJob ([#112](https://github.com/spudossity/gitops/issues/112)) ([edba3a5](https://github.com/spudossity/gitops/commit/edba3a54c12a67f464b78787b1be788ea26345ef)), refs [#110](https://github.com/spudossity/gitops/issues/110)
* **renovate:** run Renovate CronJob hourly ([#119](https://github.com/spudossity/gitops/issues/119)) ([2068fd9](https://github.com/spudossity/gitops/commit/2068fd93a295750dbeb74407d2c5490fcad253f2)), refs [#118](https://github.com/spudossity/gitops/issues/118)
* scaffold gitops layout, non-HA Argo CD bootstrap, and dev app-of-apps ([#2](https://github.com/spudossity/gitops/issues/2)) ([22d67f9](https://github.com/spudossity/gitops/commit/22d67f91abe57b22e1e8c06769dacda100c5ab73)), refs [#1](https://github.com/spudossity/gitops/issues/1)
* **temporal:** add Web UI to dev-access and opt-in TEMPORAL_ADDRESS to workload template ([#106](https://github.com/spudossity/gitops/issues/106)) ([9d348b6](https://github.com/spudossity/gitops/commit/9d348b600ac2d9c7ab25ded5127f100e2a3cd6a6)), refs [#104](https://github.com/spudossity/gitops/issues/104)
* **temporal:** declaratively register custom Keyword Search Attributes ([#135](https://github.com/spudossity/gitops/issues/135)) ([d77f7c9](https://github.com/spudossity/gitops/commit/d77f7c9677d1f207b03ca7e7145aed2a956fb18f)), refs [#134](https://github.com/spudossity/gitops/issues/134)
* **temporal:** deploy stateless Temporal dev server ([#96](https://github.com/spudossity/gitops/issues/96)) ([d23c86b](https://github.com/spudossity/gitops/commit/d23c86b91bbbb5b3e7bd6a4de7776678cd436ec4)), refs [#94](https://github.com/spudossity/gitops/issues/94)
* **workloads:** deploy agent-framework Phase 1 vertical slice to dev ([#123](https://github.com/spudossity/gitops/issues/123)) ([70c0b48](https://github.com/spudossity/gitops/commit/70c0b485388526ac571a6150661dabeb9a60cb00)), refs [#100](https://github.com/spudossity/gitops/issues/100)
* **workloads:** wire Foundry api-version and gpt-4.1 model aliases in dev overlays ([#130](https://github.com/spudossity/gitops/issues/130)) ([00933fe](https://github.com/spudossity/gitops/commit/00933fe07d6b05c2d3e7a7db6e0407851c268e4a)), refs [#129](https://github.com/spudossity/gitops/issues/129)


### Bug Fixes

* **agent-registry:** raise REGISTRY_POLL_INTERVAL_SECONDS to 300 ([#146](https://github.com/spudossity/gitops/issues/146)) ([183cc01](https://github.com/spudossity/gitops/commit/183cc01f2f4b11dcb9b5a3e780b77385b58c1d26)), refs [#143](https://github.com/spudossity/gitops/issues/143)
* **argocd:** disable ServerSideDiff on self-managed argocd Application ([#78](https://github.com/spudossity/gitops/issues/78)) ([7cf2ede](https://github.com/spudossity/gitops/commit/7cf2ede057b17224d5e43677fca7a0efbecbaa45)), refs [#73](https://github.com/spudossity/gitops/issues/73)
* group mirror/images.yaml and ACR mirror manifest bumps per upstream image ([#141](https://github.com/spudossity/gitops/issues/141)) ([6126f6e](https://github.com/spudossity/gitops/commit/6126f6e18096ca43a801e7246e8d7d2fd94a1388)), refs [#140](https://github.com/spudossity/gitops/issues/140)
* ignore webhook caBundle drift and drop unused Gatekeeper mutating webhook ([#76](https://github.com/spudossity/gitops/issues/76)) ([3e0e868](https://github.com/spudossity/gitops/commit/3e0e868eeaadb76ef7584637fbf8259c782fbc6c)), refs [#72](https://github.com/spudossity/gitops/issues/72)
* **observability:** add health_check probes to otel-collector and sync retry across apps ([#124](https://github.com/spudossity/gitops/issues/124)) ([d48b603](https://github.com/spudossity/gitops/commit/d48b60328e8e6660b1bab10e2ee74339cdb4b75e))
* **observability:** give otel-collector-agent system-node-critical priority and 50m CPU request ([#150](https://github.com/spudossity/gitops/issues/150)) ([6609982](https://github.com/spudossity/gitops/commit/66099828f0a11d7a43b3cc4080cd6c601fdee24c)), refs [#149](https://github.com/spudossity/gitops/issues/149)
* **observability:** restrict otel-lgtm ingress and set Grafana anonymous role to Viewer ([#83](https://github.com/spudossity/gitops/issues/83)) ([60c99a2](https://github.com/spudossity/gitops/commit/60c99a2c8ad808d9dcdb7730565ac45491761530)), refs [#66](https://github.com/spudossity/gitops/issues/66)
* **observability:** use custom node-agent PriorityClass for otel-collector-agent ([#152](https://github.com/spudossity/gitops/issues/152)) ([7e7ee84](https://github.com/spudossity/gitops/commit/7e7ee84c3b3baeca42a9b091d7d4f84e2a2c9b1d)), refs [#151](https://github.com/spudossity/gitops/issues/151)
* parse AKS powerState and provisioningState via json/jq ([#11](https://github.com/spudossity/gitops/issues/11)) ([5f7f22b](https://github.com/spudossity/gitops/commit/5f7f22bd23bea99978397cb6fea7b83ac72a088b)), refs [#10](https://github.com/spudossity/gitops/issues/10)
* pin kubelogin-version in bootstrap-argocd.yml ([#8](https://github.com/spudossity/gitops/issues/8)) ([980150c](https://github.com/spudossity/gitops/commit/980150cdf511fd40276bf3b8f2a979e70400ff29)), refs [#7](https://github.com/spudossity/gitops/issues/7)
* **workloads:** shorten foundry-config ESO refreshInterval to 5m and bump rollout rev ([#132](https://github.com/spudossity/gitops/issues/132)) ([73f694c](https://github.com/spudossity/gitops/commit/73f694c88c165bd237598d86bbc46c9a659440cc))
