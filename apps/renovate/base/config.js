module.exports = {
  platform: "github",
  autodiscover: true,
  autodiscoverFilter: ["spudossity/*"],
  inheritConfig: true,
  inheritConfigRepoName: "spudossity/.github",
  inheritConfigFileName: "default.json",
  inheritConfigStrict: true,
  requireConfig: "optional",
  onboarding: false,
  prHourlyLimit: 2,
  prConcurrentLimit: 5,
  branchConcurrentLimit: 10,
  dependencyDashboard: {
    enabled: true,
  },
  automerge: false,
};
