import { randomUUID } from "node:crypto";

const url = "http://orchestrator.orchestrator-dev.svc.cluster.local/a2a";
const taskId = randomUUID();
const body = {
  jsonrpc: "2.0",
  id: taskId,
  method: "tasks/send",
  params: {
    task_id: taskId,
    caller_agent: "dependency-steward-trigger",
    skill_id: "orchestrate",
    input: "Delegate to peer dependency-steward: run triage_renovate_prs, then check_acr_mirrors.",
    budget: { max_tokens: 200000, max_turns: 30, deadline_ms: 900000 },
  },
};

async function rpc(payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(30000),
  });
  const json = await res.json();
  if (!res.ok || json.error) {
    throw new Error(`${payload.method} failed: HTTP ${res.status} ${JSON.stringify(json.error ?? json)}`);
  }
  return json.result;
}

let result = await rpc(body);
console.log(`submitted task ${taskId}: ${result.status}`);
const deadline = Date.now() + 900000;
while (!["completed", "failed", "canceled"].includes(result.status) && Date.now() < deadline) {
  await new Promise((r) => setTimeout(r, 10000));
  result = await rpc({ jsonrpc: "2.0", id: taskId, method: "tasks/get", params: { task_id: taskId } });
}
console.log(JSON.stringify(result));
if (result.status !== "completed") {
  process.exit(1);
}
