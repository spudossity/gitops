// Reads the short-lived tokens minted by mint.mjs and runs renovate.
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";

const TOKENS_FILE = "/var/run/renovate/tokens.json";
const ACR = "crspudossity.azurecr.io";

function readTokens() {
  const tokens = JSON.parse(readFileSync(TOKENS_FILE, "utf8"));
  for (const name of ["github", "acr"]) {
    if (typeof tokens?.[name] !== "string" || tokens[name].trim() === "") throw new Error(`${TOKENS_FILE} is missing the ${name} token`);
  }
  return tokens;
}

for (const dir of [process.env.RENOVATE_BASE_DIR, process.env.TMPDIR, process.env.HOME, process.env.XDG_CACHE_HOME]) {
  if (dir) mkdirSync(dir, { recursive: true });
}

try {
  const { github, acr } = readTokens();
  const child = spawn("renovate", process.argv.slice(2), {
    stdio: "inherit",
    env: {
      ...process.env,
      RENOVATE_TOKEN: github,
      // Renovate ignores RENOVATE_DOCKER_* credential env vars unless detectHostRulesFromEnv is true (default false).
      RENOVATE_HOST_RULES: JSON.stringify([
        {
          hostType: "docker",
          matchHost: ACR,
          username: "00000000-0000-0000-0000-000000000000",
          password: acr,
        },
      ]),
    },
  });
  for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => child.kill(signal));
  child.on("error", (err) => {
    console.error(`run.mjs: failed to start renovate: ${err.message}`);
    process.exit(1);
  });
  child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
} catch (err) {
  console.error(`run.mjs: ${err.message}`);
  process.exit(1);
}
