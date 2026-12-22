// Mints a GitHub App installation token and an ACR refresh token in memory, then runs renovate.
import { spawn } from "node:child_process";
import { createPrivateKey, sign } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";

const SECRETS_DIR = "/var/run/secrets/renovate";
const ACR = "crspudossity.azurecr.io";

const readSecret = (name) => readFileSync(`${SECRETS_DIR}/${name}`, "utf8").trim();

async function post(url, headers, body) {
  const res = await fetch(url, { method: "POST", headers, body, signal: AbortSignal.timeout(30_000) });
  if (!res.ok) {
    const { host, pathname } = new URL(url);
    throw new Error(`POST ${host}${pathname} failed: HTTP ${res.status}`);
  }
  return res.json();
}

function requireToken(value, name) {
  if (typeof value !== "string" || value.trim() === "") throw new Error(`${name} response did not include a non-empty token`);
  return value;
}

function appJwt(appId, pem) {
  const now = Math.floor(Date.now() / 1000);
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const input = `${b64({ alg: "RS256", typ: "JWT" })}.${b64({ iat: now - 60, exp: now + 540, iss: appId })}`;
  const key = createPrivateKey(pem.replace(/\\n/g, "\n"));
  return `${input}.${sign("RSA-SHA256", Buffer.from(input), key).toString("base64url")}`;
}

async function githubToken() {
  const jwt = appJwt(readSecret("renovate-github-app-id"), readSecret("renovate-github-app-private-key"));
  const installationId = encodeURIComponent(readSecret("renovate-github-app-installation-id"));
  const { token } = await post(`https://api.github.com/app/installations/${installationId}/access_tokens`, {
    Authorization: `Bearer ${jwt}`,
    Accept: "application/vnd.github+json",
  });
  return requireToken(token, "GitHub installation token");
}

async function acrRefreshToken() {
  const { AZURE_TENANT_ID: tenant, AZURE_CLIENT_ID: clientId, AZURE_FEDERATED_TOKEN_FILE: tokenFile } = process.env;
  if (!tenant || !clientId || !tokenFile) throw new Error("Azure Workload Identity env vars are missing");
  const { access_token: accessToken } = await post(
    `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
    { "Content-Type": "application/x-www-form-urlencoded" },
    new URLSearchParams({
      client_id: clientId,
      grant_type: "client_credentials",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: readFileSync(tokenFile, "utf8").trim(),
      scope: "https://containerregistry.azure.net/.default",
    }),
  );
  const { refresh_token: refreshToken } = await post(
    `https://${ACR}/oauth2/exchange`,
    { "Content-Type": "application/x-www-form-urlencoded" },
    new URLSearchParams({
      grant_type: "access_token",
      service: ACR,
      tenant,
      access_token: requireToken(accessToken, "Entra ID token"),
    }),
  );
  return requireToken(refreshToken, "ACR token exchange");
}

for (const dir of [process.env.RENOVATE_BASE_DIR, process.env.TMPDIR, process.env.HOME, process.env.XDG_CACHE_HOME]) {
  if (dir) mkdirSync(dir, { recursive: true });
}

try {
  const [github, acr] = await Promise.all([githubToken(), acrRefreshToken()]);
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
