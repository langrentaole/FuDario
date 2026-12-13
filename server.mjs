import { spawn, spawnSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const projectDir = path.dirname(fileURLToPath(import.meta.url));
const binPath = path.join(projectDir, "bin", "fudario");

const rawPort = process.env.PORT ?? "4173";
const parsedPort = Number(rawPort);
if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
  console.error("PORT must be an integer between 1 and 65535.");
  process.exit(1);
}

function latestSourceMtimeMs(dir) {
  let latest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "bin" || entry.name === "node_modules") {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      latest = Math.max(latest, latestSourceMtimeMs(full));
    } else if (entry.name.endsWith(".go") || entry.name === "go.mod" || entry.name === "go.sum") {
      latest = Math.max(latest, statSync(full).mtimeMs);
    }
  }
  return latest;
}

function ensureBinaryBuilt() {
  let needsBuild = !existsSync(binPath);
  if (!needsBuild) {
    const binMtime = statSync(binPath).mtimeMs;
    needsBuild = latestSourceMtimeMs(projectDir) > binMtime;
  }
  if (!needsBuild) return;

  const build = spawnSync("go", ["build", "-o", binPath, "./cmd/fudario"], {
    cwd: projectDir,
    stdio: "inherit",
  });
  if (build.error) {
    console.error("FuDario 构建失败：", build.error.message);
    process.exit(1);
  }
  if (build.status !== 0) {
    process.exit(build.status ?? 1);
  }
}

ensureBinaryBuilt();

const child = spawn(binPath, [], {
  cwd: projectDir,
  env: { ...process.env, FUDARIO_PROJECT_DIR: projectDir },
  stdio: "inherit",
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    if (!child.killed) {
      child.kill(sig);
    }
  });
}

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 0);
});
