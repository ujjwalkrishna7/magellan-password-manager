// Validates extension/manifest.json: Manifest V3, and every file it references exists.
// Used by CI; run locally with `node scripts/check-extension.mjs`.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "extension");
const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));

const referenced = [
  manifest.action?.default_popup,
  ...Object.values(manifest.icons ?? {}),
  ...Object.values(manifest.action?.default_icon ?? {}),
  manifest.background?.service_worker,
  ...(manifest.content_scripts ?? []).flatMap((c) => c.js ?? []),
].filter(Boolean);

const problems = [];
if (manifest.manifest_version !== 3) problems.push("manifest_version must be 3");
if (!/^\d+\.\d+\.\d+$/.test(manifest.version ?? "")) problems.push(`unexpected version: ${manifest.version}`);
for (const f of referenced) if (!existsSync(join(root, f))) problems.push(`missing file: ${f}`);
for (const size of ["16", "32", "48", "128"]) if (!manifest.icons?.[size]) problems.push(`missing ${size}px icon`);

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`extension manifest ok (v${manifest.version}, ${referenced.length} referenced files)`);
