import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";

const output = resolve(import.meta.dirname, "../apps/web/build/_app/immutable");
const scripts = (await readdir(output, { recursive: true })).filter((file) =>
  file.endsWith(".js"),
);
if (!scripts.length) throw new Error("No production web scripts found");

for (const file of scripts) {
  const code = await readFile(resolve(output, file), "utf8");
  if (/dev_(?:master_key|sym_enc_key|sym_mac_key)/.test(code))
    throw new Error(`Development vault key storage found in ${file}`);
}

console.log("Production web assets exclude development vault key storage.");
