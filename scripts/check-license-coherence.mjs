// Run from the repository root. Cargo resolves inherited licenses and discovers new members.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const license = readFileSync("LICENSE", "utf8");
const notice = readFileSync("NOTICE", "utf8");
const errors = [];

if (
  !/^\s*Apache License\s+Version 2\.0, January 2004/.test(license) ||
  !license.includes("END OF TERMS AND CONDITIONS")
) {
  errors.push("LICENSE must contain the Apache License 2.0 text");
}
if (!/\bagent-graph\b/i.test(notice) || !/\bThe 40 Thieves\b/i.test(notice)) {
  errors.push("NOTICE must identify agent-graph and The 40 Thieves");
}

const { packages, workspace_members } = JSON.parse(
  execFileSync(
    "cargo",
    ["metadata", "--format-version", "1", "--no-deps", "--locked", "--offline"],
    {
      encoding: "utf8",
    },
  ),
);
if (workspace_members.length === 0) errors.push("No workspace members found");
for (const id of workspace_members) {
  const pkg = packages.find((entry) => entry.id === id);
  if (!pkg) {
    errors.push("Missing Cargo metadata for " + id);
  } else if (pkg.license !== "Apache-2.0" || pkg.license_file != null) {
    errors.push(
      pkg.name + ": expected Apache-2.0 without a license-file override",
    );
  }
}

if (errors.length) {
  console.error(errors.join("\n"));
  process.exitCode = 1;
} else {
  console.log(
    "LICENSE, NOTICE and " +
      workspace_members.length +
      " workspace licenses agree.",
  );
}
