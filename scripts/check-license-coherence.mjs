// Run from the repository root. Cargo resolves inherited licenses and discovers new members.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const CANONICAL_APACHE_2_SHA256 =
  "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4";

const license = readFileSync("LICENSE", "utf8");
const notice = readFileSync("NOTICE", "utf8");
const errors = [];

const normalizedLicense = license.replace(/\r\n/g, "\n");
const licenseHash = createHash("sha256")
  .update(normalizedLicense, "utf8")
  .digest("hex");
if (licenseHash !== CANONICAL_APACHE_2_SHA256) {
  errors.push("LICENSE must match the canonical Apache License 2.0 text");
}
if (!/\bagent-graph\b/i.test(notice) || !/\bThe 40 Thieves\b/i.test(notice)) {
  errors.push("NOTICE must identify agent-graph and The 40 Thieves");
}

const { packages, workspace_members } = JSON.parse(
  execFileSync(
    "cargo",
    ["metadata", "--format-version", "1", "--no-deps", "--offline"],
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
