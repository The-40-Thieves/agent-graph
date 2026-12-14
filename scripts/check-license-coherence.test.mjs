import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const checker = fileURLToPath(
  new URL("./check-license-coherence.mjs", import.meta.url),
);

function workspace(t) {
  const root = mkdtempSync(join(tmpdir(), "agent-graph-license-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const write = (file, body) => writeFileSync(join(root, file), body);
  for (const name of ["LICENSE", "NOTICE"]) {
    copyFileSync(new URL("../" + name, import.meta.url), join(root, name));
  }
  write(
    "Cargo.toml",
    `[workspace]
resolver = "3"
members = ["crates/*"]
[workspace.package]
license = "Apache-2.0"
`,
  );
  function member(name, declaration) {
    mkdirSync(join(root, "crates", name, "src"), { recursive: true });
    write("crates/" + name + "/src/lib.rs", "");
    write(
      "crates/" + name + "/Cargo.toml",
      `[package]
name = "${name}"
version = "0.1.0"
edition = "2024"
${declaration}
`,
    );
  }
  member("inherited", "license.workspace = true");
  function check() {
    const result = spawnSync(process.execPath, [checker], {
      cwd: root,
      encoding: "utf8",
    });
    if (result.error) throw result.error;
    return result;
  }
  return { member, write, check };
}

test("accepts inherited and explicit Apache-2.0 declarations", (t) => {
  const { member, check } = workspace(t);
  member("explicit", 'license = "Apache-2.0"');
  const result = check();
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /2 workspace licenses/);
});

test("reports every new crate with missing or conflicting metadata", (t) => {
  const { member, check } = workspace(t);
  member("missing", "");
  member("different", 'license = "MIT"');
  member("override", 'license-file = "../../LICENSE"');
  const result = check();
  assert.equal(result.status, 1);
  for (const name of ["missing", "different", "override"]) {
    assert.ok(
      result.stderr.includes(name + ": expected Apache-2.0"),
      result.stderr,
    );
  }
});

test("rejects an incomplete license and a notice without attribution", (t) => {
  const { write, check } = workspace(t);
  write("LICENSE", "Apache License\nVersion 2.0, January 2004\n");
  write("NOTICE", "agent-graph");
  const result = check();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /LICENSE must/);
  assert.match(result.stderr, /NOTICE must/);
});

test("rejects an edited license body even when header and end marker remain", (t) => {
  const { write, check } = workspace(t);
  write(
    "LICENSE",
    "Apache License\nVersion 2.0, January 2004\nTAMPERED BODY\nEND OF TERMS AND CONDITIONS\n",
  );
  const result = check();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /LICENSE must/);
});
