// Checks naming.ts's `patchName` with a plain `node` (type stripping).

import assert from "node:assert/strict";

const { patchName, bytes, PKG_STEM_MAX } = await import("../src/naming.ts");
const none = new Set();

assert.equal(patchName("[Astro Bot]-[PPSA01234]", none), "[Astro Bot]-[PPSA01234]-patch.pkg");
assert.equal(patchName("Game", new Set(["game-patch.pkg", "game-patch-2.pkg"])), "Game-patch-3.pkg");
for (const base of [`[${"Long title ".repeat(8)}ab]-[PPSA10408]`, `[${"\u30b2".repeat(30)}]-[PPSA10408]`]) {
  const name = patchName(base, none);
  assert.ok(bytes(name.slice(0, -4)) <= PKG_STEM_MAX, name);
  assert.ok(name.endsWith("]-[PPSA10408]-patch.pkg"), name);
}
assert.ok(bytes(patchName("PPSA10408" + "x".repeat(100), none).slice(0, -4)) <= PKG_STEM_MAX);

console.log("naming.ts: ok");
