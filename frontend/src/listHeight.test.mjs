// Stored list heights: clamped on the way in and on the way out, and a broken
// or missing store is the default, never a crash.

import assert from "node:assert/strict";
import test from "node:test";

function fakeStorage(seed) {
  const map = new Map(Object.entries(seed || {}));
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, v),
    dump: () => Object.fromEntries(map),
  };
}

const KEY = "rsp.listHeights";
const { LIST_HEIGHT_LIMITS, clampListHeight, loadListHeight, saveListHeight } = await import(
  "./listHeight.js"
);
const [MIN, MAX] = LIST_HEIGHT_LIMITS;

test("a height is clamped to the limits and rounded", () => {
  assert.equal(clampListHeight(180), 180);
  assert.equal(clampListHeight(MIN - 50), MIN);
  assert.equal(clampListHeight(MAX + 500), MAX);
  assert.equal(clampListHeight(240.6), 241);
});

test("anything that is not a number is no height at all", () => {
  for (const bad of [null, undefined, "tall", NaN, {}]) assert.equal(clampListHeight(bad), null);
});

test("a saved height comes back, clamped, under its own name", () => {
  globalThis.localStorage = fakeStorage();
  saveListHeight("vulnRows", 320);
  assert.equal(loadListHeight("vulnRows"), 320);
  assert.equal(loadListHeight("somethingElse"), null);
  saveListHeight("vulnRows", MAX + 1000);
  assert.equal(loadListHeight("vulnRows"), MAX);
});

test("saving one name leaves the others alone", () => {
  globalThis.localStorage = fakeStorage();
  saveListHeight("vulnRows", 200);
  saveListHeight("acls", 400);
  assert.equal(loadListHeight("vulnRows"), 200);
  assert.equal(loadListHeight("acls"), 400);
});

test("a height that is not a number is not stored", () => {
  globalThis.localStorage = fakeStorage();
  saveListHeight("vulnRows", "tall");
  assert.equal(loadListHeight("vulnRows"), null);
});

test("junk in the store reads as no height, not a crash", () => {
  globalThis.localStorage = fakeStorage({ [KEY]: "{not json" });
  assert.equal(loadListHeight("vulnRows"), null);
  globalThis.localStorage = fakeStorage({ [KEY]: "[1,2,3]" });
  assert.equal(loadListHeight("vulnRows"), null);
});

test("a store that throws is survivable both ways", () => {
  globalThis.localStorage = {
    getItem() {
      throw new Error("blocked");
    },
    setItem() {
      throw new Error("blocked");
    },
  };
  assert.equal(loadListHeight("vulnRows"), null);
  assert.doesNotThrow(() => saveListHeight("vulnRows", 300));
});

test("no storage at all is survivable", () => {
  delete globalThis.localStorage;
  assert.equal(loadListHeight("vulnRows"), null);
  assert.doesNotThrow(() => saveListHeight("vulnRows", 300));
});
