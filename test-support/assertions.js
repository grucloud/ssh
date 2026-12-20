import assert from "node:assert/strict";

export const assertMatch = (pattern) => (actual) =>
  assert.match(actual, pattern);

export const assertEqual = (expected) => (actual) =>
  assert.equal(actual, expected);

export const assertDeepEqual = (expected) => (actual) =>
  assert.deepEqual(actual, expected);
