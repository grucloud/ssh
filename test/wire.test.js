import { assertEqual } from "../test-support/assertions.js";
import assert from "node:assert/strict";
import { test } from "node:test";
import { all, pipe, callProp } from "riocuru";
import { encodeSshString, createSshReader } from "../src/wire.js";

test("SSH string length counts UTF-8 bytes", () =>
  pipe(
    "é",
    encodeSshString,
    callProp("toString", "hex"),
    assertEqual("00000002c3a9")
  ));

test("SSH strings preserve arbitrary binary data", () =>
  pipe(
    [0, 255, 128],
    Buffer.from,
    encodeSshString,
    createSshReader,
    callProp("readSshString"),
    callProp("toString", "hex"),
    assertEqual("00ff80")
  ));

test("reader methods retain independent cursors when detached", () =>
  pipe(
    [1, 2],
    Buffer.from,
    all({
      first: createSshReader,
      second: createSshReader,
    }),
    ({ first: { readByte, consumedBytes }, second }) => {
      assert.equal(readByte(), 1);
      assert.deepEqual(consumedBytes(), Buffer.from([1]));
      assert.equal(second.readByte(), 1);
      assert.equal(readByte(), 2);
      assert.throws(readByte, /Truncated message/);
    }
  ));
