import assert from "node:assert/strict";
import { test } from "node:test";
import { pipe } from "riocuru";
import { incoming } from "../src/channel.js";

const globalRequest = (reply) => ({
  type: 80,
  readSshString: () => "keepalive",
  readByte: () => reply,
});

const readRequests = (sent) => (messages) =>
  incoming({
    receive: () => messages.shift(),
    send: (bytes) => sent.push(bytes),
  });

test("global requests send a failure only when a reply is requested", () =>
  pipe(
    () => [],
    (sent) => {
      assert.equal(readRequests(sent)([globalRequest(0), "next"]), "next");
      assert.deepEqual(sent, []);
      assert.equal(readRequests(sent)([globalRequest(1), "done"]), "done");
      assert.deepEqual(sent, [Buffer.from([82])]);
    }
  )());
