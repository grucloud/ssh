import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import { append, pipe, tap, tryCatch, callProp, get, omit, set } from "riocuru";
import { client } from "@grucloud/ssh";
import { testServer } from "@grucloud/ssh/test-server";
import {
  encodeByte,
  encodeSshString,
  encodeUint32,
  concatBytes,
  createSshReader,
  stream,
} from "../src/wire.js";
import { encodePublicKey, generate, signature } from "../src/kex.js";

const using = (fn) => tryCatch(fn, undefined, callProp("close"));

const request = (read) =>
  pipe(() => 4, read, callProp("readUInt32BE"), read, createSshReader);

const list = (socket, key) => (r) => {
  assert.equal(r.readByte(), 11);
  socket.write(
    encodeSshString(
      concatBytes(
        encodeByte(12),
        encodeUint32(2),
        encodeSshString(encodeSshString("ssh-rsa")),
        encodeSshString("unused identity"),
        encodeSshString(key),
        encodeSshString("test")
      )
    )
  );
};

const sign = (socket, key, privateKey) => (r) => {
  assert.equal(r.readByte(), 13);
  assert.deepEqual(r.readSshString(), key);
  socket.end(
    encodeSshString(
      concatBytes(
        encodeByte(14),
        encodeSshString(signature({ key: privateKey, data: r.readSshString() }))
      )
    )
  );
};

const accept = (key, privateKey) => (socket) =>
  pipe(socket, stream, request, (read) =>
    pipe(read, list(socket, key), read, sign(socket, key, privateKey))()
  );

const waitFor = (event) => (server) => once(server, event);

const mockAgent = ({ keys, path }) =>
  pipe(
    keys,
    get("publicKey"),
    encodePublicKey,
    (key) => accept(key, keys.privateKey),
    createServer,
    tap(callProp("listen", path)),
    tap(waitFor("listening"))
  );

const verify = pipe(
  get("options"),
  omit(["password"]),
  client,
  using(
    pipe(callProp("exec", "ok"), (result) => assert.equal(result.stdout, "ok"))
  )
);

const run = pipe(append("/agent"), (path) =>
  pipe("ed25519", generate, (keys) =>
    pipe(
      () => ({ keys, path }),
      mockAgent,
      using(
        pipe(
          () => ({ authorizedKey: keys.publicKey }),
          testServer,
          using(pipe(set("options.agent", path), verify))
        )
      )
    )()
  )
);

test(
  "agent skips the first identity and its comment before Ed25519 signing",
  pipe(
    () => "/tmp/gru-agent-",
    mkdtemp,
    tryCatch(run, undefined, (dir) => rm(dir, { recursive: true, force: true }))
  )
);
