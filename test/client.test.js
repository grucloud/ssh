import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { client } from "@grucloud/ssh";
import { testServer } from "@grucloud/ssh/test-server";
import {
  pipe,
  tryCatch,
  callProp,
  get,
  tap,
  omit,
  assign,
  all,
  identity,
} from "riocuru";

export const using = (run) => tryCatch(run, undefined, callProp("close"));

const fixture = (name, run, config = {}) =>
  test(
    name,
    pipe(() => config, testServer, using(run))
  );

fixture(
  "exec queues channels",
  pipe(
    get("options"),
    client,
    using(
      pipe(
        all([callProp("exec", "hello"), callProp("exec", "world")]),
        ([a, b]) => assert.deepEqual([a.stdout, b.stdout], ["hello", "world"])
      )
    )
  )
);

fixture("reject wrong host key", ({ options }) =>
  assert.rejects(client({ ...options, hostFingerprint: "wrong" }), /Untrusted/)
);

fixture("reject wrong credentials", ({ options }) =>
  assert.rejects(
    client({ ...options, password: "wrong" }),
    /authentication failed/
  )
);

fixture(
  "nonzero status",
  pipe(
    get("options"),
    client,
    using((c) => assert.rejects(c.exec("fail"), { code: 7, stderr: "bad" }))
  ),
  { exec: () => ({ code: 7, stderr: "bad" }) }
);

fixture(
  "password change and banner",
  ({ options }, events = []) =>
    pipe(
      options,
      assign({
        onHandshake: () => () => events.push("ready"),
        onBanner:
          () =>
          ({ banner }) =>
            events.push(banner),
        onChangePassword: () => () => Promise.resolve("changed"),
      }),
      client,
      using(() => assert.deepEqual(events, ["ready", "GruCloud SSH"]))
    ),
  { changePassword: (value) => Object.is(value, "changed") }
);

const roundtrip = ({ options, files }, data, path) =>
  pipe(
    (dir) => ({ from: dir + "/source", to: dir + "/target" }),
    ({ from, to }) =>
      pipe(
        () => writeFile(from, data),
        () => options,
        client,
        using(
          pipe(
            tap(
              pipe(callProp("putFile", { from, to: path }), (result) => {
                assert.equal(result.bytes, data.length);
                assert.deepEqual(files.get(path), data);
              })
            ),
            tap(
              pipe(callProp("exec", "hello"), get("stdout"), (stdout) =>
                assert.equal(stdout, "hello")
              )
            ),
            callProp("getFile", { from: path, to })
          )
        ),
        () => readFile(to),
        (result) => assert.deepEqual(result, data)
      )()
  );

fixture("binary SFTP with spaces and multiple chunks", (server) =>
  pipe(
    "/tmp/gru-test-",
    mkdtemp,
    tryCatch(
      roundtrip(server, randomBytes(90003), "/remote file.bin"),
      undefined,
      (dir) => rm(dir, { recursive: true, force: true })
    )
  )
);

fixture(
  "missing remote file",
  pipe(
    get("options"),
    client,
    using((c) =>
      assert.rejects(c.getFile({ from: "missing", to: "unused" }), /File error/)
    )
  )
);

test(
  "connection refused reports the socket error",
  pipe(
    () => testServer(),
    (server) =>
      pipe(server, callProp("close"), () =>
        assert.rejects(
          client({
            ...server.options,
            onError: ({ error }) => assert.equal(error.code, "ECONNREFUSED"),
          }),
          { code: "ECONNREFUSED" }
        )
      )
  )
);

fixture("verifyHost and onClose", ({ options }, events = []) =>
  pipe(
    options,
    omit(["hostFingerprint"]),
    assign({
      verifyHost: () => (observed) =>
        Object.is(observed, options.hostFingerprint),
      onClose: () => () => events.push("closed"),
    }),
    client,
    callProp("close"),
    () => assert.deepEqual(events, ["closed"])
  )
);
