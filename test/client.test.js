import { assertEqual, assertDeepEqual } from "../test-support/assertions.js";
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

const fixture = ({ name, run, config = {} }) =>
  test(
    name,
    pipe(() => config, testServer, using(run))
  );

fixture({
  name: "exec queues channels",
  run: pipe(
    get("options"),
    client,
    using(
      pipe(
        all([callProp("exec", "hello"), callProp("exec", "world")]),
        ([a, b]) => assert.deepEqual([a.stdout, b.stdout], ["hello", "world"])
      )
    )
  ),
});

fixture({
  name: "reject wrong host key",
  run: ({ options }) =>
    assert.rejects(
      client({ ...options, hostFingerprint: "wrong" }),
      /Untrusted/
    ),
});

fixture({
  name: "reject wrong credentials",
  run: ({ options }) =>
    assert.rejects(
      client({ ...options, password: "wrong" }),
      /authentication failed/
    ),
});

fixture({
  name: "nonzero status",
  run: pipe(
    get("options"),
    client,
    using((c) => assert.rejects(c.exec("fail"), { code: 7, stderr: "bad" }))
  ),
  config: { exec: () => ({ code: 7, stderr: "bad" }) },
});

fixture({
  name: "password change and banner",
  run: ({ options, events = [] }) =>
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
  config: { changePassword: (value) => Object.is(value, "changed") },
});

const roundtrip = ({ server: { options, files }, data, path }) =>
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
              pipe(
                callProp("exec", "hello"),
                get("stdout"),
                assertEqual("hello")
              )
            ),
            callProp("getFile", { from: path, to })
          )
        ),
        () => readFile(to),
        assertDeepEqual(data)
      )()
  );

fixture({
  name: "binary SFTP with spaces and multiple chunks",
  run: (server) =>
    pipe(
      "/tmp/gru-test-",
      mkdtemp,
      tryCatch(
        roundtrip({
          server,
          data: randomBytes(90003),
          path: "/remote file.bin",
        }),
        undefined,
        (dir) => rm(dir, { recursive: true, force: true })
      )
    ),
});

fixture({
  name: "missing remote file",
  run: pipe(
    get("options"),
    client,
    using((c) =>
      assert.rejects(c.getFile({ from: "missing", to: "unused" }), /File error/)
    )
  ),
});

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

fixture({
  name: "verifyHost and onClose",
  run: ({ options, events = [] }) =>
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
    ),
});
