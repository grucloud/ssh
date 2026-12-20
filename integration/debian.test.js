import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pipe, tryCatch, callProp, tap, get } from "riocuru";
import { client, clientSFTP } from "@grucloud/ssh";
import { limaOptions } from "./lima.js";

const withConnection = (connect, run) =>
  pipe(limaOptions, connect, tryCatch(run, undefined, callProp("close")));

test(
  "SSH executes commands on Debian and reports remote exit status",
  withConnection(client, (ssh) =>
    pipe(
      ssh,
      callProp("exec", "cat /etc/debian_version; printf diagnostic >&2"),
      tap(({ stdout, stderr, code }) => {
        assert.match(stdout, /^\d+/);
        assert.equal(stderr, "diagnostic");
        assert.equal(code, 0);
      }),
      () =>
        assert.rejects(ssh.exec("printf failed >&2; exit 7"), {
          stderr: "failed",
          code: 7,
        }),
      () => ssh.exec("printf recovered"),
      get("stdout"),
      (stdout) => assert.equal(stdout, "recovered")
    )
  )
);

const roundTrip = (sftp, remote, bytes) =>
  pipe(
    (dir) => ({ from: join(dir, "input"), to: join(dir, "output") }),
    ({ from, to }) =>
      pipe(
        () => writeFile(from, bytes),
        () => ({ from, to: remote }),
        sftp.putFile,
        tap((result) => assert.equal(result.bytes, bytes.length)),
        () => ({ from: remote, to }),
        sftp.getFile,
        tap((result) => assert.equal(result.bytes, bytes.length)),
        () => readFile(to),
        (actual) => assert(actual.equals(bytes), "SFTP bytes differ")
      )()
  );
const transfer = (sftp) => (remote) =>
  pipe(
    "ssh-lima-",
    (name) => join(tmpdir(), name),
    mkdtemp,
    tryCatch(roundTrip(sftp, remote, randomBytes(90003)), undefined, (dir) =>
      rm(dir, { recursive: true, force: true })
    )
  );
test(
  "SFTP uploads and downloads a multi-packet binary file on Debian",
  withConnection(clientSFTP, (sftp) =>
    pipe(
      sftp,
      callProp("exec", "mktemp /tmp/gru-ssh.XXXXXXXXXX"),
      get("stdout"),
      callProp("trim"),
      tap((path) => assert.match(path, /^\/tmp\/gru-ssh\.[A-Za-z0-9]{10}$/)),
      tryCatch(transfer(sftp), undefined, (path) => sftp.exec("rm -- " + path))
    )
  )
);
