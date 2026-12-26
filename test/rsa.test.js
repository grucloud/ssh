import assert from "node:assert/strict";
import { get, pipe, tap, tryCatch, callProp, omit, set } from "riocuru";
import { test } from "node:test";
import { client } from "@grucloud/ssh";
import { testServer } from "@grucloud/ssh/test-server";
import { generate } from "../src/kex.js";
import { userKey, signUser } from "../src/userKey.js";
import { createSshReader, readSshText } from "../src/wire.js";
import { verify } from "node:crypto";

const checkEncoding = function (identity) {
  const key = createSshReader(userKey(identity.publicKey));
  assert.equal(readSshText(key), "ssh-rsa");
  assert.equal(key.readSshString().toString("hex"), "010001");
  assert.equal(key.readSshString().length, 257);
  const data = Buffer.from("signed request");
  const signature = createSshReader(
    signUser({ key: identity.privateKey, data })
  );
  assert.equal(readSshText(signature), "rsa-sha2-256");
  assert.ok(
    verify("sha256", data, identity.publicKey, signature.readSshString())
  );
};
const using = (fn) => tryCatch(fn, undefined, callProp("close"));

test(
  "RSA identity signs SHA-256 requests and authenticates",
  pipe(
    () => generate("rsa", { modulusLength: 2048 }),
    tap(checkEncoding),
    (identity) =>
      pipe(
        () => ({ authorizedKey: identity.publicKey }),
        testServer,
        using(
          pipe(
            get("options"),
            omit(["password"]),
            set("identity", identity),
            client,
            using(
              pipe(callProp("exec", "ready"), ({ stdout }) =>
                assert.equal(stdout, "ready")
              )
            )
          )
        )
      )()
  )
);
