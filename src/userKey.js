import assert from "node:assert/strict";
import { sign, verify } from "node:crypto";
import { pipe, eq, get, switchCase, tap, callProp } from "riocuru";
import { encodePublicKey, encodePositiveMpint } from "./kex.js";
import {
  encodeSshString,
  concatBytes,
  createSshReader,
  readSshText,
} from "./wire.js";

const rsa = eq(get("asymmetricKeyType"), "rsa");
const mpint = pipe(
  (value) => Buffer.from(value, "base64url"),
  encodePositiveMpint
);

// RFC 8332 keeps the ssh-rsa public blob and changes the signature algorithm.
export const userAlgorithm = switchCase(rsa, "rsa-sha2-256", "ssh-ed25519");
const digest = switchCase(rsa, "sha256", null);

export const userKey = pipe(
  tap((key) =>
    assert(
      ["ed25519", "rsa"].includes(key.asymmetricKeyType),
      "Unsupported SSH user key"
    )
  ),
  switchCase(
    rsa,
    pipe(callProp("export", { format: "jwk" }), ({ e, n }) =>
      concatBytes(encodeSshString("ssh-rsa"), mpint(e), mpint(n))
    ),
    encodePublicKey
  )
);

export const signUser = ({ key, data }) =>
  concatBytes(
    encodeSshString(userAlgorithm(key)),
    encodeSshString(sign(digest(key), data, key))
  );

export const verifyUser = ({ key, data, sig }) =>
  pipe(
    sig,
    createSshReader,
    tap((reader) => assert.equal(readSshText(reader), userAlgorithm(key))),
    callProp("readSshString"),
    (bytes) =>
      assert(verify(digest(key), data, key, bytes), "Invalid signature")
  );
