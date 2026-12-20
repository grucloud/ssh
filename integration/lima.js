import { assertEqual } from "../test-support/assertions.js";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { all, identity, pipe, tap, callProp, get, assign } from "riocuru";
import { createSshReader, readSshText } from "../src/wire.js";
import { fingerprint } from "../src/kex.js";

const home = process.env.LIMA_HOME ?? join(homedir(), ".lima");

const limaFile = (path) => readFile(join(home, path), "utf8");

const assertPresent = (message) => (value) => assert(value, message);

const setting = (name) =>
  pipe(
    callProp("match", new RegExp("^\\s*" + name + "\\s+(\\S+)", "mi")),
    get(1),
    tap(assertPresent("Missing Lima setting " + name))
  );

const connection = pipe(
  () => "debian/ssh.config",
  limaFile,
  all({
    hostname: pipe(setting("Hostname"), tap(assertEqual("127.0.0.1"))),
    username: setting("User"),
    port: pipe(setting("Port"), Number),
  })
);

const decodeBase64 = (value) => Buffer.from(value, "base64");

const hostFingerprint = pipe(
  () => "debian/ssh.known_hosts",
  limaFile,
  callProp("match", /^lima-debian(?:,\S+)?\s+ssh-ed25519\s+(\S+)/m),
  get(1),
  tap(assertPresent("Missing Lima Debian host key")),
  decodeBase64,
  fingerprint
);

// Lima generates a single unencrypted Ed25519 key in the OpenSSH container.
// Import it locally because Node's createPrivateKey does not read this format.
const readKeyBlock = pipe(
  createSshReader,
  tap((reader) => {
    assert(
      reader.readBytes(15).equals(Buffer.from("openssh-key-v1\0")),
      "Invalid Lima key"
    );
    assert.equal(
      readSshText(reader),
      "none",
      "Expected an unencrypted Lima key"
    );
    assert.equal(readSshText(reader), "none");
    reader.readSshString(); // KDF options
    assert.equal(reader.readUint32(), 1);
    reader.readSshString(); // Public key repeated inside the private block
  }),
  callProp("readSshString"),
  createSshReader
);

const keyMaterial = pipe(
  tap((reader) => {
    assert.equal(reader.readUint32(), reader.readUint32());
    assert.equal(readSshText(reader), "ssh-ed25519");
  }),
  (reader) => ({
    publicBytes: reader.readSshString(),
    privateBytes: reader.readSshString(),
  }),
  tap(({ publicBytes, privateBytes }) => {
    assert.equal(publicBytes.length, 32);
    assert.equal(privateBytes.length, 64);
  }),
  ({ publicBytes, privateBytes }) => ({
    format: "jwk",
    key: {
      kty: "OKP",
      crv: "Ed25519",
      x: publicBytes.toString("base64url"),
      d: privateBytes.toString("base64url", 0, 32),
    },
  }),
  createPrivateKey,
  all({ privateKey: identity, publicKey: createPublicKey })
);

const loadIdentity = pipe(
  () => "_config/user",
  limaFile,
  callProp("replace", /-----[^-]+-----/g, ""),
  decodeBase64,
  readKeyBlock,
  keyMaterial
);

export const limaOptions = pipe(
  connection,
  assign({ hostFingerprint, identity: loadIdentity, timeout: 10000 })
);
