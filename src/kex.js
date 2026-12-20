import assert from "node:assert/strict";
import {
  randomBytes,
  createHash,
  createPublicKey,
  generateKeyPair,
  diffieHellman,
  sign,
  verify,
} from "node:crypto";
import {
  concatBytes,
  encodeByte,
  encodeSshString,
  readSshText,
  createSshReader,
} from "./wire.js";

const kex = "curve25519-sha256",
  algo = "ssh-ed25519",
  cipher = "aes128-gcm@openssh.com";

const extractPublicKeyBytes = (key) =>
  key.export({ format: "der", type: "spki" }).subarray(-32);
import {
  pipe,
  prepend,
  switchCase,
  when,
  tap,
  forEach,
  callProp,
  gte,
  first,
  assign,
  get,
  findIndex,
  identity,
  eq,
} from "riocuru";
import { promisify } from "node:util";

export const generate = promisify(generateKeyPair);

const publicKey = ({ bytes, type }) =>
  pipe(
    bytes,
    tap((b) => assert.equal(b.length, 32)),
    (b) => ({
      format: "der",
      type: "spki",
      key: concatBytes(
        Buffer.from("302a300506032b65" + type + "032100", "hex"),
        b
      ),
    }),
    createPublicKey
  );

export const encodePublicKey = (key) =>
  concatBytes(
    encodeSshString(algo),
    encodeSshString(extractPublicKeyBytes(key))
  );

export const signature = ({ key, data }) =>
  concatBytes(encodeSshString(algo), encodeSshString(sign(null, data, key)));

const ed25519 = pipe(
  createSshReader,
  tap((r) => assert.equal(readSshText(r), algo)),
  callProp("readSshString")
);

export const check = ({ key, data, sig }) =>
  assert(
    verify(
      null,
      data,
      publicKey({ bytes: ed25519(key), type: "70" }),
      ed25519(sig)
    ),
    "Invalid signature"
  );

const hash = (...args) =>
  createHash("sha256")
    .update(concatBytes(...args))
    .digest();

export const fingerprint = pipe(
  hash,
  callProp("toString", "base64"),
  callProp("replace", /=+$/, ""),
  prepend("SHA256:")
);

const proposal = pipe(switchCase(Boolean, "s", "c"), (role) =>
  concatBytes(
    encodeByte(20),
    randomBytes(16),
    encodeSshString(kex + ",kex-strict-" + role + "-v00@openssh.com"),
    encodeSshString(algo),
    encodeSshString(cipher),
    encodeSshString(cipher),
    encodeSshString("hmac-sha2-256"),
    encodeSshString("hmac-sha2-256"),
    encodeSshString("none"),
    encodeSshString("none"),
    encodeSshString(""),
    encodeSshString(""),
    Buffer.alloc(5)
  )
);

const subarray = (bytes) => (offset) => bytes.subarray(offset);

const assertTrusted = (trusted) =>
  assert.equal(trusted, true, "Untrusted SSH host key");

const encodePositiveMpint = pipe(
  (bytes) =>
    pipe(
      bytes,
      findIndex(Boolean),
      tap((i) => assert(i >= 0)),
      subarray(bytes)
    ),
  when(gte(first, 128), (v) => concatBytes(encodeByte(0), v)),
  encodeSshString
);

const readList = (remote) => (name) =>
  pipe(
    remote,
    readSshText,
    callProp("split", ","),
    tap((list) =>
      assert(list.includes(name), "Unsupported SSH algorithm: " + name)
    )
  );

const skipCookie = callProp("readBytes", 16);

const skipMacLists = (remote) => {
  remote.readSshString();
  remote.readSshString();
};

const skipLanguageLists = (remote) => {
  remote.readSshString();
  remote.readSshString();
};

const validate = (remote) => {
  skipCookie(remote);
  pipe([kex, algo, cipher, cipher], forEach(readList(remote)));
  skipMacLists(remote);
  pipe(["none", "none"], forEach(readList(remote)));
  skipLanguageLists(remote);
  assert.equal(remote.readByte(), 0, "Guessed key exchange unsupported");
};

const ordered = ({ server, a, b }) =>
  pipe(
    server,
    switchCase(
      Boolean,
      () => concatBytes(b, a),
      () => concatBytes(a, b)
    )
  );

const hashLabel = (secret, id) => (label) => hash(secret, id, label, id);

const derive = ({ state: { secret, id }, letter, length }) =>
  pipe(
    letter,
    Buffer.from,
    hashLabel(secret, id),
    callProp("subarray", 0, length)
  );

const direction = (iv, key) => (state) => ({
  iv: derive({ state, letter: iv, length: 12 }),
  key: derive({ state, letter: key, length: 16 }),
});

const activate = pipe(
  assign({ clientKeys: direction("A", "C"), serverKeys: direction("B", "D") }),
  tap(
    switchCase(
      get("server"),
      (s) => s.wire.activate({ tx: s.serverKeys, rx: s.clientKeys }),
      (s) => s.wire.activate({ tx: s.clientKeys, rx: s.serverKeys })
    )
  ),
  get("id")
);

const verifyServer = ({ host, id, response, options }) =>
  pipe(
    host,
    tap(
      pipe((key) => ({ key, data: id, sig: response.readSshString() }), check)
    ),
    fingerprint,
    options.verifyHost ?? eq(identity, options.hostFingerprint),
    assertTrusted
  );

const reply = ({ wire, host, mine, id, options }) =>
  wire.send(
    encodeByte(31),
    encodeSshString(host),
    encodeSshString(mine),
    encodeSshString(signature({ key: options.hostKey.privateKey, data: id }))
  );

const secret = pipe(
  ({ keys, peer }) => ({
    privateKey: keys.privateKey,
    publicKey: publicKey({ bytes: peer, type: "6e" }),
  }),
  diffieHellman,
  encodePositiveMpint
);

const exchange = pipe(
  assign({
    host: switchCase(
      get("server"),
      pipe(get("options.hostKey.publicKey"), encodePublicKey),
      pipe(get("response"), callProp("readSshString"))
    ),
  }),
  assign({ peer: pipe(get("response"), callProp("readSshString")) }),
  assign({ secret }),
  assign({
    id: ({ prefix, host, server, mine, peer, secret }) =>
      hash(
        prefix,
        encodeSshString(host),
        ordered({ server, a: encodeSshString(mine), b: encodeSshString(peer) }),
        secret
      ),
  }),
  tap(switchCase(get("server"), reply, verifyServer)),
  tap(({ wire }) => wire.send(encodeByte(21))),
  tap(({ wire }) => wire.expect(21)),
  activate
);

const negotiate = pipe(
  assign({
    local: pipe(get("server"), proposal),
    mine: pipe(get("keys.publicKey"), extractPublicKeyBytes),
  }),
  tap(({ wire, local }) => wire.send(local)),
  assign({ remote: pipe(get("wire"), callProp("expect", 20), tap(validate)) }),
  assign({
    prefix: ({ server, versions, local, remote }) =>
      concatBytes(
        ordered({ server, a: versions[0], b: versions[1] }),
        ordered({
          server,
          a: encodeSshString(local),
          b: encodeSshString(remote.data),
        })
      ),
  }),
  tap.if(
    ({ server }) => Object.is(server, false),
    ({ wire, mine }) => wire.send(encodeByte(30), encodeSshString(mine))
  ),
  assign({
    response: ({ wire, server }) =>
      pipe(server, switchCase(Boolean, 30, 31), wire.expect),
  }),
  exchange
);

export const handshake = pipe(
  assign({
    server: pipe(get("options.hostKey"), Boolean),
    keys: pipe(() => "x25519", generate),
    versions: pipe(get("wire"), callProp("identify")),
  }),
  negotiate
);
