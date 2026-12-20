import { connect } from "node:net";
import assert from "node:assert/strict";
import {
  createSshReader,
  stream,
  encodeSshString,
  encodeByte,
  readSshText,
  concatBytes,
  fail,
} from "./wire.js";
import { signature, encodePublicKey } from "./kex.js";
import {
  pipe,
  filter,
  eq,
  get,
  switchCase,
  tryCatch,
  tap,
  callProp,
  identity,
  assign,
  pick,
  isEmpty,
} from "riocuru";

const agentRequest =
  (socket, read) =>
  (...parts) =>
    pipe(
      parts,
      Buffer.concat,
      encodeSshString,
      tap((frame) => socket.write(frame)),
      () => read(4),
      callProp("readUInt32BE"),
      read,
      createSshReader
    );

const skipComment = (list) => () => list.readSshString();

const agentIdentity = (list) =>
  pipe(list, callProp("readSshString"), tap(skipComment(list)), (key) => ({
    key,
    algorithm: pipe(key, createSshReader, readSshText),
  }));

const agentKeys = pipe(
  tap((list) => assert.equal(list.readByte(), 12)),
  (list) =>
    Array.from({ length: Math.min(list.readUint32(), 256) }, () =>
      agentIdentity(list)
    ),
  filter(eq(get("algorithm"), "ssh-ed25519"))
);

const signWithAgent = (request, key) =>
  pipe(
    encodeSshString,
    (bytes) =>
      request(encodeByte(13), encodeSshString(key), bytes, Buffer.alloc(4)),
    tap((reply) =>
      assert.equal(reply.readByte(), 14, "Agent refused signature")
    ),
    callProp("readSshString")
  );

const tryKeys = (request, login) =>
  switchCase(isEmpty, false, ([{ key }, ...rest]) =>
    pipe(
      () => login(key, signWithAgent(request, key)),
      switchCase(Boolean, true, () => pipe(rest, tryKeys(request, login)))
    )()
  );

const agentLogin = (path, login) =>
  pipe(
    path,
    connect,
    tryCatch(
      pipe(
        (socket) => agentRequest(socket, stream(socket)),
        (request) =>
          pipe(11, encodeByte, request, agentKeys, tryKeys(request, login))
      ),
      undefined,
      callProp("destroy")
    )
  );

const type = (n) => eq(get("type"), n);

const attempt = ({ wire, prefix }, method, ...fields) =>
  wire.send(prefix, encodeSshString(method), ...fields);

const passwordLogin = (state, ...fields) =>
  pipe(
    () => attempt(state, "password", ...fields),
    () => response(state, "password")
  )();

const change = (state, method) =>
  pipe(
    tap(() => {
      assert.equal(method, "password");
      assert(state.options.onChangePassword, "Password change required");
    }),
    readSshText,
    (prompt) => state.options.onChangePassword({ ...state.context, prompt }),
    (next) =>
      passwordLogin(
        state,
        encodeByte(1),
        encodeSshString(state.options.password),
        encodeSshString(next)
      )
  );

const response = (state, method) =>
  pipe(
    state,
    get("wire"),
    callProp("receive"),
    switchCase(
      type(52),
      true,
      type(51),
      false,
      type(53),
      pipe(
        readSshText,
        (banner) => state.options.onBanner?.({ ...state.context, banner }),
        () => response(state, method)
      ),
      type(60),
      change(state, method),
      () => fail("Unexpected authentication response")
    )
  );

const signedRequest =
  ({ id, prefix }, sign) =>
  (fields) =>
    pipe(
      id,
      encodeSshString,
      (session) =>
        concatBytes(session, prefix, encodeSshString("publickey"), fields),
      sign,
      (sig) => concatBytes(fields, encodeSshString(sig))
    );

const publicAuth = (state) => (key, sign) =>
  pipe(
    key,
    encodeSshString,
    (bytes) =>
      concatBytes(encodeByte(1), encodeSshString("ssh-ed25519"), bytes),
    signedRequest(state, sign),
    (request) => attempt(state, "publickey", request),
    () => response(state, "publickey")
  );

const login = ({ wire, options, loginKey, ...rest }) =>
  pipe(
    5,
    encodeByte,
    (kind) => wire.send(kind, encodeSshString("ssh-userauth")),
    () => wire.expect(6),
    switchCase(
      () => Boolean(options.identity),
      () =>
        loginKey(encodePublicKey(options.identity.publicKey), (data) =>
          signature(options.identity.privateKey, data)
        ),
      false
    ),
    switchCase(
      Boolean,
      true,
      () => Boolean(options.agent),
      () => agentLogin(options.agent, loginKey),
      false
    ),
    switchCase(
      Boolean,
      true,
      () => Object.hasOwn(options, "password"),
      () =>
        passwordLogin(
          { wire, options, ...rest },
          encodeByte(0),
          encodeSshString(options.password)
        ),
      false
    ),
    switchCase(Boolean, true, () => fail("SSH authentication failed"))
  );

export const authenticate = (wire, id, options) =>
  pipe(
    { wire, id, options },
    assign({
      context: pipe(get("options"), pick(["username", "hostname", "port"])),
      prefix: pipe(get("options.username"), encodeSshString, (user) =>
        concatBytes(encodeByte(50), user, encodeSshString("ssh-connection"))
      ),
    }),
    assign({ loginKey: publicAuth }),
    login
  );
