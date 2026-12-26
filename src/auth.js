import { connect } from "node:net";
import assert from "node:assert/strict";
import {
  createSshReader,
  stream,
  write,
  encodeSshString,
  encodeByte,
  encodeUint32,
  readSshText,
  concatBytes,
  fail,
} from "./wire.js";
import { signUser, userAlgorithm, userKey } from "./userKey.js";
import {
  pipe,
  all,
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
  isIn,
} from "riocuru";

const agentRequest =
  ({ socket, read }) =>
  (...parts) =>
    pipe(
      parts,
      Buffer.concat,
      encodeSshString,
      tap(write(socket)),
      () => 4,
      read,
      callProp("readUInt32BE"),
      read,
      createSshReader
    );

const skipComment = (list) => () => list.readSshString();

const agentIdentity = (list) =>
  pipe(
    list,
    callProp("readSshString"),
    tap(skipComment(list)),
    all({
      key: identity,
      algorithm: pipe(createSshReader, readSshText),
    })
  );

const agentKeys = pipe(
  tap((list) => assert.equal(list.readByte(), 12)),
  (list) =>
    Array.from({ length: Math.min(list.readUint32(), 256) }, () =>
      agentIdentity(list)
    ),
  filter(pipe(get("algorithm"), isIn(["ssh-ed25519", "ssh-rsa"])))
);

const agentAlgorithm = switchCase(eq("ssh-rsa"), "rsa-sha2-256", identity);
// SSH_AGENT_RSA_SHA2_256 requests SHA-256 from the agent.
const agentFlags = switchCase(eq("ssh-rsa"), 2, 0);

const signWithAgent = ({ request, key, algorithm }) =>
  pipe(
    encodeSshString,
    (bytes) =>
      request(
        encodeByte(13),
        encodeSshString(key),
        bytes,
        encodeUint32(agentFlags(algorithm))
      ),
    tap((reply) =>
      assert.equal(reply.readByte(), 14, "Agent refused signature")
    ),
    callProp("readSshString")
  );

const tryKeys = ({ request, login }) =>
  switchCase(isEmpty, false, ([{ key, algorithm }, ...rest]) =>
    pipe(
      all({
        key,
        algorithm: () => agentAlgorithm(algorithm),
        sign: pipe(() => ({ request, key, algorithm }), signWithAgent),
      }),
      login,
      switchCase(Boolean, true, () => pipe(rest, tryKeys({ request, login })))
    )()
  );

const agentLogin = ({ path, login }) =>
  pipe(
    path,
    connect,
    tryCatch(
      pipe(all({ socket: identity, read: stream }), agentRequest, (request) =>
        pipe(11, encodeByte, request, agentKeys, tryKeys({ request, login }))
      ),
      undefined,
      callProp("destroy")
    )
  );

const type = (n) => eq(get("type"), n);

const attempt = ({ state: { wire, prefix }, method, fields = [] }) =>
  wire.send(prefix, encodeSshString(method), ...fields);

const passwordLogin = ({ state, fields = [] }) =>
  pipe(
    () => ({ state, method: "password", fields }),
    attempt,
    () => ({ state, method: "password" }),
    response
  )();

const change = ({ state, method }) =>
  pipe(
    tap(() => {
      assert.equal(method, "password");
      assert(state.options.onChangePassword, "Password change required");
    }),
    readSshText,
    (prompt) => state.options.onChangePassword({ ...state.context, prompt }),
    (next) => ({
      state,
      fields: [
        encodeByte(1),
        encodeSshString(state.options.password),
        encodeSshString(next),
      ],
    }),
    passwordLogin
  );

const response = ({ state, method }) =>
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
        () => ({ state, method }),
        response
      ),
      type(60),
      change({ state, method }),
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

const publicAuth =
  (state) =>
  ({ key, sign, algorithm }) =>
    pipe(
      key,
      encodeSshString,
      (bytes) => concatBytes(encodeByte(1), encodeSshString(algorithm), bytes),
      signedRequest(state, sign),
      (request) => ({ state, method: "publickey", fields: [request] }),
      attempt,
      () => ({ state, method: "publickey" }),
      response
    );

const login = ({ wire, options, loginKey, ...rest }) =>
  pipe(
    5,
    encodeByte,
    (kind) => wire.send(kind, encodeSshString("ssh-userauth")),
    () => 6,
    wire.expect,
    switchCase(
      () => Boolean(options.identity),
      pipe(
        all({
          key: () => userKey(options.identity.publicKey),
          algorithm: () => userAlgorithm(options.identity.publicKey),
          sign: () =>
            pipe(
              (data) => ({ key: options.identity.privateKey, data }),
              signUser
            ),
        }),
        loginKey
      ),
      false
    ),
    switchCase(
      Boolean,
      true,
      () => Boolean(options.agent),
      pipe(() => ({ path: options.agent, login: loginKey }), agentLogin),
      false
    ),
    switchCase(
      Boolean,
      true,
      () => Object.hasOwn(options, "password"),
      pipe(
        () => ({
          state: { wire, options, ...rest },
          fields: [encodeByte(0), encodeSshString(options.password)],
        }),
        passwordLogin
      ),
      false
    ),
    switchCase(Boolean, true, () => fail("SSH authentication failed"))
  );

export const authenticate = pipe(
  assign({
    context: pipe(get("options"), pick(["username", "hostname", "port"])),
    prefix: pipe(get("options.username"), encodeSshString, (user) =>
      concatBytes(encodeByte(50), user, encodeSshString("ssh-connection"))
    ),
  }),
  assign({ loginKey: publicAuth }),
  login
);
