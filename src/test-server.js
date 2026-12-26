import { createServer } from "node:net";
import { once } from "node:events";
import { randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import {
  all,
  pipe,
  objOf,
  tryCatch,
  tap,
  callProp,
  eq,
  identity,
  switchCase,
  get,
  assign,
  not,
  size,
  noop,
  forEach,
} from "riocuru";
import {
  encodeByte,
  encodeUint32,
  encodeSshString,
  readSshText,
  transport,
  concatBytes,
} from "./wire.js";
import { encodePublicKey, fingerprint, handshake, generate } from "./kex.js";
import { userKey, userAlgorithm, verifyUser } from "./userKey.js";
import { channel, limits, incoming, type } from "./channel.js";

const passwordAuth =
  ({ wire, password, changePassword }) =>
  (r) =>
    pipe(r, callProp("readByte"), (change) =>
      pipe(
        r,
        readSshText,
        switchCase(
          not(eq(password)),
          false,
          not(() => changePassword),
          true,
          () => Boolean(change),
          () => pipe(r, readSshText, changePassword),
          pipe(
            () =>
              wire.send(
                encodeByte(60),
                encodeSshString("New password"),
                encodeSshString("")
              ),
            () => null
          )
        )
      )
    );

const equals = (key) => (expected) => key.equals(expected);

const keyAuth =
  ({ id, authorizedKey }) =>
  (r) =>
    pipe(
      r,
      tap((reader) => {
        assert.equal(reader.readByte(), 1);
        assert.equal(readSshText(reader), userAlgorithm(authorizedKey));
      }),
      callProp("readSshString"),
      switchCase(
        (key) => pipe(authorizedKey, userKey, equals(key)),
        pipe(
          () => concatBytes(encodeSshString(id), r.consumedBytes()),
          (data) => ({ key: authorizedKey, data, sig: r.readSshString() }),
          verifyUser,
          () => true
        ),
        false
      )
    );

const credentials = (state) => (r) =>
  pipe(
    r,
    tap((reader) => {
      assert.equal(readSshText(reader), state.username);
      assert.equal(readSshText(reader), "ssh-connection");
    }),
    readSshText,
    switchCase(
      eq("password"),
      () => pipe(r, passwordAuth(state)),
      () => Boolean(state.authorizedKey),
      () => pipe(r, keyAuth(state)),
      false
    )
  );

const authenticate = (state) =>
  pipe(
    state,
    get("wire"),
    callProp("expect", 50),
    credentials(state),
    switchCase(
      eq(true),
      () => state.wire.send(encodeByte(52)),
      eq(null),
      () => authenticate(state),
      pipe(
        () =>
          state.wire.send(
            encodeByte(51),
            encodeSshString("password,publickey"),
            encodeByte(0)
          ),
        () => authenticate(state)
      )
    )
  );

const login = ({ wire, id, options }) =>
  pipe(
    wire,
    callProp("expect", 5),
    () => wire.send(encodeByte(6), encodeSshString("ssh-userauth")),
    () =>
      wire.send(
        encodeByte(53),
        encodeSshString(options.banner),
        encodeSshString("")
      ),
    () => ({ wire, id, ...options }),
    authenticate
  );

const status = ({ context: { ch, id }, code }) =>
  ch.write({
    kind: 101,
    fields: [
      id,
      encodeUint32(code),
      encodeSshString("File error"),
      encodeSshString(""),
    ],
  });

const openFile = ({ ch, files, state, id, r }) =>
  pipe(
    r,
    tap((reader) => {
      state.path = readSshText(reader);
    }),
    callProp("readUint32"),
    tap.if(eq(26), () => files.set(state.path, Buffer.alloc(0))),
    () => files.has(state.path),
    switchCase(
      Boolean,
      pipe(
        () => ({ kind: 102, fields: [id, encodeSshString("file")] }),
        ch.write
      ),
      pipe(() => ({ context: { ch, id }, code: 2 }), status)
    )
  );

const readFile = ({ data, start, r, ch, id }) =>
  pipe(
    r,
    callProp("readUint32"),
    (length) => data.subarray(start, start + length),
    switchCase(
      size,
      pipe(
        (chunk) => ({ kind: 103, fields: [id, encodeSshString(chunk)] }),
        ch.write
      ),
      pipe(() => ({ context: { ch, id }, code: 1 }), status)
    )
  );

const writeFile = pipe(
  tap(({ start, data, files, state, r }) => {
    assert.equal(start, data.length);
    files.set(state.path, concatBytes(data, r.readSshString()));
  }),
  all({ context: identity, code: 0 }),
  status
);

const io = pipe(
  tap(({ r }) => assert.equal(readSshText(r), "file")),
  assign({
    start: pipe(
      get("r"),
      callProp("readBytes", 8),
      callProp("readBigUInt64BE"),
      Number
    ),
    data: ({ files, state }) => files.get(state.path),
  }),
  switchCase(eq(get("r.type"), 5), readFile, writeFile)
);

const handle = (ch, files, state) => (r) =>
  pipe(
    { ch, files, state, r },
    assign({ id: pipe(get("r"), callProp("readUint32"), encodeUint32) }),
    switchCase(
      eq(get("r.type"), 3),
      openFile,
      eq(get("r.type"), 4),
      pipe(all({ context: identity, code: 0 }), status),
      io
    )
  );

const serveFiles = ({ ch, request }) =>
  pipe(
    ch,
    callProp("packet"),
    switchCase(
      Boolean,
      pipe(request, () => ({ ch, request }), serveFiles),
      pipe(() => ({ kind: 97 }), ch.send)
    )
  );

const sftp = ({ ch, files }) =>
  pipe(
    ch,
    callProp("packet"),
    () => ({ kind: 2, fields: [encodeUint32(3)] }),
    ch.write,
    all({ ch, request: () => handle(ch, files, {}) }),
    serveFiles
  );

const execute = ({ ch, exec, command }) =>
  pipe(command, exec, ({ stdout = "", stderr = "", code = 0 }) =>
    pipe(
      () => ({ kind: 94, fields: [encodeSshString(stdout)] }),
      ch.send,
      () => ({
        kind: 95,
        fields: [encodeUint32(1), encodeSshString(stderr)],
      }),
      ch.send,
      () => ({
        kind: 98,
        fields: [
          encodeSshString("exit-status"),
          encodeByte(0),
          encodeUint32(code),
        ],
      }),
      ch.send,
      () => ({ kind: 96 }),
      ch.send,
      () => ({ kind: 97 }),
      ch.send,
      ch.next
    )()
  );

const parseRequest = pipe(
  tap((msg) => assert.equal(msg.type, 98)),
  (msg) => ({
    kind: readSshText(msg),
    reply: msg.readByte(),
    value: readSshText(msg),
  })
);

const respond = ({ ch, options }) =>
  pipe(
    parseRequest,
    tap(pipe(() => ({ kind: 99 }), ch.send)),
    switchCase(
      eq(get("kind"), "exec"),
      pipe(
        ({ value }) => ({ ch, exec: options.exec, command: value }),
        execute
      ),
      pipe(() => ({ ch, files: options.files }), sftp)
    )
  );

const acceptChannel = (wire) =>
  pipe(
    tap((r) => {
      assert.equal(r.type, 90);
      assert.equal(readSshText(r), "session");
    }),
    callProp("readUint32"),
    (peer) => ({ wire, peer, local: 0 }),
    channel
  );

const serve = ({ wire, options }) =>
  pipe(wire, incoming, acceptChannel(wire), (ch) =>
    pipe(
      () => ({ kind: 91, fields: [encodeUint32(0), limits] }),
      ch.send,
      ch.next,
      respond({ ch, options }),
      () => ({ wire, options }),
      serve
    )()
  );

const accept =
  ({ clients, hostKey, options }) =>
  (socket) =>
    pipe(
      socket,
      tap((s) => {
        s.setNoDelay();
        clients.add(s);
      }),
      transport,
      tryCatch(
        (wire) =>
          pipe(
            () => ({ wire, options: { hostKey } }),
            handshake,
            (id) => ({ wire, id, options }),
            login,
            () => ({ wire, options }),
            serve
          )(),
        options.onError,
        () => {
          clients.delete(socket);
          socket.destroy();
        }
      )
    );

const stop =
  ({ clients, server }) =>
  () =>
    pipe(
      { server },
      ({ server }) => ({ done: once(server, "close") }),
      tap(() => {
        server.close();
        pipe(clients, forEach(callProp("destroy")));
      }),
      get("done")
    );

const describe = ({ options, hostname, server, hostKey, close }) => ({
  files: options.files,
  close,
  [Symbol.asyncDispose]: close,
  options: {
    hostname,
    port: server.address().port,
    username: options.username,
    password: options.password,
    hostFingerprint: fingerprint(encodePublicKey(hostKey.publicKey)),
  },
});

const waitFor = (event) => (server) => once(server, event);

const listen = pipe(
  assign({ server: pipe(accept, createServer) }),
  tap(({ server, hostname }) => server.listen(0, hostname)),
  tap(pipe(get("server"), waitFor("listening"))),
  assign({ close: stop }),
  describe
);

export const testServer = ({
  username = "test",
  password = randomBytes(24).toString("hex"),
  banner = "GruCloud SSH",
  exec = objOf("stdout"),
  authorizedKey,
  changePassword,
  onError = noop,
} = {}) =>
  pipe(
    "ed25519",
    generate,
    (hostKey) => ({
      hostKey,
      clients: new Set(),
      hostname: "127.0.0.1",
      options: {
        username,
        password,
        banner,
        exec,
        authorizedKey,
        changePassword,
        onError,
        files: new Map(),
      },
    }),
    listen
  );
