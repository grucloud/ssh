import assert from "node:assert/strict";
import {
  concatBytes,
  encodeSshString,
  encodeUint32,
  encodeByte,
  readSshText,
  buffered,
  message,
  fail,
} from "./wire.js";
import { open } from "node:fs/promises";
import {
  pipe,
  tryCatch,
  when,
  switchCase,
  eq,
  identity,
  tap,
  get,
  callProp,
  or,
  size,
  noop,
  unless,
  assign,
  all,
} from "riocuru";

export const type = (n) => eq(get("type"), n);

const skipRequestName = callProp("readSshString");

const skipExtendedDataType = callProp("readUint32");

const skipInitialWindow = callProp("readUint32");

const skipWantReply = callProp("readByte");

const globalRequest = (wire) =>
  pipe(
    tap(skipRequestName),
    callProp("readByte"),
    when(Boolean, () => wire.send(encodeByte(82))),
    () => incoming(wire)
  );

export const incoming = (wire) =>
  pipe(wire, callProp("receive"), when(type(80), globalRequest(wire)));

export const limits = concatBytes(encodeUint32(2097152), encodeUint32(32768));

const sender =
  (wire, peer) =>
  (kind, ...fields) =>
    wire.send(encodeByte(kind), encodeUint32(peer), ...fields);

const data = (send) =>
  pipe(
    assign({ chunk: callProp("readSshString") }),
    tap((r) => send(93, encodeUint32(r.chunk.length)))
  );

const next = ({ wire, local, send }) =>
  pipe(
    wire,
    incoming,
    tap((r) => assert.equal(r.readUint32(), local)),
    switchCase(
      or(type(93), type(96)),
      () => next({ wire, local, send }),
      type(94),
      data(send),
      type(95),
      pipe(tap(skipExtendedDataType), data(send)),
      identity
    )
  );

const readChunk = pipe(
  next,
  switchCase(
    type(97),
    null,
    pipe(
      tap((r) => assert.equal(r.type, 94)),
      get("chunk")
    )
  )
);

const packets = (read) => () =>
  pipe(4, read, when(Boolean, pipe(callProp("readUInt32BE"), read, message)));

const writer =
  ({ send }) =>
  (kind, ...fields) =>
    send(
      94,
      encodeSshString(encodeSshString(concatBytes(encodeByte(kind), ...fields)))
    );

export const channel = (wire, peer, local) =>
  pipe(
    { wire, peer, local },
    assign({ send: () => sender(wire, peer) }),
    all({
      send: get("send"),
      next: (state) => () => next(state),
      packet: (state) => packets(buffered(() => readChunk(state), 262144)),
      write: writer,
    })
  );

const drain = (ch) =>
  pipe(
    ch,
    callProp("next"),
    switchCase(type(97), noop, () => drain(ch))
  );

const endSftp = (ch) => pipe(ch, callProp("send", 97), () => drain(ch));

const requestChannel = (kind, value, task) => (ch) =>
  pipe(
    () =>
      ch.send(98, encodeSshString(kind), encodeByte(1), encodeSshString(value)),
    ch.next,
    tap((r) => assert.equal(r.type, 99, "SSH request refused")),
    () => ch,
    switchCase(
      () => Object.is(kind, "exec"),
      command,
      tryCatch((channel) => transfer(channel, task), undefined, endSftp)
    )
  )();

const openChannel = (wire) =>
  pipe(
    tap((r) => {
      assert.equal(r.type, 91, "SSH channel refused");
      assert.equal(r.readUint32(), 0);
    }),
    (r) =>
      pipe(
        r,
        callProp("readUint32"),
        tap(() => {
          // Servers may advertise a zero window until the session request succeeds.
          skipInitialWindow(r);
          assert(r.readUint32() >= 32768);
        }),
        (peer) => channel(wire, peer, 0)
      )
  );

export const runChannel = (wire, kind, value, task) =>
  pipe(
    () =>
      wire.send(
        encodeByte(90),
        encodeSshString("session"),
        encodeUint32(0),
        limits
      ),
    () => incoming(wire),
    openChannel(wire),
    requestChannel(kind, value, task)
  )();

const output = pipe(Buffer.concat, callProp("toString"));

const finish = pipe(
  assign({
    stdout: pipe(get("stdout"), output),
    stderr: pipe(get("stderr"), output),
  }),
  unless(eq(get("code"), 0), (r) =>
    Promise.reject(Object.assign(new Error("Command failed: " + r.stderr), r))
  )
);

const exitStatus = (state) => (r) => {
  assert.equal(readSshText(r), "exit-status");
  skipWantReply(r);
  state.code = r.readUint32();
};

const collect = (ch, state) =>
  pipe(
    ch,
    callProp("next"),
    switchCase(
      type(97),
      pipe(
        () => ch.send(97),
        () => state,
        finish
      ),
      pipe(
        switchCase(
          type(94),
          pipe(get("chunk"), (chunk) => state.stdout.push(chunk)),
          type(95),
          pipe(get("chunk"), (chunk) => state.stderr.push(chunk)),
          type(98),
          exitStatus(state),
          noop
        ),
        () => collect(ch, state)
      )
    )
  );

const command = (ch) =>
  pipe(ch, callProp("send", 96), () => collect(ch, { stdout: [], stderr: [] }));

const status = (r) =>
  pipe(
    r,
    callProp("readUint32"),
    switchCase(
      eq(identity, 0),
      () => r,
      eq(identity, 1),
      null,
      () => fail("SFTP: " + readSshText(r))
    )
  );

const requests =
  (ch, state = { id: 0 }) =>
  (kind, expected, ...fields) =>
    pipe(
      state,
      tap((s) => {
        s.id += 1;
      }),
      (s) => ch.write(kind, encodeUint32(s.id), ...fields),
      ch.packet,
      tap((r) => assert.equal(r.readUint32(), state.id)),
      when(type(101), status),
      tap((r) => assert.equal(r?.type ?? 103, expected))
    );

const put = ({ local, buf, request, handle, offset }) =>
  pipe(
    () => local.read(buf, 0, buf.length, null),
    get("bytesRead"),
    tap.if(Boolean, (n) =>
      request(6, 101, handle, offset, encodeSshString(buf.subarray(0, n)))
    )
  )();

const download = ({ local, buf, request, handle, offset }) =>
  pipe(
    () => request(5, 103, handle, offset, encodeUint32(buf.length)),
    switchCase(
      Boolean,
      pipe(
        callProp("readSshString"),
        tap((chunk) => local.writeFile(chunk)),
        size
      ),
      0
    )
  )();

const copy = (state) =>
  pipe(
    state,
    tap((s) => s.offset.writeBigUInt64BE(BigInt(s.bytes))),
    switchCase(get("upload"), put, download),
    switchCase(
      Boolean,
      pipe(
        tap((n) => {
          state.bytes += n;
        }),
        () => copy(state)
      ),
      () => ({ bytes: state.bytes })
    )
  );

const copyFile = (request, local, handle, upload) =>
  pipe(
    { request, local, handle, upload, bytes: 0 },
    assign({ buf: () => Buffer.alloc(16384), offset: () => Buffer.alloc(8) }),
    copy
  );

const remote = (request, path, flags, run) =>
  pipe(
    path,
    encodeSshString,
    (name) => request(3, 102, name, encodeUint32(flags), encodeUint32(0)),
    callProp("readSshString"),
    encodeSshString,
    tryCatch(run, undefined, (handle) => request(4, 101, handle))
  );

const local = (path, mode, run) =>
  pipe(() => open(path, mode), tryCatch(run, undefined, callProp("close")))();

const transfer = (ch, { from, to, upload }) =>
  pipe(
    () => ch.write(1, encodeUint32(3)),
    ch.packet,
    tap((r) => {
      assert.equal(r.type, 2);
      assert.equal(r.readUint32(), 3);
    }),
    () => requests(ch),
    switchCase(
      () => upload,
      (request) =>
        local(from, "r", (file) =>
          remote(request, to, 26, (handle) =>
            copyFile(request, file, handle, true)
          )
        ),
      (request) =>
        remote(request, from, 1, (handle) =>
          local(to, "w", (file) => copyFile(request, file, handle, false))
        )
    )
  )();
