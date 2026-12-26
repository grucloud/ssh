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
    when(
      Boolean,
      pipe(() => 82, encodeByte, wire.send)
    ),
    () => incoming(wire)
  );

export const incoming = (wire) =>
  pipe(wire, callProp("receive"), when(type(80), globalRequest(wire)));

export const limits = concatBytes(encodeUint32(2097152), encodeUint32(32768));

const sender =
  (wire, peer) =>
  ({ kind, fields = [] }) =>
    wire.send(encodeByte(kind), encodeUint32(peer), ...fields);

const data = (send) =>
  pipe(
    assign({ chunk: callProp("readSshString") }),
    tap(
      pipe((r) => ({ kind: 93, fields: [encodeUint32(r.chunk.length)] }), send)
    )
  );

const next = ({ wire, local, send }) =>
  pipe(
    wire,
    incoming,
    tap((r) => assert.equal(r.readUint32(), local)),
    switchCase(
      or(type(93), type(96)),
      pipe(() => ({ wire, local, send }), next),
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
  ({ kind, fields = [] }) =>
    send({
      kind: 94,
      fields: [
        encodeSshString(
          encodeSshString(concatBytes(encodeByte(kind), ...fields))
        ),
      ],
    });

export const channel = ({ wire, peer, local }) =>
  pipe(
    { wire, peer, local },
    assign({ send: () => sender(wire, peer) }),
    all({
      send: get("send"),
      next: (state) => () => next(state),
      packet: pipe(
        (state) => ({ next: () => readChunk(state), limit: 262144 }),
        buffered,
        packets
      ),
      write: writer,
    })
  );

const drain = (ch) =>
  pipe(
    ch,
    callProp("next"),
    switchCase(type(97), noop, () => drain(ch))
  );

const endSftp = (ch) =>
  pipe(ch, callProp("send", { kind: 97 }), () => drain(ch));

const requestChannel = (kind, value, task) => (ch) =>
  pipe(
    () => ({
      kind: 98,
      fields: [encodeSshString(kind), encodeByte(1), encodeSshString(value)],
    }),
    ch.send,
    ch.next,
    tap((r) => assert.equal(r.type, 99, "SSH request refused")),
    () => ch,
    switchCase(
      () => Object.is(kind, "exec"),
      command,
      tryCatch((channel) => transfer({ ch: channel, task }), undefined, endSftp)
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
        (peer) => ({ wire, peer, local: 0 }),
        channel
      )
  );

export const runChannel = ({ wire, kind, value, task }) =>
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

const reject = (error) => Promise.reject(error);

const finish = pipe(
  assign({
    stdout: pipe(get("stdout"), output),
    stderr: pipe(get("stderr"), output),
  }),
  unless(
    eq(get("code"), 0),
    pipe(
      (r) => Object.assign(new Error("Command failed: " + r.stderr), r),
      reject
    )
  )
);

const exitStatus = (state) => (r) => {
  assert.equal(readSshText(r), "exit-status");
  skipWantReply(r);
  state.code = r.readUint32();
};

const collect = ({ ch, state }) =>
  pipe(
    ch,
    callProp("next"),
    switchCase(
      type(97),
      pipe(
        () => ({ kind: 97 }),
        ch.send,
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
        () => ({ ch, state }),
        collect
      )
    )
  );

const command = (ch) =>
  pipe(
    ch,
    callProp("send", { kind: 96 }),
    () => ({ ch, state: { stdout: [], stderr: [] } }),
    collect
  );

const status = (r) =>
  pipe(
    r,
    callProp("readUint32"),
    switchCase(
      eq(0),
      () => r,
      eq(1),
      null,
      () => fail("SFTP: " + readSshText(r))
    )
  );

const requests =
  (ch, state = { id: 0 }) =>
  ({ kind, expected, fields = [] }) =>
    pipe(
      state,
      tap((s) => {
        s.id += 1;
      }),
      (s) => ({ kind, fields: [encodeUint32(s.id), ...fields] }),
      ch.write,
      ch.packet,
      tap((r) => assert.equal(r.readUint32(), state.id)),
      when(type(101), status),
      tap((r) => assert.equal(r?.type ?? 103, expected))
    );

const put = ({ local, buf, request, handle, offset }) =>
  pipe(
    () => local.read(buf, 0, buf.length, null),
    get("bytesRead"),
    tap.if(
      Boolean,
      pipe(
        (n) => ({
          kind: 6,
          expected: 101,
          fields: [handle, offset, encodeSshString(buf.subarray(0, n))],
        }),
        request
      )
    )
  )();

const writeFile = (local) => (chunk) => local.writeFile(chunk);

const download = ({ local, buf, request, handle, offset }) =>
  pipe(
    () => ({
      kind: 5,
      expected: 103,
      fields: [handle, offset, encodeUint32(buf.length)],
    }),
    request,
    switchCase(
      Boolean,
      pipe(callProp("readSshString"), tap(writeFile(local)), size),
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

const copyFile = ({ request, local, handle, upload }) =>
  pipe(
    { request, local, handle, upload, bytes: 0 },
    assign({
      buf: pipe(() => 16384, Buffer.alloc),
      offset: pipe(() => 8, Buffer.alloc),
    }),
    copy
  );

const remote = ({ request, path, flags, run }) =>
  pipe(
    path,
    encodeSshString,
    (name) => ({
      kind: 3,
      expected: 102,
      fields: [name, encodeUint32(flags), encodeUint32(0)],
    }),
    request,
    callProp("readSshString"),
    encodeSshString,
    tryCatch(run, undefined, (handle) =>
      request({ kind: 4, expected: 101, fields: [handle] })
    )
  );

const local = ({ path, mode, run }) =>
  pipe(() => open(path, mode), tryCatch(run, undefined, callProp("close")))();

const transfer = ({ ch, task: { from, to, upload } }) =>
  pipe(
    () => ({ kind: 1, fields: [encodeUint32(3)] }),
    ch.write,
    ch.packet,
    tap((r) => {
      assert.equal(r.type, 2);
      assert.equal(r.readUint32(), 3);
    }),
    () => requests(ch),
    switchCase(
      () => upload,
      pipe(
        (request) => ({
          path: from,
          mode: "r",
          run: pipe(
            (file) => ({
              request,
              path: to,
              flags: 26,
              run: pipe(
                (handle) => ({ request, local: file, handle, upload: true }),
                copyFile
              ),
            }),
            remote
          ),
        }),
        local
      ),
      pipe(
        (request) => ({
          request,
          path: from,
          flags: 1,
          run: pipe(
            (handle) => ({
              path: to,
              mode: "w",
              run: pipe(
                (local) => ({ request, local, handle, upload: false }),
                copyFile
              ),
            }),
            local
          ),
        }),
        remote
      )
    )
  )();
