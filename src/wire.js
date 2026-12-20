import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { once } from "node:events";
import {
  pipe,
  callProp,
  switchCase,
  lt,
  size,
  get,
  eq,
  identity,
  tap,
  when,
  or,
  noop,
  all,
  assign,
} from "riocuru";

export const concatBytes = (...parts) => Buffer.concat(parts);

export const encodeByte = (n) => Buffer.from([n]);

export const encodeUint32 = (n) =>
  pipe(4, Buffer.alloc, tap(callProp("writeUInt32BE", n)));

const prependByteLength = (bytes) =>
  concatBytes(encodeUint32(bytes.length), bytes);

export const encodeSshString = pipe(Buffer.from, prependByteLength);

export const readSshText = pipe(
  callProp("readSshString"),
  callProp("toString")
);

const readPacketBytes = (data, cursor) => (length) =>
  pipe(
    cursor,
    get("offset"),
    tap((start) => {
      assert(Number.isSafeInteger(length));
      assert(length >= 0);
      assert(start + length <= data.length, "Truncated message");
      cursor.offset += length;
    }),
    (start) => data.subarray(start, cursor.offset)
  );

const packetReader = (data, cursor, readBytes) => ({
  data,
  readBytes,
  consumedBytes: () => data.subarray(0, cursor.offset),
  readByte: () => pipe(1, readBytes, callProp("readUInt8")),
  readUint32: () => pipe(4, readBytes, callProp("readUInt32BE")),
  readSshString: () => pipe(4, readBytes, callProp("readUInt32BE"), readBytes),
});

export const createSshReader = (data) =>
  pipe({ offset: 0 }, (cursor) =>
    packetReader(data, cursor, readPacketBytes(data, cursor))
  );

export const message = pipe(
  createSshReader,
  tap((r) => {
    r.type = r.readByte();
  })
);

export const fail = (message) => Promise.reject(new Error(message));

// The TCP stream and SFTP channel both deliver arbitrarily fragmented frames.
const consume = (state, n) =>
  pipe(
    tap((buffer) => {
      state.buffer = buffer.subarray(n);
    }),
    callProp("subarray", 0, n)
  );

const refill = (state, n) =>
  pipe(
    state.next,
    switchCase(
      eq(identity, null),
      null,
      pipe(
        tap((chunk) => {
          state.buffer = concatBytes(state.buffer, chunk);
        }),
        () => readBytes(state, n)
      )
    )
  );

const readBytes = (state, n) =>
  pipe(
    n,
    tap((count) => assert(count <= state.limit, "Frame too large")),
    () => state.buffer,
    switchCase(lt(size, n), refill(state, n), consume(state, n))
  );

export const buffered = (next, limit) =>
  pipe(
    { next, limit },
    assign({ buffer: () => Buffer.alloc(0) }),
    (state) => (n) => readBytes(state, n)
  );

const chunks = (iterator) =>
  pipe(
    () => iterator.next(),
    switchCase(get("done"), () => fail("Connection closed"), get("value"))
  );

export const stream = (socket) =>
  buffered(chunks(socket[Symbol.asyncIterator]()), 35000);

const cipher = (create, { key, iv }, header) =>
  pipe(
    "aes-128-gcm",
    (name) => create(name, key, iv),
    tap((ctx) => {
      iv.writeBigUInt64BE(BigInt.asUintN(64, iv.readBigUInt64BE(4) + 1n), 4);
      ctx.setAAD(header);
    })
  );

const encrypt = (data, header) =>
  pipe(
    (k) => cipher(createCipheriv, k, header),
    (ctx) =>
      concatBytes(header, ctx.update(data), ctx.final(), ctx.getAuthTag())
  );

const frame = (data, tx) =>
  pipe(data, size, encodeUint32, (header) =>
    pipe(
      tx,
      switchCase(Boolean, encrypt(data, header), () =>
        concatBytes(header, data)
      )
    )
  );

const padding = (length, block) =>
  4 + ((block - ((length + 5) % block)) % block);

const encode = (payload, tx) =>
  pipe(
    payload,
    size,
    switchCase(
      () => Boolean(tx),
      (n) => padding(n, 16),
      (n) => padding(n + 4, 8)
    ),
    (pad) => concatBytes(encodeByte(pad), payload, randomBytes(pad)),
    (data) => frame(data, tx)
  );

const decode = pipe(
  tap((data) => {
    assert(data[0] >= 4);
    assert(data[0] + 1 < data.length, "Invalid padding");
  }),
  (data) => data.subarray(1, data.length - data[0]),
  message
);

const send =
  ({ socket, keys }) =>
  (...parts) =>
    pipe(
      parts,
      Buffer.concat,
      (payload) => encode(payload, keys.tx),
      (frame) => socket.write(frame),
      switchCase(Boolean, noop, () => once(socket, "drain"))
    );

const decrypt =
  ({ keys, read }, header) =>
  (data) =>
    pipe(16, read, (tag) =>
      pipe(
        keys,
        get("rx"),
        (rx) => cipher(createDecipheriv, rx, header),
        tap(callProp("setAuthTag", tag)),
        (ctx) => concatBytes(ctx.update(data), ctx.final())
      )
    );

const unpack = (state) => (header) =>
  pipe(
    header,
    callProp("readUInt32BE"),
    state.read,
    when(() => Boolean(state.keys.rx), decrypt(state, header))
  );

const skipDisconnectReasonCode = callProp("readUint32");

const disconnect = pipe(tap(skipDisconnectReasonCode), readSshText, fail);

const receive = (state) =>
  pipe(
    4,
    state.read,
    unpack(state),
    decode,
    switchCase(
      eq(get("type"), 1),
      disconnect,
      or(eq(get("type"), 2), eq(get("type"), 4)),
      () => receive(state),
      identity
    )
  );

const expect = (state) => (type) =>
  pipe(
    state,
    receive,
    tap((r) => assert.equal(r.type, type, "Unexpected SSH message " + r.type))
  );

const line = (read, prefix) =>
  pipe(
    prefix,
    tap((value) => assert(value.length < 255)),
    () => 1,
    read,
    callProp("toString", "ascii"),
    switchCase(
      eq(identity, "\n"),
      () => prefix.trimEnd(),
      (c) => line(read, prefix + c)
    )
  );

const version = (read, n) =>
  pipe(
    n,
    tap((count) => assert(count < 20)),
    () => line(read, ""),
    switchCase(callProp("startsWith", "SSH-2.0-"), encodeSshString, () =>
      version(read, n + 1)
    )
  );

const identify =
  ({ socket, read }) =>
  () =>
    pipe(
      "SSH-2.0-grucloud",
      tap((local) => socket.write(local + "\r\n")),
      (local) =>
        pipe(
          0,
          (n) => version(read, n),
          (remote) => [encodeSshString(local), remote]
        )
    );

const activate =
  ({ keys }) =>
  (tx, rx) => {
    keys.tx = tx;
    keys.rx = rx;
  };

export const transport = pipe(
  (socket) => ({ socket, read: stream(socket), keys: {} }),
  all({
    identify,
    send,
    receive: (state) => () => receive(state),
    expect,
    activate,
  })
);
