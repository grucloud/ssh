import { connect } from "node:net";
import { once } from "node:events";
import { userInfo } from "node:os";
import {
  pipe,
  tryCatch,
  tap,
  get,
  noop,
  callProp,
  assign,
  all,
  identity,
} from "riocuru";
import { transport } from "./wire.js";
import { handshake } from "./kex.js";
import { authenticate } from "./auth.js";
import { runChannel } from "./channel.js";

// Keep one reader per connection. A failed operation must not poison the queue.
const schedule =
  ({ wire, report }, queue = { tail: Promise.resolve() }) =>
  (...args) =>
    pipe(
      queue,
      (state) => ({
        task: pipe(
          state,
          get("tail"),
          tryCatch(() => runChannel(wire, ...args), report),
        ),
      }),
      tap(({ task }) => {
        queue.tail = tryCatch(() => task, noop)();
      }),
      get("task"),
    );
const transfer =
  (run, upload) =>
  ({ from, to }) =>
    run("subsystem", "sftp", { from, to, upload });
const session = pipe(assign({ schedule }), ({ schedule, close }) => ({
  exec: (command) => schedule("exec", command),
  putFile: transfer(schedule, true),
  getFile: transfer(schedule, false),
  close,
  [Symbol.asyncDispose]: close,
}));
const report = ({ onError }, context) =>
  pipe(
    tap((error) => onError?.({ ...context, error })),
    (error) => Promise.reject(error),
  );
const closer = pipe(
  (socket) => ({
    socket,
    closed: new Promise((resolve) => socket.once("close", resolve)),
  }),
  ({ socket, closed }) =>
    () =>
      pipe(socket, callProp("destroy"), () => closed),
);
const start =
  ({ context, options, report }) =>
  (socket) =>
    pipe(
      socket,
      tap((s) => {
        s.setNoDelay();
        s.setTimeout(options.timeout ?? 30000, () =>
          s.destroy(new Error("SSH timeout")),
        );
        s.on("error", noop);
        s.once("close", () => options.onClose?.(context));
      }),
      all({ wire: transport, close: closer }),
      ({ wire, close }) =>
        tryCatch(
          pipe(
            () => once(socket, "connect"),
            () =>
              handshake(wire, {
                hostFingerprint: options.hostFingerprint,
                verifyHost: options.verifyHost,
              }),
            tap(() => options.onHandshake?.(context)),
            (id) => authenticate(wire, id, { ...options, ...context }),
            () => ({ wire, close, report }),
            session,
          ),
          pipe(tap(close), report),
        )(),
    );
const open = (state) =>
  pipe(
    Promise.resolve(),
    tryCatch(
      () => connect({ host: state.context.hostname, port: state.context.port }),
      state.report,
    ),
    start(state),
  );
export const client = pipe(
  all({
    options: identity,
    context: ({ hostname, port = 22, username = userInfo().username }) => ({
      hostname,
      port: Number(port),
      username,
    }),
  }),
  assign({ report: ({ options, context }) => report(options, context) }),
  open,
);
export const clientSFTP = client;
