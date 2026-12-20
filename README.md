# @grucloud/ssh

Experimental ESM SSH client and loopback test server for Node.js and Bun.
Riocuru is the only peer dependency. All transport, encryption, file I/O and
agent communication use runtime APIs. No SSH executables are required.

## Upload a file

Obtain the server's Ed25519 SHA256 fingerprint from a trusted source before connecting.
Supply it as `hostFingerprint` or provide an asynchronous `verifyHost(fingerprint)`
that returns true only for a trusted key. The client rejects unknown keys before authentication.

```js
import { clientSFTP } from "@grucloud/ssh";
import { pipe, callProp, tryCatch } from "riocuru";

const upload = ({ from, to, ...options }) =>
  pipe(
    options,
    clientSFTP,
    tryCatch(callProp("putFile", { from, to }), undefined, callProp("close"))
  );

await upload({
  hostname: "files.example.org",
  port: 22,
  username: "deploy",
  hostFingerprint: process.env.SSH_HOST_FINGERPRINT,
  agent: process.env.SSH_AUTH_SOCK,
  from: "./app",
  to: "/tmp/app",
});
```

## Run locally

```js
import { client } from "@grucloud/ssh";
import { testServer } from "@grucloud/ssh/test-server";

await using server = await testServer();
await using ssh = await client(server.options);
console.log(await ssh.exec("hello"));
```

The test server binds to 127.0.0.1 on a temporary port. It generates a host key
and password, echoes commands by default, and stores uploaded bytes in
`server.files`, a Map. Pass `exec: command => ({ stdout, stderr, code })` to
simulate responses. It never invokes a shell.

## API

Both client exports return the same Promise-based session. Requests run in order.

- `exec(command)` returns `{ stdout, stderr, code }` and rejects on nonzero exit.
- `putFile({ from, to })` uploads and `getFile({ from, to })` downloads.
  Both overwrite the destination and return `{ bytes }`.
- `close()` releases the connection. Call it on both the client and server when
  not using explicit resource management.

Authentication supports an Ed25519 `identity` key pair, an `agent` socket path,
or a `password`. The optional `onChangePassword({ prompt })` callback returns the
new password. Other hooks are `onHandshake(context)`, `onBanner({ banner })`,
`onError({ error })`, and `onClose(context)`. Context includes hostname, username
and port. The socket inactivity timeout defaults to 30000 ms.

## Scope

The supported subset is SSH-2 with curve25519-sha256, ssh-ed25519,
aes128-gcm@openssh.com and SFTP v3. There is no rekeying, interactive shell,
forwarding or known_hosts parser. Use short sessions. The implementation has
only been tested against the included JavaScript fixtures and has not been
independently audited.

## Development

Run `npm ci`, then `npm run check` for the recommended eslint-plugin-riocuru
rules and Node tests. Run `npm run test:bun` with Bun on PATH.
`npm run format` uses Prettier 2.8.8.
