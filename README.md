# @grucloud/ssh

Experimental ESM SSH client and loopback test server for Node.js and Bun.
Riocuru is the only peer dependency. All transport, encryption, file I/O and
agent communication use runtime APIs. No SSH executables are required.

## Installation

```sh
npm install @grucloud/ssh riocuru@0.11.0
```

## Examples

Obtain the server's Ed25519 SHA256 fingerprint from a trusted source before connecting.
Supply it as `hostFingerprint` or provide an asynchronous `verifyHost(fingerprint)`
that returns true only for a trusted key. The client rejects unknown keys before authentication.

### Upload a file with `putFile`

```js
import { client } from "@grucloud/ssh";
import { pipe, callProp, tryCatch } from "riocuru";

const upload = (options) => ({ from, to }) =>
  pipe(
    options,
    client,
    tryCatch(callProp("putFile", { from, to }), undefined, callProp("close"))
  );

const uploadToServer = upload({
  hostname: "files.example.org",
  port: 22,
  username: "deploy",
  hostFingerprint: process.env.SSH_HOST_FINGERPRINT,
  agent: process.env.SSH_AUTH_SOCK,
});

const { bytes } = await uploadToServer({ from: "./app", to: "/tmp/app" });
console.log(bytes);
```

### Run a command with `exec`

```js
import { client } from "@grucloud/ssh";
import { pipe, callProp, tryCatch } from "riocuru";

const execute = (options) => (command) =>
  pipe(
    options,
    client,
    tryCatch(callProp("exec", command), undefined, callProp("close"))
  );

const executeOnServer = execute({
  hostname: "files.example.org",
  port: 22,
  username: "deploy",
  hostFingerprint: process.env.SSH_HOST_FINGERPRINT,
  agent: process.env.SSH_AUTH_SOCK,
});

const { stdout } = await executeOnServer("uname -s");
console.log(stdout);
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

`await client(options)` opens one session for commands and SFTP transfers. Requests run in order.

- `exec(command)` returns `{ stdout, stderr, code }` and rejects on nonzero exit.
- `putFile({ from, to })` uploads and `getFile({ from, to })` downloads.
  Both overwrite the destination and return `{ bytes }`.
- `close()` releases the connection. Call it on both the client and server when
  not using explicit resource management.

Authentication supports an Ed25519 or RSA `identity` key pair, an `agent` socket path,
or a `password`. The optional `onChangePassword({ prompt })` callback returns the
new password. Other hooks are `onHandshake(context)`, `onBanner({ banner })`,
`onError({ error })`, and `onClose(context)`. Context includes hostname, username
and port. The socket inactivity timeout defaults to 30000 ms.

RSA user authentication uses `rsa-sha2-256` for both local and agent signatures. The server must still present an Ed25519 host key. For an RSA PEM file, pass Node key objects to the client.

```js
import { createPrivateKey, createPublicKey } from "node:crypto";
import { readFile } from "node:fs/promises";

const privateKey = createPrivateKey(await readFile("instance.pem"));
const identity = { privateKey, publicKey: createPublicKey(privateKey) };
```

## Scope

The supported subset is SSH-2 with curve25519-sha256, ssh-ed25519,
aes128-gcm@openssh.com and SFTP v3. There is no rekeying, interactive shell,
forwarding or known_hosts parser. Use short sessions. The implementation has been tested
against both the included JavaScript fixtures and Debian OpenSSH on Lima.
It has not been independently audited.

## Development

Run `npm ci`, then `npm run check` for the recommended eslint-plugin-riocuru
rules and Node tests. Run `npm run test:bun` with Bun on PATH.
`npm run format` uses Prettier 2.8.8.

### Debian integration tests

With a Lima instance named `debian` running, use `npm run test:lima` on Node
or `bun test ./integration/debian.test.js` on Bun. The default suites do not
require a VM.

The tests read Lima's generated SSH configuration and pinned Ed25519 host key
from `$LIMA_HOME/debian` (default `~/.lima/debian`). They import Lima's
unencrypted Ed25519 identity from `$LIMA_HOME/_config/user` in memory.
The JavaScript client connects directly to the loopback port.

The SSH test checks output, exit status and connection reuse after a failed
command. The SFTP test compares the uploaded and downloaded bytes and removes
its temporary files on both machines.
