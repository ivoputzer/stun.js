# stun.js
[![ci](https://img.shields.io/github/actions/workflow/status/ivoputzer/stun.js/ci.yml?style=flat-square&label=ci)](https://github.com/ivoputzer/stun.js/actions/workflows/ci.yml)
[![cd](https://img.shields.io/github/actions/workflow/status/ivoputzer/stun.js/cd.yml?style=flat-square&label=cd)](https://github.com/ivoputzer/stun.js/actions/workflows/cd.yml)
[![dependencies](https://img.shields.io/badge/dependencies-1%20(%40dgram%2Fstun)-blue.svg?style=flat-square&colorB=44CC11)](package.json)
[![linter](https://img.shields.io/badge/style-neostandard-brightgreen.svg?style=flat-square)](https://github.com/neostandard/neostandard)
[![coverage](https://img.shields.io/coverallsCoverage/github/ivoputzer/stun.js?branch=main&style=flat-square)](https://coveralls.io/github/ivoputzer/stun.js?branch=main)
[![node](https://img.shields.io/badge/node-24%2B-blue.svg?style=flat-square)](https://nodejs.org/docs/latest-v24.x/api)
[![version](https://img.shields.io/npm/v/stun.js.svg?style=flat-square&colorB=007EC6)](https://www.npmjs.com/package/stun.js)
[![license](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square&colorB=007EC6)](https://spdx.org/licenses/MIT)

Batteries-included ES2026 **RFC 8489 STUN** client, **RFC 5780**-style NAT behavior prober, embeddable STUN `Binding` server, and CLI for Node.js (`>=24`), built directly on [`@dgram/stun`](https://github.com/codin-gg/dgram/tree/main/packages/stun).

```sh
npm install stun.js
```

Zero third-party runtime dependencies—built exclusively on `@dgram/stun` plus Node.js built-ins (`node:dgram`, `node:net`, `node:tls`, `node:dns/promises`, `node:crypto`, `node:util`), with native ES2026 explicit resource management (`await using` / `[Symbol.asyncDispose]`) and strict `#private` class encapsulation.

> **Architecture Note:** `stun.js` re-exports every sans-I/O wire primitive from [`@dgram/stun`](https://github.com/codin-gg/dgram/tree/main/packages/stun) (`encodeStun`, `decodeStun`, `isStunPacket`, `encodeXorMappedAddress`, `decodeXorMappedAddress`, `IceLiteAgent`, etc.) and layers transport, RTO retransmission, TCP/TLS framing, NAT probing, an embeddable server, and a CLI on top. If you only need the pure sans-I/O wire codec without socket I/O, depend on `@dgram/stun` directly.

## Quick Start

### 1. Discover your public IP & port

```js
import { resolveStun } from 'stun.js'

const res = await resolveStun('stun:stun.codin.gg:3478')
console.log(res.address, res.port, `${res.rttMs}ms`)
// 203.0.113.42 54321 12.4ms
```

### 2. Shared UDP socket (hole-punching safe)

Pass an already-bound `dgram.Socket` to discover the public mapping of your live P2P/WebRTC socket without closing it or interfering with non-STUN packets:

```js
import dgram from 'node:dgram'
import { resolveStun } from 'stun.js'

const socket = dgram.createSocket('udp4')
socket.bind(0)

const { address, port } = await resolveStun('stun.codin.gg:3478', { socket })
console.log(`Socket bound on :${socket.address().port} -> mapped ${address}:${port}`)
```

### 3. Multi-server symmetric NAT check

Query two or more STUN servers concurrently from the **same local UDP socket** to detect symmetric NAT behavior:

```js
import { resolveAllStun } from 'stun.js'

const probe = await resolveAllStun([
  'stun:stun.codin.gg:3478',
  'stun:stun.cloudflare.com:3478'
])

console.log(probe.mapped)       // { address: '203.0.113.42', port: 54321, family: 'IPv4' }
console.log(probe.symmetricNat) // false (endpoint-independent mapping)
```

### 4. Embeddable STUN `Binding` Server

```js
import { createStunServer, resolveStun } from 'stun.js'

await using server = createStunServer({
  tcp: true,
  software: 'stun.js'
})

const { port } = await server.listen(0, '127.0.0.1')
const res = await resolveStun(`stun:127.0.0.1:${port}`)
console.log(res.address, res.port, server.stats)
```

### 5. CLI

```sh
# Probe your public IP:port (defaults to stun.codin.gg:3478)
npx stun.js

# JSON output + symmetric NAT check across two servers
npx stun.js --json stun.codin.gg:3478 stun.cloudflare.com:3478

# Query over TCP or IPv6
npx stun.js --tcp stun:stun.codin.gg:3478
npx stun.js --ipv6 stun:stun.codin.gg:3478

# Run a lightweight standalone STUN server
npx stun.js --serve --port 3478 --host 0.0.0.0
```

## Public API

- `parseStunUrl(input)` — Parses `stun:`, `stuns:`, `host:port`, `host`, bracketed IPv6 `[::1]:3478`, `?transport=udp|tcp`, or `{ host, port, transport }` into `{ scheme, host, port, transport, ipv6 }`.
- `resolveStun(server?, options?)` — RFC 8489 retransmitting UDP (`500 -> 1000 -> 2000ms` exponential backoff) and framed TCP/TLS STUN `Binding Request` client with `AbortSignal`, shared `dgram.Socket` demux safety, and RTT measurement.
- `resolveAllStun(servers, options?)` — Concurrent multi-server probe on a single shared UDP socket with `symmetricNat` detection.
- `createStunServer(options?)` / `new StunServer(options?)` — Embeddable UDP (and optional TCP) RFC 8489 `Binding` responder with `listen()`, `address()`, `stats`, `close()`, and `[Symbol.asyncDispose]()`.
- **All `@dgram/stun` exports** — Full re-export of wire codec, CRC-32 fingerprint, `XOR-MAPPED-ADDRESS`, and `IceLiteAgent`.

## Scripts

```sh
npm run lint   # neostandard / ESLint check
npm test       # Loopback unit, client/server, TCP framing, NAT probe, and CLI tests
npm run lcov   # Node.js test runner with coverage gates and lcov.info output
```

## License

MIT © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
