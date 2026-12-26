import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import dgram from 'node:dgram'
import net from 'node:net'
import {
  IceLiteAgent,
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  STUN_HEADER_LENGTH,
  createStunServer,
  decodeStun,
  encodeStun,
  isStunPacket,
  resolveAllStun,
  resolveStun
} from '../index.js'

function bindUdp (type = 'udp4', host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket(type)
    sock.once('error', reject)
    sock.bind(0, host, () => resolve(sock))
  })
}

function closeUdp (sock) {
  return new Promise((resolve) => sock.close(() => resolve()))
}

describe('stun.js re-exports', () => {
  it('re-exports @dgram/stun wire primitives', () => {
    assert.equal(typeof isStunPacket, 'function')
    assert.equal(typeof encodeStun, 'function')
    assert.equal(typeof decodeStun, 'function')
    assert.equal(typeof IceLiteAgent, 'function')
  })
})

describe('StunServer & resolveStun (UDP)', () => {
  it('resolves IPv4 loopback Binding Request and tracks server stats', async () => {
    await using server = createStunServer({ software: 'stun.js-test' })
    assert.equal(server.address(), null)

    const addr = await server.listen(0, '127.0.0.1')
    assert.equal(addr.address, '127.0.0.1')
    assert.ok(addr.port > 0)
    assert.equal(addr.tcpPort, null)

    await assert.rejects(() => server.listen(0, '127.0.0.1'), /already listening/)

    const res = await resolveStun(`stun:127.0.0.1:${addr.port}`, {
      software: 'stun-client-test'
    })

    assert.equal(res.address, '127.0.0.1')
    assert.equal(res.port, res.local.port)
    assert.equal(res.family, 'IPv4')
    assert.ok(res.rttMs >= 0)
    assert.equal(res.server.host, '127.0.0.1')
    assert.equal(res.server.address, '127.0.0.1')
    assert.equal(res.server.port, addr.port)
    assert.equal(res.server.transport, 'udp')

    assert.deepEqual(server.stats, { requests: 1, responses: 1, dropped: 0 })
  })

  it('resolves IPv6 loopback Binding Request', async () => {
    await using server = createStunServer({ family: 6 })
    const addr = await server.listen(0, '::1')

    const res = await resolveStun(`stun:[::1]:${addr.port}`)
    assert.equal(res.family, 'IPv6')
    assert.equal(res.port, res.local.port)
    assert.equal(res.server.address, '::1')
  })

  it('drops malformed, non-Binding-Request, bad-fingerprint, and bad-integrity packets silently', async () => {
    const key = 'secret-stun-key'
    await using server = createStunServer({
      integrityKey: (msg) => (msg.attributes.username === 'alice' ? key : null)
    })
    const addr = await server.listen(0, '127.0.0.1')
    const sock = await bindUdp('udp4', '127.0.0.1')

    try {
      // 1. Non-STUN garbage
      sock.send(Buffer.from('not-a-stun-packet'), addr.port, '127.0.0.1')

      // 2. Valid STUN Binding Response (not a Request)
      const respPkt = encodeStun({
        type: STUN_BINDING_RESPONSE,
        attributes: { xorMappedAddress: { address: '127.0.0.1', port: 1234, family: 'IPv4' } }
      })
      sock.send(respPkt, addr.port, '127.0.0.1')

      // 3. Corrupted CRC-32 fingerprint
      const badFp = encodeStun({ type: STUN_BINDING_REQUEST, fingerprint: true })
      badFp[badFp.byteLength - 1] ^= 0xff
      sock.send(badFp, addr.port, '127.0.0.1')

      // 4. Invalid MESSAGE-INTEGRITY
      const badMi = encodeStun({
        type: STUN_BINDING_REQUEST,
        attributes: { username: 'alice' },
        integrityKey: 'wrong-key',
        fingerprint: true
      })
      sock.send(badMi, addr.port, '127.0.0.1')

      // 5. Valid MESSAGE-INTEGRITY request
      const validTx = crypto.getRandomValues(new Uint8Array(12))
      const validMi = encodeStun({
        type: STUN_BINDING_REQUEST,
        transactionId: validTx,
        attributes: { username: 'alice' },
        integrityKey: key,
        fingerprint: true
      })

      const replyPromise = new Promise((resolve) => {
        sock.once('message', (msg) => resolve(decodeStun(msg, { integrityKey: key })))
      })
      sock.send(validMi, addr.port, '127.0.0.1')
      const reply = await replyPromise

      assert.equal(reply.type, STUN_BINDING_RESPONSE)
      assert.equal(reply.integrityValid, true)
      assert.equal(reply.fingerprintValid, true)
      assert.equal(server.stats.requests, 1)
      assert.equal(server.stats.responses, 1)
      assert.equal(server.stats.dropped, 4)
    } finally {
      await closeUdp(sock)
    }
  })

  it('safely demultiplexes on a caller-owned shared dgram.Socket', async () => {
    await using server = createStunServer()
    const addr = await server.listen(0, '127.0.0.1')

    const sharedSocket = await bindUdp('udp4', '127.0.0.1')
    const noiseSender = await bindUdp('udp4', '127.0.0.1')
    const appMessages = []

    const appListener = (msg) => {
      if (!isStunPacket(msg)) appMessages.push(msg.toString())
    }
    sharedSocket.on('message', appListener)

    try {
      const localPort = sharedSocket.address().port
      // Inject non-STUN chatter, wrong-tx STUN response, and bad-fingerprint STUN response
      const probePromise = resolveStun(`127.0.0.1:${addr.port}`, {
        socket: sharedSocket,
        rto: 40
      })

      noiseSender.send(Buffer.from('hello-webrtc-chatter'), localPort, '127.0.0.1')
      const wrongTxReply = encodeStun({
        type: STUN_BINDING_RESPONSE,
        transactionId: crypto.getRandomValues(new Uint8Array(12)),
        attributes: { xorMappedAddress: { address: '1.2.3.4', port: 9999, family: 'IPv4' } }
      })
      noiseSender.send(wrongTxReply, localPort, '127.0.0.1')

      const res = await probePromise
      assert.equal(res.address, '127.0.0.1')
      assert.equal(res.port, localPort)
      assert.equal(res.local.port, localPort)

      // Socket must remain open and have only the caller's listener
      assert.equal(sharedSocket.listenerCount('message'), 1)
      assert.ok(appMessages.includes('hello-webrtc-chatter'))
    } finally {
      await closeUdp(sharedSocket)
      await closeUdp(noiseSender)
    }
  })

  it('recovers from packet loss via RFC 8489 exponential RTO retransmission', async () => {
    await using server = createStunServer()
    const serverAddr = await server.listen(0, '127.0.0.1')

    // Deterministic proxy that drops the first 2 packets, then forwards the 3rd
    const proxy = await bindUdp('udp4', '127.0.0.1')
    let seen = 0
    let clientRinfo = null

    proxy.on('message', (msg, rinfo) => {
      if (rinfo.port === serverAddr.port) {
        if (clientRinfo) proxy.send(msg, clientRinfo.port, clientRinfo.address)
        return
      }
      seen += 1
      clientRinfo = rinfo
      if (seen >= 3) {
        proxy.send(msg, serverAddr.port, '127.0.0.1')
      }
    })

    try {
      const res = await resolveStun(`127.0.0.1:${proxy.address().port}`, {
        rto: 15,
        maxRetries: 4,
        timeout: 1500
      })
      assert.equal(seen, 3)
      assert.equal(res.address, '127.0.0.1')
      assert.equal(res.port, proxy.address().port)
    } finally {
      await closeUdp(proxy)
    }
  })

  it('handles timeouts, AbortSignal cancellation, and Binding Error Responses', async () => {
    const blackhole = await bindUdp('udp4', '127.0.0.1')
    const port = blackhole.address().port

    try {
      // 1. Timeout
      await assert.rejects(
        () => resolveStun(`127.0.0.1:${port}`, { rto: 15, maxRetries: 1, timeout: 60 }),
        (err) => err.code === 'ETIMEDOUT'
      )

      // 2. Pre-aborted signal
      const preAborted = new AbortController()
      preAborted.abort()
      await assert.rejects(
        () => resolveStun(`127.0.0.1:${port}`, { signal: preAborted.signal }),
        (err) => err.name === 'AbortError'
      )

      // 3. Mid-flight abort
      const ac = new AbortController()
      setTimeout(() => ac.abort(new Error('custom abort')), 20)
      await assert.rejects(
        () => resolveStun(`127.0.0.1:${port}`, { rto: 50, timeout: 1000, signal: ac.signal }),
        /custom abort/
      )

      // 4. Error response from server
      const errorServer = await bindUdp('udp4', '127.0.0.1')
      errorServer.on('message', (msg, rinfo) => {
        const req = decodeStun(msg)
        const reply = encodeStun({
          type: STUN_BINDING_ERROR_RESPONSE,
          transactionId: req.transactionId,
          attributes: { errorCode: { code: 401, reason: 'Unauthorized' } }
        })
        errorServer.send(reply, rinfo.port, rinfo.address)
      })
      try {
        await assert.rejects(
          () => resolveStun(`127.0.0.1:${errorServer.address().port}`),
          (err) => err.code === 401 && /Unauthorized/.test(err.message)
        )
      } finally {
        await closeUdp(errorServer)
      }

      // 5. Missing XOR-MAPPED-ADDRESS in Binding Response
      const emptyServer = await bindUdp('udp4', '127.0.0.1')
      emptyServer.on('message', (msg, rinfo) => {
        const req = decodeStun(msg)
        const reply = encodeStun({
          type: STUN_BINDING_RESPONSE,
          transactionId: req.transactionId,
          attributes: {}
        })
        emptyServer.send(reply, rinfo.port, rinfo.address)
      })
      try {
        await assert.rejects(
          () => resolveStun(`127.0.0.1:${emptyServer.address().port}`),
          /missing XOR-MAPPED-ADDRESS/
        )
      } finally {
        await closeUdp(emptyServer)
      }

      // 6. Family mismatch & invalid transport
      await assert.rejects(() => resolveStun('127.0.0.1:3478', { family: 6 }), TypeError)
      await assert.rejects(() => resolveStun('[::1]:3478', { family: 4 }), TypeError)
      await assert.rejects(() => resolveStun('127.0.0.1:3478', { transport: 'quic' }), TypeError)

      // 7. DNS lookup via localhost
      await using localSrv = createStunServer()
      const localAddr = await localSrv.listen(0, '127.0.0.1')
      const localRes = await resolveStun(`localhost:${localAddr.port}`, { family: 4 })
      assert.equal(localRes.address, '127.0.0.1')
      assert.equal(localRes.server.host, 'localhost')
    } finally {
      await closeUdp(blackhole)
    }
  })

  it('handles server listen errors cleanly', async () => {
    await using srv1 = createStunServer({ tcp: true })
    const addr = await srv1.listen(0, '127.0.0.1')

    // Binding another server to the exact same UDP+TCP port fails cleanly
    await using srv2 = createStunServer({ tcp: true })
    await assert.rejects(() => srv2.listen(addr.port, '127.0.0.1'))
    assert.equal(srv2.address(), null)
    // Idempotent close on unstarted server
    await srv2.close()

    // Occupy only TCP on an ephemeral port so UDP binds then TCP listen fails cleanly
    const occupiedTcp = net.createServer()
    await new Promise((resolve) => occupiedTcp.listen(0, '127.0.0.1', resolve))
    try {
      await using srv3 = createStunServer({ tcp: true })
      await assert.rejects(() => srv3.listen(occupiedTcp.address().port, '127.0.0.1'))
      assert.equal(srv3.address(), null)
    } finally {
      await new Promise((resolve) => occupiedTcp.close(resolve))
    }
  })
})

describe('StunServer & resolveStun (TCP framing)', () => {
  it('resolves STUN Binding Request over TCP', async () => {
    await using server = createStunServer({ tcp: true, software: 'stun-tcp' })
    const addr = await server.listen(0, '127.0.0.1')
    assert.equal(addr.tcpPort, addr.port)

    const res = await resolveStun(`stun:127.0.0.1:${addr.tcpPort}?transport=tcp`)
    assert.equal(res.address, '127.0.0.1')
    assert.equal(res.port, res.local.port)
    assert.equal(res.server.transport, 'tcp')
    assert.equal(server.stats.responses, 1)
  })

  it('reassembles byte-by-byte chunk-split TCP frames', async () => {
    const rawServer = net.createServer((socket) => {
      socket.on('data', (chunk) => {
        const req = decodeStun(chunk)
        if (!req) return
        const reply = encodeStun({
          type: STUN_BINDING_RESPONSE,
          transactionId: req.transactionId,
          attributes: {
            xorMappedAddress: { address: '127.0.0.1', port: socket.remotePort, family: 'IPv4' }
          }
        })
        // Drip 1 byte per tick
        let i = 0
        const drip = () => {
          if (i < reply.byteLength) {
            socket.write(reply.subarray(i, i + 1))
            i += 1
            setTimeout(drip, 1)
          }
        }
        drip()
      })
    })

    await new Promise((resolve) => rawServer.listen(0, '127.0.0.1', resolve))
    try {
      const { port } = rawServer.address()
      const res = await resolveStun(`127.0.0.1:${port}`, { transport: 'tcp', timeout: 2000 })
      assert.equal(res.address, '127.0.0.1')
      assert.equal(res.port, res.local.port)
    } finally {
      await new Promise((resolve) => rawServer.close(resolve))
    }
  })

  it('rejects oversized, malformed, and prematurely closed TCP frames', async () => {
    // 1. Oversized frame (> 4096 bytes)
    const oversizedServer = net.createServer((socket) => {
      socket.once('data', () => {
        const header = Buffer.alloc(STUN_HEADER_LENGTH)
        header.writeUInt16BE(STUN_BINDING_RESPONSE, 0)
        header.writeUInt16BE(5000, 2)
        socket.write(header)
      })
    })
    await new Promise((resolve) => oversizedServer.listen(0, '127.0.0.1', resolve))

    // 2. Invalid header bits
    const badHeaderServer = net.createServer((socket) => {
      socket.once('data', () => {
        const buf = Buffer.alloc(20, 0xff)
        socket.write(buf)
      })
    })
    await new Promise((resolve) => badHeaderServer.listen(0, '127.0.0.1', resolve))

    // 3. Premature EOF
    const eofServer = net.createServer((socket) => {
      socket.once('data', () => socket.end())
    })
    await new Promise((resolve) => eofServer.listen(0, '127.0.0.1', resolve))

    // 4. Server-side oversized / invalid TCP frame protection
    await using stunServer = createStunServer({ tcp: true })
    const stunAddr = await stunServer.listen(0, '127.0.0.1')

    try {
      await assert.rejects(
        () => resolveStun(`127.0.0.1:${oversizedServer.address().port}`, { transport: 'tcp' }),
        RangeError
      )
      await assert.rejects(
        () => resolveStun(`127.0.0.1:${badHeaderServer.address().port}`, { transport: 'tcp' }),
        /Invalid STUN TCP frame header/
      )
      await assert.rejects(
        () => resolveStun(`127.0.0.1:${eofServer.address().port}`, { transport: 'tcp' }),
        /closed before a complete response/
      )

      // Send garbage > 4096 bytes to StunServer TCP port and verify it drops cleanly
      const client = net.connect(stunAddr.tcpPort, '127.0.0.1')
      await new Promise((resolve) => client.once('connect', resolve))
      const closed = new Promise((resolve) => client.once('close', resolve))
      client.write(Buffer.alloc(5000, 0xaa))
      await closed

      // Send invalid header bits to StunServer TCP port
      const client2 = net.connect(stunAddr.tcpPort, '127.0.0.1')
      await new Promise((resolve) => client2.once('connect', resolve))
      const closed2 = new Promise((resolve) => client2.once('close', resolve))
      client2.write(Buffer.alloc(20, 0xff))
      await closed2

      // Send oversized header length to StunServer TCP port
      const client3 = net.connect(stunAddr.tcpPort, '127.0.0.1')
      await new Promise((resolve) => client3.once('connect', resolve))
      const closed3 = new Promise((resolve) => client3.once('close', resolve))
      const badLen = Buffer.alloc(20)
      badLen.writeUInt16BE(STUN_BINDING_REQUEST, 0)
      badLen.writeUInt16BE(5000, 2)
      client3.write(badLen)
      await closed3

      assert.ok(stunServer.stats.dropped >= 3)

      // TCP timeout & AbortSignal cancellation
      const silentTcp = net.createServer((socket) => socket.resume())
      await new Promise((resolve) => silentTcp.listen(0, '127.0.0.1', resolve))
      try {
        await assert.rejects(
          () => resolveStun(`127.0.0.1:${silentTcp.address().port}`, { transport: 'tcp', timeout: 40 }),
          (err) => err.code === 'ETIMEDOUT'
        )
        const ac = new AbortController()
        setTimeout(() => ac.abort(), 15)
        await assert.rejects(
          () => resolveStun(`127.0.0.1:${silentTcp.address().port}`, { transport: 'tcp', timeout: 1000, signal: ac.signal }),
          (err) => err.name === 'AbortError'
        )
      } finally {
        await new Promise((resolve) => silentTcp.close(resolve))
      }

      // TCP error response & mismatched tx & oversized raw chunk
      const errTcp = net.createServer((socket) => {
        socket.once('data', (chunk) => {
          const req = decodeStun(chunk)
          const reply = encodeStun({
            type: STUN_BINDING_ERROR_RESPONSE,
            transactionId: req.transactionId,
            attributes: { errorCode: { code: 500, reason: 'Server Error' } }
          })
          socket.end(reply)
        })
      })
      const badTxTcp = net.createServer((socket) => {
        socket.once('data', () => {
          const reply = encodeStun({
            type: STUN_BINDING_RESPONSE,
            transactionId: crypto.getRandomValues(new Uint8Array(12)),
            attributes: { xorMappedAddress: { address: '127.0.0.1', port: 1234, family: 'IPv4' } }
          })
          socket.end(reply)
        })
      })
      const hugeChunkTcp = net.createServer((socket) => {
        socket.once('data', () => {
          socket.end(Buffer.alloc(5000, 0x01))
        })
      })
      await Promise.all([
        new Promise((resolve) => errTcp.listen(0, '127.0.0.1', resolve)),
        new Promise((resolve) => badTxTcp.listen(0, '127.0.0.1', resolve)),
        new Promise((resolve) => hugeChunkTcp.listen(0, '127.0.0.1', resolve))
      ])
      try {
        await assert.rejects(
          () => resolveStun(`127.0.0.1:${errTcp.address().port}`, { transport: 'tcp' }),
          (err) => err.code === 500
        )
        await assert.rejects(
          () => resolveStun(`127.0.0.1:${badTxTcp.address().port}`, { transport: 'tcp' }),
          /Invalid or mismatched STUN TCP response/
        )
        await assert.rejects(
          () => resolveStun(`127.0.0.1:${hugeChunkTcp.address().port}`, { transport: 'tcp' }),
          RangeError
        )
      } finally {
        await Promise.all([
          new Promise((resolve) => errTcp.close(resolve)),
          new Promise((resolve) => badTxTcp.close(resolve)),
          new Promise((resolve) => hugeChunkTcp.close(resolve))
        ])
      }

      // TLS connection failure path (stuns: against closed/plain TCP)
      await assert.rejects(
        () => resolveStun(`stuns:127.0.0.1:${stunAddr.tcpPort}`, { timeout: 100 })
      )
    } finally {
      await new Promise((resolve) => oversizedServer.close(resolve))
      await new Promise((resolve) => badHeaderServer.close(resolve))
      await new Promise((resolve) => eofServer.close(resolve))
    }
  })
})

describe('resolveAllStun (NAT behavior probing)', () => {
  it('detects endpoint-independent mapping (symmetricNat: false) across two local servers', async () => {
    await using serverA = createStunServer()
    await using serverB = createStunServer()
    const addrA = await serverA.listen(0, '127.0.0.1')
    const addrB = await serverB.listen(0, '127.0.0.1')

    const summary = await resolveAllStun([
      `stun:127.0.0.1:${addrA.port}`,
      `stun:127.0.0.1:${addrB.port}`
    ])

    assert.equal(summary.symmetricNat, false)
    assert.equal(summary.results.length, 2)
    assert.equal(summary.errors.length, 0)
    assert.equal(summary.mapped.address, '127.0.0.1')
    assert.equal(summary.mapped.port, summary.local.port)
    assert.equal(summary.results[0].port, summary.results[1].port)
  })

  it('detects symmetric NAT (symmetricNat: true) when mapped ports differ', async () => {
    await using serverA = createStunServer()
    await using serverB = createStunServer({
      mapAddress: (rinfo) => ({
        address: rinfo.address,
        port: rinfo.port + 100,
        family: rinfo.family
      })
    })
    const addrA = await serverA.listen(0, '127.0.0.1')
    const addrB = await serverB.listen(0, '127.0.0.1')

    const summary = await resolveAllStun([
      `stun:127.0.0.1:${addrA.port}`,
      `stun:127.0.0.1:${addrB.port}`
    ])

    assert.equal(summary.symmetricNat, true)
    assert.equal(summary.results.length, 2)
    assert.notEqual(summary.results[0].port, summary.results[1].port)
  })

  it('records partial failures without losing fulfilled endpoints', async () => {
    await using serverA = createStunServer()
    const addrA = await serverA.listen(0, '127.0.0.1')
    const blackhole = await bindUdp('udp4', '127.0.0.1')

    try {
      const summary = await resolveAllStun(
        [`127.0.0.1:${addrA.port}`, `127.0.0.1:${blackhole.address().port}`],
        { rto: 15, maxRetries: 1, timeout: 60 }
      )
      assert.equal(summary.results.length, 1)
      assert.equal(summary.errors.length, 1)
      assert.equal(summary.symmetricNat, false)
      assert.equal(summary.mapped.address, '127.0.0.1')
    } finally {
      await closeUdp(blackhole)
    }
  })

  it('supports caller-supplied socket and TCP targets in resolveAllStun', async () => {
    await using server = createStunServer({ tcp: true })
    const addr = await server.listen(0, '127.0.0.1')
    const sock = await bindUdp('udp4', '127.0.0.1')

    try {
      const summary = await resolveAllStun([`127.0.0.1:${addr.port}`], { socket: sock })
      assert.equal(summary.results.length, 1)
      assert.equal(summary.local.port, sock.address().port)

      const tcpSummary = await resolveAllStun([`stun:127.0.0.1:${addr.tcpPort}?transport=tcp`])
      assert.equal(tcpSummary.results.length, 1)
      assert.equal(tcpSummary.results[0].server.transport, 'tcp')
    } finally {
      await closeUdp(sock)
    }
  })

  it('rejects empty server lists', async () => {
    await assert.rejects(() => resolveAllStun([]), TypeError)
    await assert.rejects(() => resolveAllStun(null), TypeError)
  })
})
