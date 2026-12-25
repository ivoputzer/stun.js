import crypto from 'node:crypto'
import dgram from 'node:dgram'
import dns from 'node:dns/promises'
import net from 'node:net'
import tls from 'node:tls'
import {
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  STUN_HEADER_LENGTH,
  decodeStun,
  encodeStun,
  isStunPacket,
  stunTxKey
} from '@dgram/stun'
import { parseStunUrl } from './url.js'

export const DEFAULT_STUN_SERVER = 'stun.codin.gg:3478'
export const MAX_TCP_FRAME_BYTES = 4096

function createAbortError (reason) {
  if (reason instanceof Error) return reason
  const err = new Error(reason ? String(reason) : 'The operation was aborted')
  err.name = 'AbortError'
  return err
}

function createTimeoutError (message) {
  const err = new Error(message)
  err.code = 'ETIMEDOUT'
  return err
}

async function resolveHost (host, family) {
  if (net.isIPv4(host)) {
    if (family === 6) {
      throw new TypeError(`Cannot resolve IPv4 address ${host} with family 6`)
    }
    return { address: host, family: 4 }
  }
  if (net.isIPv6(host)) {
    if (family === 4) {
      throw new TypeError(`Cannot resolve IPv6 address ${host} with family 4`)
    }
    return { address: host, family: 6 }
  }
  const res = await dns.lookup(host, family ? { family } : {})
  return { address: res.address, family: res.family }
}

function noop () {}

function bindSocket (socket) {
  return new Promise((resolve) => {
    socket.bind(0, () => resolve(socket.address()))
  })
}

function closeUdpSocket (socket) {
  return new Promise((resolve) => {
    socket.close(() => resolve())
  })
}

function parseBindingReply (decoded, expectedTxKey, startedAt, serverInfo, localInfo) {
  if (!decoded) return null
  if (stunTxKey(decoded.transactionId) !== expectedTxKey) return null
  if (decoded.hasFingerprint && !decoded.fingerprintValid) return null

  if (decoded.type === STUN_BINDING_ERROR_RESPONSE) {
    const code = decoded.attributes.errorCode?.code ?? 0
    const reason = decoded.attributes.errorCode?.reason ?? 'STUN Binding Error'
    const err = new Error(`STUN Binding Error ${code}: ${reason}`)
    err.code = code
    return { error: err }
  }

  if (decoded.type !== STUN_BINDING_RESPONSE) return null

  const mapped = decoded.attributes.xorMappedAddress
  if (!mapped) {
    return { error: new Error('STUN Binding Response missing XOR-MAPPED-ADDRESS') }
  }

  return {
    value: {
      address: mapped.address,
      port: mapped.port,
      family: mapped.family,
      rttMs: Number((performance.now() - startedAt).toFixed(2)),
      server: serverInfo,
      local: localInfo
    }
  }
}

async function resolveOverUdp ({
  packet,
  expectedTxKey,
  parsed,
  remoteAddress,
  resolvedFamily,
  socket,
  rto,
  maxRetries,
  timeout,
  signal
}) {
  const ownSocket = !socket
  const sock = socket || dgram.createSocket(resolvedFamily === 6 ? 'udp6' : 'udp4')

  try {
    const localAddr = ownSocket ? await bindSocket(sock) : sock.address()
    if (signal?.aborted) throw createAbortError(signal.reason)

    const serverInfo = {
      host: parsed.host,
      address: remoteAddress,
      port: parsed.port,
      transport: 'udp'
    }
    const localInfo = {
      address: localAddr.address,
      port: localAddr.port
    }

    return await new Promise((resolve, reject) => {
      let settled = false
      let retryTimer = null
      let timeoutTimer = null
      let attempt = 0
      let currentRto = rto
      const startedAt = performance.now()

      const cleanup = () => {
        if (retryTimer) clearTimeout(retryTimer)
        if (timeoutTimer) clearTimeout(timeoutTimer)
        sock.off('message', onMessage)
        sock.off('error', onError)
        signal?.removeEventListener('abort', onAbort)
      }

      const finish = (err, value) => {
        if (settled) return
        settled = true
        cleanup()
        if (err) reject(err)
        else resolve(value)
      }

      const onAbort = () => finish(createAbortError(signal.reason))

      const onError = (err) => {
        if (ownSocket) finish(err)
      }

      const onMessage = (msg) => {
        if (!isStunPacket(msg)) return
        const decoded = decodeStun(msg)
        const outcome = parseBindingReply(decoded, expectedTxKey, startedAt, serverInfo, localInfo)
        if (!outcome) return
        if (outcome.error) finish(outcome.error)
        else finish(null, outcome.value)
      }

      const sendAttempt = () => {
        if (settled) return
        sock.send(packet, parsed.port, remoteAddress, (err) => {
          if (err && !settled) finish(err)
        })
        if (attempt < maxRetries) {
          const delay = currentRto
          currentRto *= 2
          attempt += 1
          retryTimer = setTimeout(sendAttempt, delay)
        }
      }

      sock.on('message', onMessage)
      sock.on('error', onError)
      signal?.addEventListener('abort', onAbort, { once: true })

      timeoutTimer = setTimeout(() => {
        finish(createTimeoutError(`STUN request to ${parsed.host}:${parsed.port} timed out after ${timeout}ms`))
      }, timeout)

      sendAttempt()
    })
  } finally {
    if (ownSocket) {
      await closeUdpSocket(sock)
    }
  }
}

async function resolveOverStream ({
  packet,
  expectedTxKey,
  parsed,
  remoteAddress,
  resolvedFamily,
  transport,
  timeout,
  signal,
  tlsOptions
}) {
  if (signal?.aborted) throw createAbortError(signal.reason)

  const stream = transport === 'tls'
    ? tls.connect({
      host: remoteAddress,
      port: parsed.port,
      servername: net.isIP(parsed.host) ? undefined : parsed.host,
      ...tlsOptions
    })
    : net.connect({
      host: remoteAddress,
      port: parsed.port,
      family: resolvedFamily
    })

  const serverInfo = {
    host: parsed.host,
    address: remoteAddress,
    port: parsed.port,
    transport
  }

  return await new Promise((resolve, reject) => {
    let settled = false
    let timeoutTimer = null
    let startedAt = performance.now()
    let buffer = Buffer.alloc(0)

    const cleanup = () => {
      if (timeoutTimer) clearTimeout(timeoutTimer)
      signal?.removeEventListener('abort', onAbort)
      stream.off('connect', onConnect)
      stream.off('secureConnect', onConnect)
      stream.off('data', onData)
      stream.off('end', onEnd)
      stream.off('close', onEnd)
      stream.off('error', onError)
      stream.on('error', noop)
      if (!stream.destroyed) stream.destroy()
    }

    const finish = (err, value) => {
      if (settled) return
      settled = true
      cleanup()
      if (err) reject(err)
      else resolve(value)
    }

    const onAbort = () => finish(createAbortError(signal.reason))

    const onConnect = () => {
      startedAt = performance.now()
      stream.write(packet)
    }

    const onData = (chunk) => {
      if (buffer.byteLength + chunk.byteLength > MAX_TCP_FRAME_BYTES) {
        finish(new RangeError(`STUN TCP frame exceeds maximum size of ${MAX_TCP_FRAME_BYTES} bytes`))
        return
      }
      buffer = buffer.byteLength === 0 ? Buffer.from(chunk) : Buffer.concat([buffer, chunk])

      if (buffer.byteLength < STUN_HEADER_LENGTH) return

      if ((buffer[0] & 0xc0) !== 0) {
        finish(new Error('Invalid STUN TCP frame header'))
        return
      }
      const msgLen = (buffer[2] << 8) | buffer[3]
      const totalLen = STUN_HEADER_LENGTH + msgLen
      if ((msgLen & 3) !== 0 || totalLen > MAX_TCP_FRAME_BYTES) {
        finish(new RangeError(`Invalid or oversized STUN TCP frame length: ${totalLen}`))
        return
      }
      if (buffer.byteLength < totalLen) return

      const frame = buffer.subarray(0, totalLen)
      const decoded = decodeStun(frame)
      const localInfo = {
        address: stream.localAddress ?? '',
        port: stream.localPort ?? 0
      }
      const outcome = parseBindingReply(decoded, expectedTxKey, startedAt, serverInfo, localInfo)
      if (!outcome) {
        finish(new Error('Invalid or mismatched STUN TCP response'))
        return
      }
      if (outcome.error) finish(outcome.error)
      else finish(null, outcome.value)
    }

    const onEnd = () => {
      finish(new Error('STUN TCP connection closed before a complete response arrived'))
    }

    const onError = (err) => finish(err)

    stream.once(transport === 'tls' ? 'secureConnect' : 'connect', onConnect)
    stream.on('data', onData)
    stream.once('end', onEnd)
    stream.once('close', onEnd)
    stream.once('error', onError)
    signal?.addEventListener('abort', onAbort, { once: true })

    timeoutTimer = setTimeout(() => {
      finish(createTimeoutError(`STUN ${transport.toUpperCase()} request to ${parsed.host}:${parsed.port} timed out after ${timeout}ms`))
    }, timeout)
  })
}

export async function resolveStun (server = DEFAULT_STUN_SERVER, options = {}) {
  const parsed = parseStunUrl(server)
  const {
    socket = null,
    family = undefined,
    transport = parsed.transport,
    rto = 500,
    maxRetries = 4,
    timeout = 3500,
    signal = undefined,
    software = undefined,
    fingerprint = true,
    tls: tlsOptions = undefined
  } = options

  if (signal?.aborted) {
    throw createAbortError(signal.reason)
  }

  let effectiveFamily = family
  if (effectiveFamily === undefined && socket) {
    const addr = socket.address()
    effectiveFamily = addr.family === 'IPv6' ? 6 : 4
  }

  const { address: remoteAddress, family: resolvedFamily } = await resolveHost(parsed.host, effectiveFamily)
  if (signal?.aborted) {
    throw createAbortError(signal.reason)
  }

  const transactionId = crypto.getRandomValues(new Uint8Array(12))
  const expectedTxKey = stunTxKey(transactionId)
  const attributes = software ? { software } : {}
  const packet = encodeStun({
    type: STUN_BINDING_REQUEST,
    transactionId,
    attributes,
    fingerprint
  })

  if (transport === 'udp') {
    return await resolveOverUdp({
      packet,
      expectedTxKey,
      parsed,
      remoteAddress,
      resolvedFamily,
      socket,
      rto,
      maxRetries,
      timeout,
      signal
    })
  }

  if (transport === 'tcp' || transport === 'tls') {
    return await resolveOverStream({
      packet,
      expectedTxKey,
      parsed,
      remoteAddress,
      resolvedFamily,
      transport,
      timeout,
      signal,
      tlsOptions
    })
  }

  throw new TypeError(`Unsupported STUN transport: ${transport}`)
}

export async function resolveAllStun (servers, options = {}) {
  if (!Array.isArray(servers) || servers.length === 0) {
    throw new TypeError('resolveAllStun requires a non-empty array of STUN servers')
  }

  const parsedServers = servers.map((s) => parseStunUrl(s))
  const needsUdpSocket = !options.socket && parsedServers.some((s) => (options.transport ?? s.transport) === 'udp')
  let sharedSocket = options.socket ?? null
  let ownSocket = false

  if (needsUdpSocket) {
    const useV6 = options.family === 6 || parsedServers[0].ipv6
    sharedSocket = dgram.createSocket(useV6 ? 'udp6' : 'udp4')
    ownSocket = true
    await bindSocket(sharedSocket)
  }

  try {
    const settled = await Promise.allSettled(
      parsedServers.map((parsed) => {
        const transport = options.transport ?? parsed.transport
        return resolveStun(parsed, {
          ...options,
          transport,
          socket: transport === 'udp' ? sharedSocket : undefined
        })
      })
    )

    const results = []
    const errors = []
    for (let i = 0; i < settled.length; i++) {
      if (settled[i].status === 'fulfilled') {
        results.push(settled[i].value)
      } else {
        errors.push({ server: servers[i], error: settled[i].reason })
      }
    }

    const uniqueMappings = new Set(results.map((r) => `${r.address}:${r.port}`))
    const symmetricNat = uniqueMappings.size > 1
    const first = results[0] ?? null
    const local = sharedSocket
      ? { address: sharedSocket.address().address, port: sharedSocket.address().port }
      : (first?.local ?? null)

    return {
      mapped: first ? { address: first.address, port: first.port, family: first.family } : null,
      symmetricNat,
      local,
      results,
      errors
    }
  } finally {
    if (ownSocket && sharedSocket) {
      await closeUdpSocket(sharedSocket)
    }
  }
}
