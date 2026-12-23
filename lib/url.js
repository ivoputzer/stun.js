import net from 'node:net'

export const DEFAULT_STUN_PORT = 3478
export const DEFAULT_STUNS_PORT = 5349

const VALID_TRANSPORTS = new Set(['udp', 'tcp', 'tls'])
const SCHEME_PREFIX_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/
const PORT_DIGITS_RE = /^\d+$/

function validatePort (port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError(`Invalid STUN port: ${port} (expected 1..65535)`)
  }
  return port
}

function validateHost (host) {
  if (typeof host !== 'string' || host.length === 0) {
    throw new TypeError('STUN host must be a non-empty string')
  }
  if (/[\s/@]/.test(host)) {
    throw new TypeError(`Invalid STUN host: ${host}`)
  }
  return host
}

function normalizeObjectEndpoint (input) {
  let host = input.host
  if (typeof host === 'string' && host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1)
    if (!net.isIPv6(host)) {
      throw new TypeError(`Invalid IPv6 STUN host: ${input.host}`)
    }
  }
  validateHost(host)

  const transport = input.transport === undefined
    ? 'udp'
    : String(input.transport).toLowerCase()
  if (!VALID_TRANSPORTS.has(transport)) {
    throw new TypeError(`Unsupported STUN transport: ${input.transport}`)
  }

  const port = input.port === undefined
    ? (transport === 'tls' ? DEFAULT_STUNS_PORT : DEFAULT_STUN_PORT)
    : validatePort(Number(input.port))

  return {
    scheme: transport === 'tls' ? 'stuns' : 'stun',
    host,
    port,
    transport,
    ipv6: net.isIPv6(host)
  }
}

export function parseStunUrl (input) {
  if (typeof input === 'object' && input !== null) {
    return normalizeObjectEndpoint(input)
  }
  if (typeof input !== 'string') {
    throw new TypeError('STUN endpoint must be a string or endpoint object')
  }

  const raw = input.trim()
  if (raw.length === 0) {
    throw new TypeError('STUN endpoint cannot be empty')
  }

  let body = raw
  let queryTransport = null
  const queryIdx = raw.indexOf('?')
  if (queryIdx !== -1) {
    body = raw.slice(0, queryIdx)
    const queryStr = raw.slice(queryIdx + 1)
    if (queryStr.includes('?')) {
      throw new TypeError(`Invalid STUN URI query: ${input}`)
    }
    const params = new URLSearchParams(queryStr)
    if (params.has('transport')) {
      const value = params.get('transport').toLowerCase()
      if (value !== 'udp' && value !== 'tcp') {
        throw new TypeError(`Unsupported STUN query transport: ${value}`)
      }
      queryTransport = value
    }
  }

  let scheme = null
  const lowerBody = body.toLowerCase()
  if (lowerBody.startsWith('stuns:')) {
    scheme = 'stuns'
    body = body.slice(6)
  } else if (lowerBody.startsWith('stun:')) {
    scheme = 'stun'
    body = body.slice(5)
  } else if (body.includes('://')) {
    throw new TypeError(`Unsupported STUN URI scheme: ${input}`)
  } else if (!body.startsWith('[') && !net.isIPv6(body)) {
    const match = SCHEME_PREFIX_RE.exec(body)
    if (match && !PORT_DIGITS_RE.test(match[2])) {
      throw new TypeError(`Unsupported STUN URI scheme: ${match[1]}`)
    }
  }

  if (body.startsWith('//') || body.length === 0) {
    throw new TypeError(`Invalid STUN URI: ${input}`)
  }

  let host
  let port

  if (body.startsWith('[')) {
    const closeIdx = body.indexOf(']')
    if (closeIdx === -1) {
      throw new TypeError(`Unclosed IPv6 literal in STUN URI: ${input}`)
    }
    host = body.slice(1, closeIdx)
    if (!net.isIPv6(host)) {
      throw new TypeError(`Invalid IPv6 address in STUN URI: ${input}`)
    }
    const rest = body.slice(closeIdx + 1)
    if (rest.length > 0) {
      if (!rest.startsWith(':') || !PORT_DIGITS_RE.test(rest.slice(1))) {
        throw new TypeError(`Invalid port in STUN URI: ${input}`)
      }
      port = validatePort(Number(rest.slice(1)))
    }
  } else if (net.isIPv6(body)) {
    host = body
  } else {
    const firstColon = body.indexOf(':')
    const lastColon = body.lastIndexOf(':')
    if (firstColon !== lastColon) {
      throw new TypeError(`Invalid STUN URI (bracket IPv6 literals): ${input}`)
    }
    if (firstColon !== -1) {
      host = body.slice(0, firstColon)
      const portStr = body.slice(firstColon + 1)
      if (!PORT_DIGITS_RE.test(portStr)) {
        throw new TypeError(`Invalid port in STUN URI: ${input}`)
      }
      port = validatePort(Number(portStr))
    } else {
      host = body
    }
  }

  validateHost(host)

  if (scheme === 'stuns' && queryTransport === 'udp') {
    throw new TypeError('stuns: URI cannot use UDP transport')
  }

  const transport = scheme === 'stuns' ? 'tls' : (queryTransport ?? 'udp')
  const resolvedPort = port ?? (transport === 'tls' ? DEFAULT_STUNS_PORT : DEFAULT_STUN_PORT)

  return {
    scheme: transport === 'tls' ? 'stuns' : 'stun',
    host,
    port: resolvedPort,
    transport,
    ipv6: net.isIPv6(host)
  }
}
