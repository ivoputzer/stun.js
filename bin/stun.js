#!/usr/bin/env node
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  DEFAULT_STUN_PORT,
  DEFAULT_STUN_SERVER,
  createStunServer,
  resolveAllStun,
  resolveStun
} from '../index.js'

const USAGE = `Usage:
  stun [options] [stun-url...]
  stun --serve [--port 3478] [--host 0.0.0.0] [--tcp] [--ipv6]

Options:
  --json            Output machine-readable JSON
  --tcp             Use TCP transport instead of UDP
  --ipv6            Force IPv6 resolution / socket family
  --timeout <ms>    Request timeout in milliseconds (default: 3500)
  --serve           Start a standalone RFC 8489 STUN Binding server
  --port <port>     Port for --serve (default: 3478)
  --host <host>     Bind host for --serve (default: 0.0.0.0 / ::)
  --software <str>  Optional SOFTWARE attribute string
  -h, --help        Show this help text
`

export function formatEndpoint (address, port) {
  return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`
}

async function runServe (values, io) {
  const port = values.port !== undefined ? Number(values.port) : DEFAULT_STUN_PORT
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new RangeError(`Invalid --port value: ${values.port}`)
  }
  const host = values.host ?? (values.ipv6 ? '::' : '0.0.0.0')
  const server = createStunServer({
    family: values.ipv6 ? 6 : undefined,
    tcp: Boolean(values.tcp),
    software: values.software || 'stun.js'
  })

  const addr = await server.listen(port, host)
  if (values.json) {
    io.log(JSON.stringify({ listening: addr }))
  } else {
    const proto = addr.tcpPort !== null ? 'UDP+TCP' : 'UDP'
    io.log(`stun.js server listening on ${formatEndpoint(addr.address, addr.port)} (${proto})`)
  }

  let shuttingDown = false
  const shutdown = async () => {
    if (shuttingDown) return
    shuttingDown = true
    await server.close()
    io.exit(0)
  }

  process.once('SIGINT', shutdown)
  process.once('SIGTERM', shutdown)
  return server
}

async function runClient (values, positionals, io) {
  const timeout = values.timeout !== undefined ? Number(values.timeout) : 3500
  if (!Number.isFinite(timeout) || timeout <= 0) {
    throw new RangeError(`Invalid --timeout value: ${values.timeout}`)
  }

  const options = {
    timeout,
    family: values.ipv6 ? 6 : undefined,
    transport: values.tcp ? 'tcp' : undefined,
    software: values.software || undefined
  }

  const targets = positionals.length > 0 ? positionals : [DEFAULT_STUN_SERVER]

  if (targets.length === 1) {
    const result = await resolveStun(targets[0], options)
    if (values.json) {
      io.log(JSON.stringify(result, null, 2))
    } else {
      io.log(`Mapped: ${formatEndpoint(result.address, result.port)} (${result.family})`)
      io.log(`Local:  ${formatEndpoint(result.local.address, result.local.port)}`)
      io.log(`Server: ${result.server.host} (${formatEndpoint(result.server.address, result.server.port)}, ${result.server.transport.toUpperCase()})`)
      io.log(`RTT:    ${result.rttMs} ms`)
    }
    return 0
  }

  const summary = await resolveAllStun(targets, options)
  if (values.json) {
    const serializable = {
      ...summary,
      errors: summary.errors.map(({ server, error }) => ({
        server,
        error: error instanceof Error ? error.message : String(error)
      }))
    }
    io.log(JSON.stringify(serializable, null, 2))
  } else {
    for (const r of summary.results) {
      io.log(
        `${r.server.host} -> ${formatEndpoint(r.address, r.port)} ` +
        `(local ${formatEndpoint(r.local.address, r.local.port)}, ${r.rttMs} ms)`
      )
    }
    for (const e of summary.errors) {
      io.error(`${e.server} -> ERROR: ${e.error instanceof Error ? e.error.message : String(e.error)}`)
    }
    io.log(`Symmetric NAT: ${summary.symmetricNat ? 'yes' : 'no'}`)
  }

  return summary.results.length === 0 ? 1 : 0
}

const DEFAULT_IO = {
  log: console.log,
  error: console.error,
  write: process.stdout.write.bind(process.stdout),
  exit: process.exit
}

export async function runCli (argv = process.argv.slice(2), io = DEFAULT_IO) {
  const { values, positionals } = parseArgs({
    args: argv,
    options: {
      json: { type: 'boolean', default: false },
      tcp: { type: 'boolean', default: false },
      ipv6: { type: 'boolean', default: false },
      serve: { type: 'boolean', default: false },
      timeout: { type: 'string' },
      port: { type: 'string' },
      host: { type: 'string' },
      software: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false }
    },
    allowPositionals: true
  })

  if (values.help) {
    io.write(USAGE)
    return 0
  }

  if (values.serve) {
    return await runServe(values, io)
  }

  return await runClient(values, positionals, io)
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) {
  try {
    const code = await runCli()
    if (typeof code === 'number' && code !== 0) process.exitCode = code
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err))
    process.exitCode = 1
  }
}
