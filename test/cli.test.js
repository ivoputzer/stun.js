import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFile, spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { createStunServer, resolveStun } from '../index.js'
import { formatEndpoint, runCli } from '../bin/stun.js'

const execFileAsync = promisify(execFile)
const BIN_PATH = fileURLToPath(new URL('../bin/stun.js', import.meta.url))

function createMemoryIo () {
  const out = []
  const err = []
  return {
    out,
    err,
    io: {
      log: (line) => out.push(line),
      error: (line) => err.push(line),
      write: (text) => out.push(text),
      exit: () => {}
    }
  }
}

describe('stun CLI (bin/stun.js)', () => {
  it('prints help text with --help', async () => {
    const { stdout } = await execFileAsync(process.execPath, [BIN_PATH, '--help'])
    assert.match(stdout, /Usage:/)
    assert.match(stdout, /--serve/)
  })

  it('probes a single local StunServer with --json and plain output', async () => {
    await using server = createStunServer({ tcp: true })
    const addr = await server.listen(0, '127.0.0.1')

    const { stdout: jsonOut } = await execFileAsync(process.execPath, [
      BIN_PATH,
      '--json',
      `127.0.0.1:${addr.port}`
    ])
    const parsed = JSON.parse(jsonOut)
    assert.equal(parsed.address, '127.0.0.1')
    assert.equal(parsed.port, parsed.local.port)
    assert.equal(parsed.server.transport, 'udp')

    const { stdout: tcpOut } = await execFileAsync(process.execPath, [
      BIN_PATH,
      '--tcp',
      '--json',
      `127.0.0.1:${addr.tcpPort}`
    ])
    const parsedTcp = JSON.parse(tcpOut)
    assert.equal(parsedTcp.server.transport, 'tcp')

    const { stdout: textOut } = await execFileAsync(process.execPath, [
      BIN_PATH,
      `127.0.0.1:${addr.port}`
    ])
    assert.match(textOut, /Mapped: 127\.0\.0\.1:\d+/)
    assert.match(textOut, /RTT:/)
  })

  it('probes two local StunServers and reports symmetric NAT status', async () => {
    await using serverA = createStunServer()
    await using serverB = createStunServer({
      mapAddress: (rinfo) => ({
        address: rinfo.address,
        port: rinfo.port + 50,
        family: rinfo.family
      })
    })
    const addrA = await serverA.listen(0, '127.0.0.1')
    const addrB = await serverB.listen(0, '127.0.0.1')

    const { stdout: jsonOut } = await execFileAsync(process.execPath, [
      BIN_PATH,
      '--json',
      `127.0.0.1:${addrA.port}`,
      `127.0.0.1:${addrB.port}`
    ])
    const parsed = JSON.parse(jsonOut)
    assert.equal(parsed.symmetricNat, true)
    assert.equal(parsed.results.length, 2)

    const { stdout: textOut } = await execFileAsync(process.execPath, [
      BIN_PATH,
      `127.0.0.1:${addrA.port}`,
      `127.0.0.1:${addrB.port}`
    ])
    assert.match(textOut, /Symmetric NAT: yes/)
  })

  it('runs --serve and shuts down cleanly on SIGTERM', async () => {
    const child = spawn(process.execPath, [
      BIN_PATH,
      '--serve',
      '--port',
      '0',
      '--host',
      '127.0.0.1',
      '--json'
    ], { stdio: ['ignore', 'pipe', 'pipe'] })

    const listening = await new Promise((resolve, reject) => {
      let buf = ''
      child.stdout.on('data', (chunk) => {
        buf += chunk.toString()
        const line = buf.split('\n')[0]
        if (buf.includes('\n')) {
          try {
            resolve(JSON.parse(line).listening)
          } catch (err) {
            reject(err)
          }
        }
      })
      child.once('error', reject)
      child.once('exit', (code) => reject(new Error(`Server exited early with code ${code}`)))
    })

    try {
      const res = await resolveStun(`127.0.0.1:${listening.port}`)
      assert.equal(res.address, '127.0.0.1')
      assert.equal(res.port, res.local.port)
    } finally {
      const exited = new Promise((resolve) => child.once('exit', (code) => resolve(code)))
      child.kill('SIGTERM')
      const code = await exited
      assert.equal(code, 0)
    }
  })

  it('exercises runCli in-process across client, error, and serve options', async () => {
    assert.equal(formatEndpoint('::1', 3478), '[::1]:3478')
    assert.equal(formatEndpoint('127.0.0.1', 3478), '127.0.0.1:3478')

    const helpIo = createMemoryIo()
    assert.equal(await runCli(['--help'], helpIo.io), 0)
    assert.match(helpIo.out.join(''), /Usage:/)

    await using srv1 = createStunServer({ tcp: true })
    await using srv2 = createStunServer()
    const a1 = await srv1.listen(0, '127.0.0.1')
    const a2 = await srv2.listen(0, '127.0.0.1')

    const singleIo = createMemoryIo()
    assert.equal(await runCli([`127.0.0.1:${a1.port}`], singleIo.io), 0)
    assert.match(singleIo.out.join('\n'), /Mapped: 127\.0\.0\.1:/)

    const singleJsonIo = createMemoryIo()
    assert.equal(await runCli(['--json', '--tcp', `127.0.0.1:${a1.tcpPort}`], singleJsonIo.io), 0)
    assert.equal(JSON.parse(singleJsonIo.out.join('')).server.transport, 'tcp')

    const multiIo = createMemoryIo()
    assert.equal(await runCli([`127.0.0.1:${a1.port}`, `127.0.0.1:${a2.port}`], multiIo.io), 0)
    assert.match(multiIo.out.join('\n'), /Symmetric NAT: no/)

    const multiJsonIo = createMemoryIo()
    assert.equal(await runCli(['--json', `127.0.0.1:${a1.port}`, `127.0.0.1:${a2.port}`], multiJsonIo.io), 0)
    assert.equal(JSON.parse(multiJsonIo.out.join('')).symmetricNat, false)

    // Multi-server partial/total error formatting
    const errIo = createMemoryIo()
    assert.equal(await runCli(['--timeout', '30', '127.0.0.1:1', '127.0.0.1:2'], errIo.io), 1)
    assert.ok(errIo.err.length >= 2)

    const errJsonIo = createMemoryIo()
    assert.equal(await runCli(['--json', '--timeout', '30', '127.0.0.1:1', '127.0.0.1:2'], errJsonIo.io), 1)
    assert.equal(JSON.parse(errJsonIo.out.join('')).errors.length, 2)

    const serveIo = createMemoryIo()
    const started = await runCli(['--serve', '--port', '0', '--host', '127.0.0.1', '--tcp'], serveIo.io)
    assert.match(serveIo.out.join('\n'), /UDP\+TCP/)
    await started.close()

    await assert.rejects(() => runCli(['--timeout', '0', `127.0.0.1:${a1.port}`], singleIo.io), RangeError)
    await assert.rejects(() => runCli(['--serve', '--port', '99999'], singleIo.io), RangeError)
  })
})
