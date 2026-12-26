import dgram from 'node:dgram'
import net from 'node:net'
import {
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  STUN_HEADER_LENGTH,
  decodeStun,
  encodeStun,
  isStunPacket,
  verifyMessageIntegrity
} from '@dgram/stun'
import { DEFAULT_STUN_PORT } from './url.js'
import { MAX_TCP_FRAME_BYTES } from './client.js'

function resolveSocketType (family, host) {
  if (family === 6 || family === 'udp6' || family === 'IPv6') return 'udp6'
  if (family === 4 || family === 'udp4' || family === 'IPv4') return 'udp4'
  if (typeof host === 'string' && net.isIPv6(host)) return 'udp6'
  return 'udp4'
}

export class StunServer {
  #udpSocket = null
  #tcpServer = null
  #tcpSockets = new Set()
  #options
  #stats = { requests: 0, responses: 0, dropped: 0 }
  #address = null

  constructor (options = {}) {
    this.#options = {
      family: options.family ?? null,
      tcp: Boolean(options.tcp),
      software: options.software ?? null,
      integrityKey: options.integrityKey ?? null,
      fingerprint: options.fingerprint ?? true,
      mapAddress: typeof options.mapAddress === 'function' ? options.mapAddress : null
    }
  }

  get stats () {
    return { ...this.#stats }
  }

  address () {
    return this.#address ? { ...this.#address } : null
  }

  #buildResponse (buf, rinfo) {
    if (!isStunPacket(buf)) {
      this.#stats.dropped += 1
      return null
    }

    const msg = decodeStun(buf)
    if (!msg || msg.type !== STUN_BINDING_REQUEST) {
      this.#stats.dropped += 1
      return null
    }

    if (msg.hasFingerprint && !msg.fingerprintValid) {
      this.#stats.dropped += 1
      return null
    }

    const rawKey = this.#options.integrityKey
    const integrityKey = typeof rawKey === 'function' ? rawKey(msg, rinfo) : rawKey

    if (integrityKey !== null && integrityKey !== undefined && msg.hasMessageIntegrity) {
      if (!verifyMessageIntegrity(buf, integrityKey, msg.messageIntegrityOffset)) {
        this.#stats.dropped += 1
        return null
      }
    }

    this.#stats.requests += 1

    const mapped = this.#options.mapAddress
      ? this.#options.mapAddress(rinfo, msg)
      : {
          address: rinfo.address,
          port: rinfo.port,
          family: rinfo.family || (rinfo.address.includes(':') ? 'IPv6' : 'IPv4')
        }

    const attributes = { xorMappedAddress: mapped }
    if (this.#options.software) {
      attributes.software = this.#options.software
    }

    const response = encodeStun({
      type: STUN_BINDING_RESPONSE,
      transactionId: msg.transactionId,
      attributes,
      integrityKey: integrityKey ?? null,
      fingerprint: this.#options.fingerprint
    })

    this.#stats.responses += 1
    return response
  }

  #handleTcpConnection (socket) {
    this.#tcpSockets.add(socket)
    let buffer = Buffer.alloc(0)

    const rinfo = {
      address: socket.remoteAddress || '127.0.0.1',
      port: socket.remotePort || 0,
      family: socket.remoteFamily || (socket.remoteAddress?.includes(':') ? 'IPv6' : 'IPv4')
    }

    socket.on('data', (chunk) => {
      if (buffer.byteLength + chunk.byteLength > MAX_TCP_FRAME_BYTES) {
        this.#stats.dropped += 1
        socket.destroy()
        return
      }
      buffer = buffer.byteLength === 0 ? Buffer.from(chunk) : Buffer.concat([buffer, chunk])

      while (buffer.byteLength >= STUN_HEADER_LENGTH) {
        if ((buffer[0] & 0xc0) !== 0) {
          this.#stats.dropped += 1
          socket.destroy()
          return
        }
        const msgLen = (buffer[2] << 8) | buffer[3]
        const totalLen = STUN_HEADER_LENGTH + msgLen
        if ((msgLen & 3) !== 0 || totalLen > MAX_TCP_FRAME_BYTES) {
          this.#stats.dropped += 1
          socket.destroy()
          return
        }
        if (buffer.byteLength < totalLen) break

        const frame = buffer.subarray(0, totalLen)
        buffer = buffer.subarray(totalLen)

        const reply = this.#buildResponse(frame, rinfo)
        if (reply && !socket.destroyed) {
          socket.write(reply)
        }
      }
    })

    socket.on('error', () => {})
    socket.on('close', () => {
      this.#tcpSockets.delete(socket)
    })
  }

  async listen (port = DEFAULT_STUN_PORT, host = undefined) {
    if (this.#udpSocket) {
      throw new Error('StunServer is already listening')
    }

    const socketType = resolveSocketType(this.#options.family, host)
    const udpSocket = dgram.createSocket(socketType)

    udpSocket.on('message', (msg, rinfo) => {
      const reply = this.#buildResponse(msg, rinfo)
      if (reply) {
        udpSocket.send(reply, rinfo.port, rinfo.address, () => {})
      }
    })

    await new Promise((resolve, reject) => {
      const onError = (err) => {
        udpSocket.off('listening', onListening)
        reject(err)
      }
      const onListening = () => {
        udpSocket.off('error', onError)
        resolve()
      }
      udpSocket.once('error', onError)
      udpSocket.once('listening', onListening)
      udpSocket.bind(port, host)
    })

    this.#udpSocket = udpSocket
    const udpAddr = udpSocket.address()
    let tcpPort = null

    if (this.#options.tcp) {
      const tcpServer = net.createServer((socket) => this.#handleTcpConnection(socket))
      try {
        await new Promise((resolve, reject) => {
          const onError = (err) => {
            tcpServer.off('listening', onListening)
            reject(err)
          }
          const onListening = () => {
            tcpServer.off('error', onError)
            resolve()
          }
          tcpServer.once('error', onError)
          tcpServer.once('listening', onListening)
          tcpServer.listen(udpAddr.port, host)
        })
        this.#tcpServer = tcpServer
        tcpPort = tcpServer.address().port
      } catch (err) {
        await this.close()
        throw err
      }
    }

    this.#address = {
      address: udpAddr.address,
      port: udpAddr.port,
      family: udpAddr.family,
      tcpPort
    }

    return this.address()
  }

  async close () {
    const udpSocket = this.#udpSocket
    const tcpServer = this.#tcpServer
    this.#udpSocket = null
    this.#tcpServer = null
    this.#address = null

    for (const socket of this.#tcpSockets) {
      socket.destroy()
    }
    this.#tcpSockets.clear()

    const tasks = []
    if (udpSocket) {
      tasks.push(new Promise((resolve) => {
        udpSocket.close(() => resolve())
      }))
    }
    if (tcpServer) {
      tasks.push(new Promise((resolve) => {
        tcpServer.close(() => resolve())
      }))
    }
    await Promise.all(tasks)
  }

  async [Symbol.asyncDispose] () {
    await this.close()
  }
}

export function createStunServer (options = {}) {
  return new StunServer(options)
}
