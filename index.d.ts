import type dgram from 'node:dgram'
import type tls from 'node:tls'

// --- Re-exported @dgram/stun wire primitives ---

export declare const STUN_FINGERPRINT_XOR: number
export declare const STUN_MAGIC_COOKIE: number
export declare const STUN_HEADER_LENGTH: number

export declare const STUN_BINDING_REQUEST: number
export declare const STUN_BINDING_INDICATION: number
export declare const STUN_BINDING_RESPONSE: number
export declare const STUN_BINDING_ERROR_RESPONSE: number

export declare const ATTR_USERNAME: number
export declare const ATTR_MESSAGE_INTEGRITY: number
export declare const ATTR_ERROR_CODE: number
export declare const ATTR_XOR_MAPPED_ADDRESS: number
export declare const ATTR_PRIORITY: number
export declare const ATTR_USE_CANDIDATE: number
export declare const ATTR_SOFTWARE: number
export declare const ATTR_FINGERPRINT: number
export declare const ATTR_ICE_CONTROLLED: number
export declare const ATTR_ICE_CONTROLLING: number

export declare const MAX_PENDING_TX_IDS: number
export declare const DEFAULT_ICE_TIMERS: { now: () => number }

export interface StunMappedAddress {
  address: string
  port: number
  family: 'IPv4' | 'IPv6'
}

export interface StunErrorCode {
  code: number
  reason: string
}

export interface StunAttributes {
  username?: string
  priority?: number
  useCandidate?: boolean
  iceControlling?: bigint
  iceControlled?: bigint
  xorMappedAddress?: StunMappedAddress
  errorCode?: StunErrorCode
  software?: string
  messageIntegrity?: Uint8Array
  fingerprint?: number
}

export interface EncodeStunFrameOptions {
  type: number
  transactionId?: Uint8Array
  tlvs?: Uint8Array[]
  integrityKey?: string | Buffer | Uint8Array | null
  fingerprint?: boolean
}

export interface EncodeStunOptions {
  type: number
  transactionId?: Uint8Array
  attributes?: StunAttributes
  integrityKey?: string | Buffer | Uint8Array | null
  fingerprint?: boolean
}

export interface DecodeStunOptions {
  integrityKey?: string | Buffer | Uint8Array | null
}

export interface DecodedStunMessage {
  type: number
  length: number
  transactionId: Uint8Array
  attributes: StunAttributes
  hasMessageIntegrity: boolean
  messageIntegrityOffset: number | undefined
  integrityValid: boolean | null
  hasFingerprint: boolean
  fingerprintValid: boolean | null
}

export declare function crc32 (...chunks: Uint8Array[]): number
export declare function stunFingerprint (...chunks: Uint8Array[]): number
export declare function ipv4ToBytes (ip: string): Uint8Array
export declare function ipv6ToBytes (ip: string): Uint8Array
export declare function bytesToIpv6 (bytes: ArrayLike<number> | Uint8Array): string
export declare function encodeXorMappedAddress (
  endpoint: { address: string, port: number, family?: 'IPv4' | 'IPv6' },
  transactionId: Uint8Array
): Uint8Array
export declare function decodeXorMappedAddress (
  val: Uint8Array,
  transactionId: Uint8Array
): StunMappedAddress | null

export declare function pad4 (len: number): number
export declare function stunTxKey (tx: Uint8Array): bigint
export declare function encodeStunTlv (type: number, valueBytes: Uint8Array): Uint8Array
export declare function encodeStunUint32Tlv (type: number, value: number): Uint8Array
export declare function encodeStunUint64Tlv (type: number, value: bigint | number): Uint8Array
export declare function encodeStunErrorCode (code: number, reason?: string): Uint8Array
export declare function decodeStunErrorCode (val: Uint8Array): StunErrorCode
export declare function isStunPacket (buf: Uint8Array | Buffer | null | undefined): boolean
export declare function encodeStunFrame (options: EncodeStunFrameOptions): Uint8Array
export declare function encodeStun (options: EncodeStunOptions): Uint8Array
export declare function verifyMessageIntegrity (
  packet: Uint8Array,
  integrityKey: string | Buffer | Uint8Array,
  miOffset: number | undefined
): boolean
export declare function decodeStunFrame (
  input: Uint8Array | Buffer | ArrayBufferView | null | undefined,
  options?: DecodeStunOptions,
  onAttribute?: (
    attrType: number,
    val: Uint8Array,
    dv: DataView,
    valueStart: number,
    transactionId: Uint8Array,
    attributes: StunAttributes
  ) => void
): DecodedStunMessage | null
export declare function decodeStun (
  input: Uint8Array | Buffer | ArrayBufferView | null | undefined,
  options?: DecodeStunOptions
): DecodedStunMessage | null

export interface IceLiteAgentOptions {
  localUfrag: string
  localPwd: string
  remoteUfrag?: string | null
  remotePwd?: string | null
  requireFingerprint?: boolean
  maxPendingTxIds?: number
  timers?: { now: () => number }
  onPeerSelected?: ((peer: StunMappedAddress) => void) | null
}

export declare class IceLiteAgent implements Disposable {
  localUfrag: string
  localPwd: string
  remoteUfrag: string | null
  remotePwd: string | null
  requireFingerprint: boolean
  maxPendingTxIds: number
  timers: { now: () => number }
  onPeerSelected: ((peer: StunMappedAddress) => void) | null
  selectedPeer: StunMappedAddress | null
  nominated: boolean
  lastConsentAt: number
  tieBreaker: bigint
  constructor (options: IceLiteAgentOptions)
  readonly pendingTxCount: number
  setRemoteCredentials (creds: { remoteUfrag?: string, remotePwd?: string | null }): void
  buildBindingRequest (options?: { useCandidate?: boolean, priority?: number }): Uint8Array
  handlePacket (
    buf: Uint8Array | Buffer,
    rinfo: { address: string, port: number, family?: 'IPv4' | 'IPv6' }
  ): Uint8Array | null
  close (): void
  [Symbol.dispose] (): void
}

// --- stun.js URI Parser ---

export declare const DEFAULT_STUN_PORT: number
export declare const DEFAULT_STUNS_PORT: number
export declare const DEFAULT_STUN_SERVER: string
export declare const MAX_TCP_FRAME_BYTES: number

export type StunTransport = 'udp' | 'tcp' | 'tls'

export interface StunEndpointInput {
  host: string
  port?: number
  transport?: StunTransport
}

export interface ParsedStunUrl {
  scheme: 'stun' | 'stuns'
  host: string
  port: number
  transport: StunTransport
  ipv6: boolean
}

export declare function parseStunUrl (input: string | StunEndpointInput): ParsedStunUrl

// --- stun.js Client & NAT Behavior Prober ---

export interface ResolveStunOptions {
  socket?: dgram.Socket | null
  family?: 4 | 6
  transport?: StunTransport
  rto?: number
  maxRetries?: number
  timeout?: number
  signal?: AbortSignal
  software?: string
  fingerprint?: boolean
  tls?: tls.ConnectionOptions
}

export interface StunResolveResult {
  address: string
  port: number
  family: 'IPv4' | 'IPv6'
  rttMs: number
  server: {
    host: string
    address: string
    port: number
    transport: StunTransport
  }
  local: {
    address: string
    port: number
  }
}

export interface StunResolveAllResult {
  mapped: StunMappedAddress | null
  symmetricNat: boolean
  local: {
    address: string
    port: number
  } | null
  results: StunResolveResult[]
  errors: Array<{
    server: string | StunEndpointInput
    error: unknown
  }>
}

export declare function resolveStun (
  server?: string | StunEndpointInput,
  options?: ResolveStunOptions
): Promise<StunResolveResult>

export declare function resolveAllStun (
  servers: Array<string | StunEndpointInput>,
  options?: ResolveStunOptions
): Promise<StunResolveAllResult>

// --- stun.js Embeddable STUN Server ---

export interface StunRemoteInfo {
  address: string
  port: number
  family?: 'IPv4' | 'IPv6'
}

export interface StunServerOptions {
  family?: 4 | 6 | 'udp4' | 'udp6' | 'IPv4' | 'IPv6'
  tcp?: boolean
  software?: string | null
  integrityKey?:
    | string
    | Buffer
    | Uint8Array
    | ((msg: DecodedStunMessage, rinfo: StunRemoteInfo) => string | Buffer | Uint8Array | null | undefined)
    | null
  fingerprint?: boolean
  mapAddress?: (rinfo: StunRemoteInfo, msg: DecodedStunMessage) => StunMappedAddress
}

export interface StunServerAddress {
  address: string
  port: number
  family: string
  tcpPort: number | null
}

export interface StunServerStats {
  requests: number
  responses: number
  dropped: number
}

export declare class StunServer implements AsyncDisposable {
  constructor (options?: StunServerOptions)
  readonly stats: StunServerStats
  address (): StunServerAddress | null
  listen (port?: number, host?: string): Promise<StunServerAddress>
  close (): Promise<void>
  [Symbol.asyncDispose] (): Promise<void>
}

export declare function createStunServer (options?: StunServerOptions): StunServer
