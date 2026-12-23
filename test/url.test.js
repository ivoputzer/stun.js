import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { DEFAULT_STUN_PORT, DEFAULT_STUNS_PORT, parseStunUrl } from '../index.js'

describe('parseStunUrl', () => {
  it('parses stun: and stuns: URIs with explicit and default ports', () => {
    assert.deepEqual(parseStunUrl('stun:stun.codin.gg:3478'), {
      scheme: 'stun',
      host: 'stun.codin.gg',
      port: 3478,
      transport: 'udp',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl('STUN:stun.codin.gg'), {
      scheme: 'stun',
      host: 'stun.codin.gg',
      port: DEFAULT_STUN_PORT,
      transport: 'udp',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl('stuns:stun.codin.gg:5349'), {
      scheme: 'stuns',
      host: 'stun.codin.gg',
      port: 5349,
      transport: 'tls',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl('stuns:stun.codin.gg'), {
      scheme: 'stuns',
      host: 'stun.codin.gg',
      port: DEFAULT_STUNS_PORT,
      transport: 'tls',
      ipv6: false
    })
  })

  it('parses bare host and host:port targets', () => {
    assert.deepEqual(parseStunUrl('stun.codin.gg:19302'), {
      scheme: 'stun',
      host: 'stun.codin.gg',
      port: 19302,
      transport: 'udp',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl('  stun.codin.gg  '), {
      scheme: 'stun',
      host: 'stun.codin.gg',
      port: 3478,
      transport: 'udp',
      ipv6: false
    })
  })

  it('parses IPv6 bracketed and bare literals', () => {
    assert.deepEqual(parseStunUrl('[2001:db8::1]:3478'), {
      scheme: 'stun',
      host: '2001:db8::1',
      port: 3478,
      transport: 'udp',
      ipv6: true
    })

    assert.deepEqual(parseStunUrl('stun:[::1]:3478'), {
      scheme: 'stun',
      host: '::1',
      port: 3478,
      transport: 'udp',
      ipv6: true
    })

    assert.deepEqual(parseStunUrl('stuns:[2001:db8::1]'), {
      scheme: 'stuns',
      host: '2001:db8::1',
      port: 5349,
      transport: 'tls',
      ipv6: true
    })

    assert.deepEqual(parseStunUrl('::1'), {
      scheme: 'stun',
      host: '::1',
      port: 3478,
      transport: 'udp',
      ipv6: true
    })
  })

  it('supports ?transport=udp and ?transport=tcp query overrides', () => {
    assert.deepEqual(parseStunUrl('stun:stun.codin.gg?transport=tcp'), {
      scheme: 'stun',
      host: 'stun.codin.gg',
      port: 3478,
      transport: 'tcp',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl('stun:stun.codin.gg:4000?transport=UDP'), {
      scheme: 'stun',
      host: 'stun.codin.gg',
      port: 4000,
      transport: 'udp',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl('stuns:stun.codin.gg?transport=tcp'), {
      scheme: 'stuns',
      host: 'stun.codin.gg',
      port: 5349,
      transport: 'tls',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl('stun:stun.codin.gg?foo=bar'), {
      scheme: 'stun',
      host: 'stun.codin.gg',
      port: 3478,
      transport: 'udp',
      ipv6: false
    })
  })

  it('accepts structured endpoint objects', () => {
    assert.deepEqual(parseStunUrl({ host: '127.0.0.1' }), {
      scheme: 'stun',
      host: '127.0.0.1',
      port: 3478,
      transport: 'udp',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl({ host: '127.0.0.1', port: 4444, transport: 'tcp' }), {
      scheme: 'stun',
      host: '127.0.0.1',
      port: 4444,
      transport: 'tcp',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl({ host: 'stun.codin.gg', transport: 'tls' }), {
      scheme: 'stuns',
      host: 'stun.codin.gg',
      port: 5349,
      transport: 'tls',
      ipv6: false
    })

    assert.deepEqual(parseStunUrl({ host: '[::1]', port: 3478 }), {
      scheme: 'stun',
      host: '::1',
      port: 3478,
      transport: 'udp',
      ipv6: true
    })
  })

  it('rejects invalid schemes, ports, hosts, and transport combinations', () => {
    assert.throws(() => parseStunUrl(''), TypeError)
    assert.throws(() => parseStunUrl('   '), TypeError)
    assert.throws(() => parseStunUrl(123), TypeError)
    assert.throws(() => parseStunUrl(null), TypeError)

    assert.throws(() => parseStunUrl('http://stun.codin.gg'), TypeError)
    assert.throws(() => parseStunUrl('turn:stun.codin.gg:3478'), TypeError)
    assert.throws(() => parseStunUrl('stun://stun.codin.gg:3478'), TypeError)
    assert.throws(() => parseStunUrl('stun:'), TypeError)

    assert.throws(() => parseStunUrl('stuns:stun.codin.gg?transport=udp'), TypeError)
    assert.throws(() => parseStunUrl('stun:stun.codin.gg?transport=quic'), TypeError)
    assert.throws(() => parseStunUrl('stun:stun.codin.gg?a=1?b=2'), TypeError)

    assert.throws(() => parseStunUrl('stun:stun.codin.gg:0'), RangeError)
    assert.throws(() => parseStunUrl('stun:stun.codin.gg:65536'), RangeError)
    assert.throws(() => parseStunUrl('stun:stun.codin.gg:notaport'), TypeError)

    assert.throws(() => parseStunUrl('[::1'), TypeError)
    assert.throws(() => parseStunUrl('[not::valid::ipv6::address]'), TypeError)
    assert.throws(() => parseStunUrl('[::1]extra'), TypeError)
    assert.throws(() => parseStunUrl('[::1]:abc'), TypeError)
    assert.throws(() => parseStunUrl('[::1]:99999'), RangeError)
    assert.throws(() => parseStunUrl('foo:bar:baz'), TypeError)
    assert.throws(() => parseStunUrl('123:456:789'), TypeError)
    assert.throws(() => parseStunUrl('user@stun.codin.gg'), TypeError)

    assert.throws(() => parseStunUrl({ host: '' }), TypeError)
    assert.throws(() => parseStunUrl({ host: '[not-ipv6]' }), TypeError)
    assert.throws(() => parseStunUrl({ host: '127.0.0.1', transport: 'sctp' }), TypeError)
    assert.throws(() => parseStunUrl({ host: '127.0.0.1', port: 0 }), RangeError)
  })
})
