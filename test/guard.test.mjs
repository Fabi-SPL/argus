// Does the guard hold for every write? Two made-up devices on 127.0.0.1 answer like the real ones and
// keep their settings in memory. No real device, no real address, nothing leaves this machine.
import { test, before, after, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import https from 'node:https'
import { Registry } from '../src/core/registry.mjs'
import { defineCapability } from '../src/core/driver.mjs'

// ---- the powerline adapter: ubus JSON-RPC over http

const fresh = () => ({
  radio0: { '.type': 'wifi-device', disabled: '0', hwmode: '11g' },
  radio1: { '.type': 'wifi-device', disabled: '0', hwmode: '11ac' },
  home: { '.type': 'wifi-iface', device: 'radio0', ssid: 'Home', encryption: 'psk2', key: 'old-home-key', disabled: '0' },
  headset: { '.type': 'wifi-iface', device: 'radio1', ssid: 'Headset', encryption: 'psk2', key: 'old-headset-key', disabled: '0' },
  guest: { '.type': 'wifi-iface', device: 'radio0', ssid: 'Visitors', dvl_guest: '1', encryption: 'psk2', key: 'old-guest-key', disabled: '0' },
})
let uci, air, writes, down, late
const adapter = http.createServer((q, s) => {
  let b = ''
  q.on('data', (c) => { b += c })
  q.on('end', () => {
    if (down) { s.destroy(); return }
    const [, object, method, a] = JSON.parse(b).params
    let r = [2]
    if (object === 'session') r = [0, { ubus_rpc_session: 'f'.repeat(32), expires: 300 }]
    else if (object === 'uci' && method === 'get') { r = [0, { values: structuredClone(late ?? uci) }]; late = null }
    else if (object === 'uci' && method === 'set') { Object.assign(uci[a.section], a.values); writes += 1; r = [0, {}] }
    else if (object === 'uci' && method === 'commit') r = [0, {}]
    else if (object === 'iwinfo' && method === 'devices') r = [0, { devices: air.map((_, i) => `ath${i}`) }]
    else if (object === 'iwinfo' && method === 'info') r = [0, { ssid: air[Number(a.device.slice(3))], channel: 6, bssid: '02:00:00:00:00:01', encryption: { enabled: true, wpa: [2] } }]
    else if (object === 'iwinfo') r = [0, { results: [] }]
    s.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: r }))
  })
})

// ---- the router: SOAP over https. The driver's https calls are led to a plain local server.

let bands, silent, sent, bodies
const router = http.createServer((q, s) => {
  let b = ''
  q.on('data', (c) => { b += c })
  q.on('end', () => {
    const method = String(q.headers.soapaction).split('#').pop()
    const band = { GetInfo: '2.4', Get5GInfo: '5g1', Get5G1Info: '5g2' }[method]
    if (!/^(Get|SOAPLogin)/.test(method)) { sent.push(method); bodies.push(b) }
    if (band && silent === band) { s.end('<ResponseCode>401</ResponseCode>'); return }
    s.end(`${band ? `<NewSSID>${bands[band]}</NewSSID>` : ''}<NewWPAPassphrase>a-passphrase</NewWPAPassphrase><ResponseCode>000</ResponseCode>`)
  })
})

const realRequest = https.request
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)))
let plugHost
before(async () => {
  plugHost = `127.0.0.1:${await listen(adapter)}`
  const port = await listen(router)
  https.request = (options, cb) => http.request({ ...options, host: '127.0.0.1', port, agent: undefined }, cb)
})
after(() => { https.request = realRequest; adapter.close(); router.close() })
beforeEach(() => {
  uci = fresh(); air = ['Home', 'Headset', 'Visitors']; writes = 0; down = false; late = null
  bands = { '2.4': 'Home', '5g1': 'Headset', '5g2': 'Tom &amp; Jerry' }; silent = null; sent = []; bodies = []
})

const load = (guard, policy = {}) => Registry.load({
  site: { name: 'made up' }, paths: { root: process.cwd() }, policy: { confirmWrites: true, allowRestart: false, ...policy },
  devices: [
    { id: 'plug', driver: 'devolo-dlan', host: plugHost, password: 'x', wifi_key: 'a-new-passphrase', guard },
    { id: 'ap', driver: 'netgear-nighthawk', host: 'router.invalid', password: 'x', guard },
    { id: 'vpn', driver: 'tailscale', tailnet: 'made.up', apiKey: 'x', guard },
  ],
})
const none = { bands: [], ssids: [] }
const tryIt = (reg, ref, args = {}, confirm = true) => reg.invoke(ref, { dryRun: false, ...args }, { confirm })
const refused = async (reg, ref, args, words) => {
  await assert.rejects(tryIt(reg, ref, args), (e) => {
    assert.equal(e.code, 'GUARDED', `${ref}: ${e.code} ${e.message}`)
    assert.match(e.message, words)
    return true
  })
  assert.equal(writes, 0, `${ref} wrote to the adapter`)
  assert.deepEqual(sent, [], `${ref} wrote to the router`)
}
// A dry run passes the same guard and writes nothing, so it shows that a write is allowed without the wait for the radios.
const allowed = async (reg, ref, args) => assert.equal((await reg.invoke(ref, { ...args, dryRun: true }, { confirm: true })).result.mode, 'dry run')

test('adapter: a guarded name is refused in every write that would change it', async () => {
  const reg = await load({ bands: [], ssids: ['Headset'] })
  await refused(reg, 'plug.ssid.set', { ssid: 'Headset' }, /SSID "Headset"/)   // giving the name to others
  await refused(reg, 'plug.ssid.set', { ssid: 'Other' }, /SSID "Headset"/)     // taking it away
  await refused(reg, 'plug.key.set', {}, /SSID "Headset"/)
  uci.headset.disabled = '1'
  await refused(reg, 'plug.radios.enable', {}, /SSID "Headset"/)
  assert.deepEqual(uci, { ...fresh(), headset: { ...fresh().headset, disabled: '1' } })
})

test('adapter: a guarded guest network is not switched off', async () => {
  await refused(await load({ bands: [], ssids: ['Visitors'] }), 'plug.guest.set', { enabled: false }, /SSID "Visitors"/)
})

test('adapter: a guard does not stop what leaves the network alone', async () => {
  const headset = await load({ bands: [], ssids: ['Headset'] })
  await allowed(headset, 'plug.guest.set', { enabled: false })
  uci.home.disabled = '1'
  await allowed(headset, 'plug.radios.enable', {})
  uci.headset.key = 'a-new-passphrase'                                          // it already carries the new one
  await allowed(headset, 'plug.key.set', {})
  const visitors = await load({ bands: [], ssids: ['Visitors'] })
  await allowed(visitors, 'plug.ssid.set', { ssid: 'Other' })
  await allowed(visitors, 'plug.key.set', {})
})

test('adapter: every change takes the radios down, so a guarded band refuses all of them', async () => {
  const reg = await load({ bands: ['5'], ssids: [] })
  for (const [ref, args] of [['ssid.set', { ssid: 'Other' }], ['key.set', {}], ['guest.set', { enabled: false }], ['radios.enable', {}]]) {
    await refused(reg, `plug.${ref}`, args, /band "5" is guarded/)
  }
})

test('adapter: a name on air that no saved section carries counts as touched', async () => {
  air = ['Home', 'Old Headset']
  await refused(await load({ bands: [], ssids: ['Old Headset'] }), 'plug.key.set', {}, /SSID "Old Headset"/)
})

test('router: the name a band carries now is guarded, not only the one in the order', async () => {
  const reg = await load({ bands: [], ssids: ['Headset', 'Tom & Jerry'] })
  await refused(reg, 'ap.ssid.set', { band: '5g1', ssid: 'Other' }, /SSID "Headset"/)
  await refused(reg, 'ap.ssid.set', { band: '2.4', ssid: 'Headset' }, /SSID "Headset"/)
  await refused(reg, 'ap.radio.set', { band: '5g1', on: false }, /SSID "Headset"/)
  await refused(reg, 'ap.radio.set', { band: '5g2', on: false }, /SSID "Tom & Jerry"/)
  await refused(reg, 'ap.wlanform.apply', { overrides: { ssid: 'Other' } }, /SSID "Headset"/)
  await allowed(reg, 'ap.radio.set', { band: '2.4', on: false })
  await allowed(reg, 'ap.ssid.set', { band: '2.4', ssid: 'Other' })
})

test('router: a guarded band is refused by every write that can reach it', async () => {
  const reg = await load({ bands: ['5g1'], ssids: [] })
  await refused(reg, 'ap.radio.set', { band: '5g1', on: false }, /band "5g1" is guarded/)
  await refused(reg, 'ap.ssid.set', { band: '5g1', ssid: 'Other' }, /band "5g1" is guarded/)
  await refused(reg, 'ap.wlanform.apply', {}, /band "5g1" is guarded/)
  await refused(reg, 'ap.soap.send', { service: 'wlan', method: 'Set5GEnable', inner: '<NewEnable>0</NewEnable>' }, /band "5g1" is guarded/)
  await allowed(reg, 'ap.radio.set', { band: '2.4', on: false })
})

test('router: the SOAP probe only reads, and no spelling of it writes', async () => {
  const reg = await load(none)
  const off = '<NewEnable>0</NewEnable>'
  for (const args of [
    { service: 'wlan', method: 'Set5GEnable', inner: off },
    { service: 'wlan', method: 'GetInfo#Set5GEnable', inner: off },
    { service: 'urn:NETGEAR-ROUTER:service:WLANConfiguration:1#Set5GEnable', method: 'GetInfo', inner: off },
    { service: 'wlan', method: 'GetInfo', inner: `</M1:GetInfo><M1:Set5GEnable xmlns:M1="x">${off}</M1:Set5GEnable><M1:GetInfo>` },
  ]) await assert.rejects(reg.invoke('ap.soap.probe', args), { code: 'INPUT_INVALID' })
  assert.deepEqual(sent, [])
  assert.equal((await reg.invoke('ap.soap.probe', { service: 'wlan', method: 'GetInfo' })).result.ok, true)
})

test('what the device does not tell counts as guarded', async () => {
  silent = '2.4'
  await refused(await load({ bands: [], ssids: ['Headset'] }), 'ap.radio.set', { band: '2.4', on: false }, /does not say what one of these networks is called/)
  uci.radio0.hwmode = undefined
  await refused(await load({ bands: ['5'], ssids: [] }), 'plug.guest.set', { enabled: false }, /is guarded|does not say which band/)
  uci = fresh()
  const reg = await load({ bands: [], ssids: ['Headset'] })
  down = true
  await refused(reg, 'plug.guest.set', { enabled: false }, /cannot read which networks guest\.set would change/)
})

test('a guarded name the device does not show refuses every Wi-Fi write', async () => {
  const lost = /the guard names SSID "[^"]+", which the device does not show/
  await refused(await load({ bands: [], ssids: ['Hedset'] }), 'plug.guest.set', { enabled: false }, lost)       // a typing mistake
  await refused(await load({ bands: [], ssids: ['Visitors'] }), 'ap.radio.set', { band: '2.4', on: false }, lost) // a guest network the router driver cannot see
  bands['5g1'] = '<![CDATA[Headset]]>'
  await refused(await load({ bands: [], ssids: ['Headset'] }), 'ap.radio.set', { band: '5g1', on: false }, lost)
  bands['5g1'] = ''
  await refused(await load({ bands: [], ssids: ['Headset'] }), 'ap.radio.set', { band: '5g1', on: false }, /does not say what one of these networks is called/)
})

test('adapter: half an answer does not open the guard', async () => {
  const headset = await load({ bands: [], ssids: ['Headset'] })
  late = fresh(); delete late.headset                                           // the first read lacks it, the second has it
  await refused(headset, 'plug.key.set', {}, /SSID "Headset"/)
  late = {}
  await refused(headset, 'plug.key.set', {}, /it lists no radio/)
  const five = await load({ bands: ['5'], ssids: [] })
  delete uci.radio1
  await refused(five, 'plug.guest.set', { enabled: false }, /names band "5", which the device does not show/)
  uci = fresh(); uci.radio0.hwmode = 'auto'
  await refused(await load({ bands: ['2.4'], ssids: [] }), 'plug.guest.set', { enabled: false }, /does not say which band/)
  uci = fresh(); air = ['Home', undefined, 'Visitors']                          // on air, but without its name
  await refused(headset, 'plug.guest.set', { enabled: false }, /does not say what one of these networks is called/)
})

test('adapter: a radio that is switched on brings its guarded network on air, so that is refused', async () => {
  uci.radio1.disabled = '1'
  const headset = await load({ bands: [], ssids: ['Headset'] })
  await refused(headset, 'plug.radios.enable', {}, /SSID "Headset" is guarded/)
  await allowed(headset, 'plug.guest.set', { enabled: false })                  // this one leaves the radio off
  uci = fresh(); uci.radio0.disabled = '1'
  await refused(await load({ bands: [], ssids: ['Visitors'] }), 'plug.ssid.set', { ssid: 'Other' }, /SSID "Visitors" is guarded/)
  await allowed(headset, 'plug.radios.enable', {})                              // the other radio
})

test('router: a name is sent as text, so it cannot spell a guarded one or reach the passphrase', async () => {
  const reg = await load({ bands: [], ssids: ['Headset'] })
  await tryIt(reg, 'ap.ssid.set', { band: '2.4', ssid: 'Headse&#116;' })
  await tryIt(reg, 'ap.ssid.set', { band: '2.4', ssid: 'a</NewSSID><NewWPAPassphrase>12' })
  const names = bodies.filter((b) => b.includes('<NewSSID>'))
  assert.equal(names.length, 2)
  assert.match(names[0], /<NewSSID>Headse&amp;#116;<\/NewSSID>/)
  for (const b of names) assert.equal(b.match(/<NewWPAPassphrase>[^<]*/g).join(), '<NewWPAPassphrase>a-passphrase')
})

test('a band name the driver does not know refuses instead of protecting nothing', async () => {
  const reg = await load({ bands: ['5GHz'], ssids: [] })
  await refused(reg, 'plug.guest.set', { enabled: false }, /names band "5GHz", which this driver does not know \(2\.4, 5\)/)
  await refused(reg, 'ap.radio.set', { band: '2.4', on: false }, /names band "5GHz"/)
  await allowed(reg, 'vpn.local.exitnode.set', { node: null })                  // no Wi-Fi in it
})

test('every write says what it touches, and one that does not is refused on a guarded device', async () => {
  const reg = await load(none)
  const list = reg.listCapabilities({ kind: 'write' }).map(({ ref }) => reg.capability(ref))
  assert.equal(list.length, 11)
  for (const cap of list) assert.equal(typeof cap.touches, 'function', `${cap.ref} does not say what it touches`)

  const { writeFileSync, mkdtempSync, rmSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const path = await import('node:path')
  const dir = mkdtempSync(path.join(tmpdir(), 'argus-guard-'))
  const file = path.join(dir, 'silent.mjs')
  const core = new URL('../src/core/driver.mjs', import.meta.url).href
  writeFileSync(file, `import { defineDriver, defineCapability } from ${JSON.stringify(core)}
export default defineDriver({ type: 'silent', create: () => ({ capabilities: [defineCapability({ name: 'x.set', kind: 'write', run: async () => ({ mode: 'ran' }) })] }) })`)
  const one = (guard) => Registry.load({ site: {}, paths: { root: dir }, policy: { confirmWrites: true }, devices: [{ id: 'own', driver: './silent.mjs', guard }] })
  try {
    await refused(await one({ bands: [], ssids: ['Headset'] }), 'own.x.set', {}, /x\.set does not say which networks it changes/)
    assert.equal((await tryIt(await one(none), 'own.x.set')).result.mode, 'ran')
  } finally { rmSync(dir, { recursive: true, force: true }) }
  assert.equal(defineCapability({ name: 'y', kind: 'read', run() {} }).touches, null)
})

test('no write runs without a confirmation', async () => {
  const reg = await load(none)
  const args = {
    'plug.ssid.set': { ssid: 'Other' }, 'plug.guest.set': { enabled: false }, 'ap.radio.set': { band: '2.4', on: false },
    'ap.ssid.set': { band: '2.4', ssid: 'Other' }, 'ap.soap.send': { service: 'wlan', method: 'SetEnable' },
    'vpn.routes.approve': { deviceId: 'd', routes: [] }, 'vpn.local.exitnode.set': { node: null }, 'vpn.ssh.exitnode.set': { host: 'h.invalid', node: null },
  }
  for (const { ref } of reg.listCapabilities({ kind: 'write' })) await assert.rejects(tryIt(reg, ref, args[ref], false), { code: 'CONFIRM_REQUIRED' }, ref)
  assert.equal(writes, 0)
  assert.deepEqual(sent, [])
})

test('control: without a guard a confirmed write goes through', async () => {
  const reg = await load(none)
  assert.equal((await tryIt(reg, 'ap.radio.set', { band: '5g1', on: false })).result.mode, 'applied')
  assert.deepEqual(sent, ['Set5GEnable'])
  assert.equal((await tryIt(reg, 'plug.ssid.set', { ssid: 'Other' })).result.mode, 'applied')
  assert.equal(uci.headset.ssid, 'Other')
  assert.equal(uci.guest.ssid, 'Visitors')
})
