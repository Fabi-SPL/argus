// Which ways lead to a write without the guard or without the confirmation? A made-up driver counts what
// reaches it, the config comes from a temporary folder, and the hub listens on 127.0.0.1 only.
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { loadConfig } from '../src/core/config.mjs'
import { Registry } from '../src/core/registry.mjs'
import { createHub } from '../src/hub/server.mjs'
import speedport from '../src/drivers/telekom-speedport.mjs'
import tailscale from '../src/drivers/tailscale.mjs'

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'argus-doors-'))
const config = (device = {}, policy) => {
  fs.writeFileSync(path.join(root, 'argus.config.json'), JSON.stringify({ devices: [{ id: 'plug', driver: './counting.mjs', ...device }], ...(policy ? { policy } : {}) }))
  return { root }
}
globalThis.reached = 0
before(() => {
  const core = new URL('../src/core/driver.mjs', import.meta.url).href
  fs.writeFileSync(path.join(root, 'counting.mjs'), `import { defineDriver, defineCapability } from ${JSON.stringify(core)}
export default defineDriver({ type: 'counting', create: () => ({ capabilities: [defineCapability({ name: 'x.set', kind: 'write', touches: () => [], run: async () => { globalThis.reached += 1; return { mode: 'ran' } } })] }) })`)
  fs.writeFileSync(path.join(root, 'odd.mjs'), "export default { type: 'odd', requires: [], bands: [], create: () => ({ capabilities: [{ name: 'x.set', kind: 'Write', run: async () => 1 }] }) }")
})
after(() => fs.rmSync(root, { recursive: true, force: true }))

test('a guard that would not be read stops the program at the start', () => {
  for (const device of [
    { guard: { ssid: ['Headset'] } }, { guard: { band: ['5'] } }, { guard: { SSIDs: ['Headset'] } }, { guard: ['Headset'] }, { guard: 'Headset' },
    { guards: { ssids: ['Headset'] } }, { Guard: { ssids: ['Headset'] } }, { guard: { ssids: 'Headset' } }, { guard: { ssids: [{ name: 'Headset' }] } }, { guard: { ssids: [''] } },
  ]) assert.throws(() => loadConfig(config(device)), { code: 'CONFIG_INVALID' }, JSON.stringify(device))
  const kept = loadConfig(config({ guard: { '//why': 'a note', bands: [5], ssids: null } })).devices[0].guard
  assert.deepEqual(kept, { bands: ['5'], ssids: [] })
  assert.deepEqual(loadConfig(config()).devices[0].guard, { bands: [], ssids: [] })
})

test('only true or false decides about the confirmation', () => {
  for (const confirmWrites of [null, 0, '', 'false']) assert.throws(() => loadConfig(config({}, { confirmWrites })), { code: 'CONFIG_INVALID' })
  assert.equal(loadConfig(config({}, {})).policy.confirmWrites, true)
  assert.equal(loadConfig(config({}, { confirmWrites: false })).policy.confirmWrites, false)
})

test('a driver whose capability has no known kind does not load', async () => {
  await assert.rejects(Registry.load(loadConfig(config({ driver: './odd.mjs' }))), { code: 'DRIVER_UNKNOWN' })
})

test('the hub takes an order from its own page or a program, not from another web page', async () => {
  const { server } = await createHub(config({}, { hubHosts: ['argus.home'] }))
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const { port } = server.address()
  const ask = (headers, method = 'POST', url = '/api/invoke') => new Promise((resolve, reject) => {
    const q = http.request({ host: '127.0.0.1', port, path: url, method, headers }, (s) => { s.resume(); s.on('end', () => resolve(s.statusCode)) })
    q.on('error', reject)
    q.end(method === 'POST' ? JSON.stringify({ ref: 'plug.x.set', confirm: true }) : undefined)
  })
  const json = { 'Content-Type': 'application/json' }
  try {
    assert.equal(await ask({ 'Content-Type': 'text/plain', Origin: 'http://127.0.0.1:1' }), 403)
    assert.equal(await ask({ ...json, Origin: 'http://127.0.0.1:1' }), 403)
    assert.equal(await ask({ ...json, Origin: 'null' }), 403)
    assert.equal(await ask({ 'Content-Type': 'text/plain' }), 403)
    assert.equal(await ask({ ...json, Host: `other.example:${port}` }), 403)
    assert.equal(await ask({ ...json, Host: `other.example:${port}`, Origin: `http://other.example:${port}` }), 403)
    assert.equal(await ask({ Host: `other.example:${port}` }, 'GET', '/api/site'), 403)
    assert.equal(globalThis.reached, 0)
    assert.equal(await ask({ ...json, Origin: `http://127.0.0.1:${port}` }), 200)                           // its own page
    assert.equal(await ask({ ...json, Host: `localhost:${port}`, Origin: `http://localhost:${port}` }), 200)
    assert.equal(await ask({ ...json, Host: 'argus.home', Origin: 'https://argus.home' }), 200)            // a proxy named in the config
    assert.equal(await ask(json), 200)                                                                     // a program
    assert.equal(globalThis.reached, 4)
    assert.equal(await ask({}, 'GET', '/api/site'), 200)
  } finally { server.close() }
})

test('a probe takes a name, not an address with an order in it', () => {
  const input = (driver, name) => driver.create({ id: 'd', host: 'h.invalid', password: 'x', tailnet: 'made.up', apiKey: 'x' }, { policy: {}, site: {} }).capabilities.find((c) => c.name === name).input
  const pages = input(speedport, 'pages.discover')
  assert.equal(pages.safeParse({ pages: ['WLANBasic.json?use_wlan=0&x='] }).success, false)
  assert.equal(pages.safeParse({}).success, true)
  const client = input(tailscale, 'webclient.probe')
  for (const address of ['127.0.0.1/relay/0?turn=off#', 'user@host', 'a b', '']) assert.equal(client.safeParse({ address }).success, false, address)
  for (const address of ['100.64.0.1', 'my-laptop', 'my-laptop.tail1234.ts.net', '[fd7a:115c:a1e0::1]']) assert.equal(client.safeParse({ address }).success, true, address)
})
