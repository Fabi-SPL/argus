// The single dispatch path. Every capability on every device is reached through registry.invoke(),
// and both transports — the MCP server and the hub's HTTP API — are thin wrappers over exactly this
// call. That is deliberate and it is the one structural rule in Argus: the web UI cannot do anything
// an agent cannot do, and an agent cannot do anything the UI cannot, because there is no second way
// in. Permission checks, guards and redaction live here, so no transport can forget them.

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { fail, ArgusError } from './errors.mjs'
import { redact } from './redact.mjs'
import { requireConfig, KINDS } from './driver.mjs'

const BUILTIN_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'drivers')

async function importDriver(spec, root) {
  // "./local-driver.mjs" or an absolute path loads from disk; a bare name is a built-in, which may be
  // a single file or a directory when the vendor needs more than one protocol client
  const candidates = /^\.{1,2}[/\\]|^[/\\]|^[A-Za-z]:/.test(spec)
    ? [path.resolve(root, spec)]
    : [path.join(BUILTIN_DIR, `${spec}.mjs`), path.join(BUILTIN_DIR, spec, 'index.mjs')]

  const errors = []
  for (const file of candidates) {
    if (!fs.existsSync(file)) { errors.push(`${file} (not found)`); continue }
    try {
      const mod = await import(pathToFileURL(file).href)
      return mod.default ?? mod.driver
    } catch (e) { errors.push(`${file}: ${e.message}`) }
  }
  fail('DRIVER_UNKNOWN', `cannot load driver "${spec}"`, { driver: spec, tried: errors })
}

export class Registry {
  #devices = new Map()

  constructor(config) { this.config = config }

  static async load(config) {
    const reg = new Registry(config)
    for (const device of config.devices) {
      const driver = await importDriver(device.driver, config.paths.root)
      if (!driver) fail('DRIVER_UNKNOWN', `driver "${device.driver}" exports no default`, { device: device.id })
      requireConfig(device, driver.requires)

      const instance = driver.create(device, { policy: config.policy, site: config.site })
      const caps = new Map()
      for (const cap of instance.capabilities ?? []) {
        if (!KINDS.includes(cap.kind)) fail('DRIVER_UNKNOWN', `capability "${cap.name}" has kind "${cap.kind}", expected one of ${KINDS.join(', ')}`, { device: device.id })
        if (cap.kind === 'restart' && !config.policy.allowRestart) continue
        caps.set(cap.name, cap)
      }
      reg.#devices.set(device.id, { device, driver, instance, caps })
    }
    return reg
  }

  listDevices() {
    return [...this.#devices.values()].map(({ device, driver, caps }) => ({
      id: device.id,
      title: device.title ?? driver.title,
      role: device.role ?? null,
      driver: driver.type,
      vendor: driver.vendor,
      guard: device.guard,
      capabilities: [...caps.keys()],
    }))
  }

  listCapabilities({ kind } = {}) {
    const out = []
    for (const { device, caps } of this.#devices.values()) {
      for (const cap of caps.values()) {
        if (kind && cap.kind !== kind) continue
        out.push({ ref: `${device.id}.${cap.name}`, device: device.id, name: cap.name, title: cap.title, kind: cap.kind })
      }
    }
    return out
  }

  /** The capability definition itself — schema, kind, title — without running it. */
  capability(ref) {
    const { entry, cap } = this.#resolve(ref)
    return { ...cap, device: entry.device.id, ref }
  }

  /** "gateway.wifi.read" → the device id is everything before the first dot. */
  #resolve(ref) {
    const dot = String(ref).indexOf('.')
    if (dot < 1) fail('CAPABILITY_UNKNOWN', `"${ref}" is not a capability reference — expected "<device>.<capability>"`)
    const deviceId = ref.slice(0, dot)
    const capName = ref.slice(dot + 1)
    const entry = this.#devices.get(deviceId)
    if (!entry) fail('DEVICE_UNKNOWN', `no device "${deviceId}" in this config`, { known: [...this.#devices.keys()] })
    const cap = entry.caps.get(capName)
    if (!cap) fail('CAPABILITY_UNKNOWN', `device "${deviceId}" has no capability "${capName}"`, { known: [...entry.caps.keys()] })
    return { entry, cap }
  }

  /**
   * Compares the guard with the networks a write will change, before anything is written. The driver
   * reads those from the device, because the arguments alone do not name them. Whatever cannot be
   * told counts as guarded: a refused write costs a minute, a wrong one can cost the connection.
   */
  async #checkGuard({ device, driver }, cap, args) {
    const bands = (device.guard?.bands ?? []).map(String)
    const ssids = (device.guard?.ssids ?? []).map(String)
    if (!bands.length && !ssids.length) return
    const refuse = (why) => fail('GUARDED', `${device.id}: ${why}`, { device: device.id, guard: device.guard })
    const unsure = (why) => refuse(`${why}. This device has a guard, so nothing was written`)

    if (!cap.touches) unsure(`${cap.name} does not say which networks it changes`)
    let touched
    try { touched = await cap.touches(args) }
    catch (e) { unsure(`cannot read which networks ${cap.name} would change (${e.message})`) }
    if (!Array.isArray(touched)) unsure(`${cap.name} does not say which networks it changes`)
    if (!touched.length) return

    const rows = (key) => touched.filter((t) => t && typeof t === 'object' && key in t)
    const changed = (key) => rows(key).filter((t) => !t.stays)
    const told = (v) => (typeof v === 'string' && v !== '') || typeof v === 'number'
    const shown = (key, name) => rows(key).some((t) => String(t[key]) === name)

    const band = bands.find((b) => changed('band').some((t) => String(t.band) === b))
    if (band !== undefined) refuse(`band "${band}" is guarded in this config and will not be written`)
    const ssid = ssids.find((n) => changed('ssid').some((t) => String(t.ssid) === n))
    if (ssid !== undefined) refuse(`SSID "${ssid}" is guarded in this config and will not be written`)
    if (bands.length && changed('band').some((t) => !told(t.band))) unsure('the device does not say which band one of these networks is on')
    if (ssids.length && changed('ssid').some((t) => !told(t.ssid))) unsure('the device does not say what one of these networks is called')
    // A guarded name that is nowhere on the device protects nothing: a typing mistake, a network this
    // driver cannot see, half an answer. Nobody can tell which, so it stops the write as well.
    const strange = bands.find((b) => !driver.bands.includes(b))
    if (strange !== undefined) unsure(`the guard names band "${strange}", which this driver does not know (${driver.bands.join(', ') || 'it has none'})`)
    const lostBand = bands.find((b) => !shown('band', b))
    if (lostBand !== undefined) unsure(`the guard names band "${lostBand}", which the device does not show`)
    const lost = ssids.find((n) => !shown('ssid', n))
    if (lost !== undefined) unsure(`the guard names SSID "${lost}", which the device does not show`)
  }

  async invoke(ref, args = {}, { confirm = false } = {}) {
    const { entry, cap } = this.#resolve(ref)
    const { device, instance } = entry

    let input = args
    if (cap.input) {
      const parsed = cap.input.safeParse(args ?? {})
      if (!parsed.success) {
        fail('INPUT_INVALID', `bad arguments for ${ref}`, { issues: parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`) })
      }
      input = parsed.data
    }

    const mutating = cap.kind === 'write' || cap.kind === 'restart'
    if (mutating && this.config.policy.confirmWrites && confirm !== true) {
      fail('CONFIRM_REQUIRED', `${ref} changes device state — re-issue with confirm: true`, { ref, kind: cap.kind })
    }
    if (mutating) await this.#checkGuard(entry, cap, input)

    const started = Date.now()
    try {
      const result = await cap.run(input, { device, instance, registry: this, policy: this.config.policy })
      return { ref, kind: cap.kind, ms: Date.now() - started, result: redact(result) }
    } catch (e) {
      if (e instanceof ArgusError) throw e
      fail('DEVICE_REFUSED', `${ref} failed: ${e.message}`, { ref, device: device.id })
    }
  }

  /** Reachability + identity for every device, in parallel, never throwing. */
  async probeAll() {
    const entries = [...this.#devices.values()]
    return Promise.all(entries.map(async ({ device, driver, instance }) => {
      const started = Date.now()
      try {
        const r = await instance.probe()
        return { id: device.id, title: device.title ?? driver.title, driver: driver.type, ms: Date.now() - started, ...redact(r) }
      } catch (e) {
        return { id: device.id, title: device.title ?? driver.title, driver: driver.type, ms: Date.now() - started, ok: false, error: e.message }
      }
    }))
  }
}
