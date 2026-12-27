// The driver contract. A driver is one file that knows how to talk to one family of devices, and
// nothing else in Argus knows anything about that family — every protocol crime a consumer router
// commits (SOAP over a self-signed cert, ubus JSON-RPC, a form POST whose hidden fields the page's
// own JavaScript fills in) is confined to the driver that needs it.
//
// A driver exports a default object:
//
//   export default defineDriver({
//     type: 'my-router',                       // matches "driver" in argus.config.json
//     title: 'My Router (AC1200 series)',
//     vendor: 'Acme',
//     requires: ['host', 'password'],          // config keys that must be present
//     optional: ['user'],
//     bands: ['2.4', '5'],                     // the names a guard may use for this device's bands
//     create(device, ctx) {                    // device = the resolved config entry
//       return {
//         async probe() { return { ok: true, identity: { model, firmware } } },
//         capabilities: [ ... ],
//       }
//     },
//   })
//
// and each capability is:
//
//   defineCapability({
//     name: 'wifi.read',                       // dotted, stable, lowercase
//     title: 'Read wireless state',
//     kind: 'read',                            // read | write | diagnose | restart
//     input: z.object({}),                     // zod schema; validated before run() is called
//     touches: async (args) => [{ band, ssid }],      // every write needs it, see below
//     async run(args, ctx) { ... },
//   })
//
// `kind` is the whole permission model. `read` and `diagnose` run freely. `write` needs an explicit
// confirm from the caller when policy.confirmWrites is on, and `restart` is hidden entirely unless
// policy.allowRestart is on. That is the only place risk is decided — a driver never asks.
//
// `touches` answers one question for the guard: which networks will this write change? List each one
// by the name it carries now and, for a rename, also by the name it would get. Read that from the
// device, because the arguments do not say it: "rename every network" names none of them. Use null
// for a band or a name the device does not tell, and return [] for a write that changes no Wi-Fi.
// List the networks it leaves alone as well, with `stays: true`. A guarded name that is in no row is
// not on the device, and then nobody can say what the guard was meant to protect.
// On a device with a guard, a write without `touches` is refused.

import { fail } from './errors.mjs'

export const KINDS = ['read', 'diagnose', 'write', 'restart']

export function defineCapability(cap) {
  if (!cap.name) fail('DRIVER_UNKNOWN', 'capability has no name')
  if (!KINDS.includes(cap.kind)) fail('DRIVER_UNKNOWN', `capability "${cap.name}" has kind "${cap.kind}", expected one of ${KINDS.join(', ')}`)
  if (typeof cap.run !== 'function') fail('DRIVER_UNKNOWN', `capability "${cap.name}" has no run()`)
  return { title: cap.name, input: null, touches: null, ...cap }
}

export function defineDriver(driver) {
  if (!driver.type) fail('DRIVER_UNKNOWN', 'driver has no type')
  if (typeof driver.create !== 'function') fail('DRIVER_UNKNOWN', `driver "${driver.type}" has no create()`)
  return { requires: [], optional: [], vendor: null, bands: [], ...driver }
}

/** Shared by every driver so a missing host or password fails identically across vendors. */
export function requireConfig(device, keys) {
  const missing = keys.filter((k) => device[k] === undefined || device[k] === null || device[k] === '')
  if (missing.length) {
    fail('CONFIG_INVALID', `device "${device.id}" is missing required config: ${missing.join(', ')}`,
      { device: device.id, missing })
  }
}
