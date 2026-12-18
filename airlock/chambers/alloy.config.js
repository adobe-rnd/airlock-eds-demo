/* ADR-0074 071-81 rig — same-origin stand-in for airlock/chambers/alloy.config.js. The chamber loads
 * it as the SECOND importScripts call (after the bundle) through its cached Trusted Types policy. */
self.defineChamberConfig({});
