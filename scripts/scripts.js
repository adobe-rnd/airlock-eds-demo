/* aem-boilerplate scripts.js (same template as probes/eds-testbed @ d75bfd2), wired for the aem-martech-style
 * calls served by the Airlock martech library: initMartech + martechEager in loadEager, martechLazy in loadLazy,
 * martechDelayed in loadDelayed. Alloy runs in the chamber, off the main thread. */
import {
  decorateIcons,
  decorateSections,
  decorateBlocks,
  decorateTemplateAndTheme,
  waitForFirstImage,
  loadSection,
  loadSections,
  loadCSS,
} from './aem.js';
import {
  AIRLOCK_URLS,
  DEMO_CONSENT,
  MARTECH_CONFIG,
  RESERVE_CONFIG,
  WEB_SDK_CONFIG,
} from './demo-config.js';

// The page CSP requires Trusted Types; as in the testbed, a pass-through default policy stands in for a site's own.
if (window.trustedTypes && window.trustedTypes.createPolicy) {
  window.trustedTypes.createPolicy('default', {
    createHTML: (input) => input,
    createScriptURL: (input) => input,
    createScript: (input) => input,
  });
}

window.__demo = { events: [] };
const rec = (name) => window.__demo.events.push({ name, t: performance.now() });

function decorateMain(main) {
  decorateIcons(main);
  decorateSections(main);
  decorateBlocks(main);
}

async function loadMartechEager() {
  const [{ reservePersonalization }, martech] = await Promise.all([
    import(`${window.hlx.codeBasePath}/scripts/airlock/reserve-personalization.js`),
    import(`${window.hlx.codeBasePath}/scripts/airlock/martech.js`),
  ]);
  // Synchronous: sizes and prehides the hero box before the first paint; the handles go to initMartech.
  const { reservedPlacements } = reservePersonalization(RESERVE_CONFIG);
  rec('airlock:reserve');
  await martech.initMartech(WEB_SDK_CONFIG, {
    ...MARTECH_CONFIG,
    airlock: { ...AIRLOCK_URLS, reservedPlacements },
  });
  rec('airlock:init');
  await martech.updateUserConsent(DEMO_CONSENT);
  await martech.martechEager();
  rec('airlock:eager');
  return martech;
}

// OpTel variant (spec 072-04): airlock bootHelixRum by default, stock sampleRUM with ?rum=stock. Its own try:
// a RUM failure never touches the page or martech.
async function bootOptel() {
  if (window.__demoRumVariant !== 'airlock') return;
  try {
    const { bootHelixRum } = await import(`${window.hlx.codeBasePath}/scripts/airlock/eds.js`);
    window.__demo.rum = bootHelixRum();
    rec('airlock:rum');
  } catch (e) {
    window.__demo.rumFailed = String(e);
    console.warn('airlock RUM boot failed (page unaffected):', e);
  }
}

async function loadEager(doc) {
  document.documentElement.lang = 'en';
  decorateTemplateAndTheme();
  const main = doc.querySelector('main');
  if (!main) return undefined;
  decorateMain(main);
  bootOptel();
  let martech;
  try {
    martech = await loadMartechEager();
    window.__demo.martech = martech;
  } catch (e) {
    window.__demo.martechFailed = String(e);
    console.warn('martech failed (page unaffected):', e);
  }
  doc.body.classList.add('appear');
  rec('body:appear');
  await loadSection(main.querySelector('.section'), waitForFirstImage);
  return martech;
}

async function loadLazy(doc, martech) {
  const main = doc.querySelector('main');
  await loadSections(main);
  loadCSS(`${window.hlx.codeBasePath}/styles/lazy-styles.css`);
  if (martech) {
    try {
      await martech.martechLazy();
      rec('airlock:lazy');
    } catch (e) {
      window.__demo.martechFailed = String(e);
    }
  }
}

function loadDelayed(martech) {
  // Stock variant: the boilerplate loads the RUM enhancer here (airlock does not load it; see README).
  if (window.__demoRumVariant === 'stock' && window.hlx.rum && window.hlx.rum.sampleRUM) {
    window.hlx.rum.sampleRUM.enhance();
  }
  if (martech) setTimeout(() => martech.martechDelayed(), 3000);
}

async function loadPage() {
  const martech = await loadEager(document);
  await loadLazy(document, martech);
  loadDelayed(martech);
  window.__demo.done = true;
}

loadPage();
