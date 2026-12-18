/* Spec 072-07 baseline: the same page as scripts.js, with stock aem-martech (adobe-rnd/aem-martech @ 1aa3dee) and
 * the same pinned Alloy 2.31.1 running on the main thread instead of the Airlock library. Same WebSDK and martech
 * config, same consent, same phase wiring, same reserved boxes (sized and prehidden before the first paint, 3s
 * backstop). Stock aem-martech leaves named-scope html-content-items to project code, so the fill below does that. */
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
  DEMO_CONSENT,
  MARTECH_CONFIG,
  RESERVE_CONFIG,
  WEB_SDK_CONFIG,
} from './demo-config.js';
// Stock aem-martech README step 2: a static top-level import, so the plugin is fetched with this module graph.
import * as martech from '../plugins/martech/src/index.js';

if (window.trustedTypes && window.trustedTypes.createPolicy) {
  window.trustedTypes.createPolicy('default', {
    createHTML: (input) => input,
    createScriptURL: (input) => input,
    createScript: (input) => input,
  });
}

window.__demo = { events: [], variant: 'direct' };
const rec = (name) => window.__demo.events.push({ name, t: performance.now() });

const HTML_ITEM = 'https://ns.adobe.com/personalization/html-content-item';
const PREHIDE_BACKSTOP_MS = 3000;

function decorateMain(main) {
  decorateIcons(main);
  decorateSections(main);
  decorateBlocks(main);
}

// Mirrors the Airlock reserve (adapters/eds/dom.js reserveSpace): min-height = max-height, clip, prehide, backstop.
function reserveBoxes() {
  const boxes = {};
  for (const { scope, selector, minHeight } of RESERVE_CONFIG.connectors[0].placements) {
    const el = document.querySelector(selector);
    if (!el) continue;
    el.style.minHeight = `${minHeight}px`;
    el.style.maxHeight = `${minHeight}px`;
    el.style.overflow = 'clip';
    el.style.visibility = 'hidden';
    const reveal = () => { el.style.visibility = 'visible'; };
    setTimeout(reveal, PREHIDE_BACKSTOP_MS);
    boxes[scope] = { el, reveal };
  }
  return boxes;
}

function fillBoxes(boxes, response) {
  for (const p of (response && response.propositions) || []) {
    const box = boxes[p.scope];
    const item = box && p.items.find((i) => i.schema === HTML_ITEM && i.data && typeof i.data.content === 'string');
    if (!item || box.el.hasAttribute('data-airlock-filled')) continue;
    box.el.innerHTML = item.data.content;
    // Same marker as the Airlock fill, so the offer block skips its control decoration identically.
    box.el.setAttribute('data-airlock-filled', '1');
    box.reveal();
  }
}

async function loadMartechEager() {
  const boxes = reserveBoxes();
  rec('direct:reserve');
  await martech.initMartech(WEB_SDK_CONFIG, MARTECH_CONFIG);
  rec('direct:init');
  await martech.updateUserConsent(DEMO_CONSENT);
  const response = await martech.martechEager();
  fillBoxes(boxes, response);
  rec('direct:eager');
  return martech;
}

async function loadEager(doc) {
  document.documentElement.lang = 'en';
  decorateTemplateAndTheme();
  const main = doc.querySelector('main');
  if (!main) return undefined;
  decorateMain(main);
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
      rec('direct:lazy');
    } catch (e) {
      window.__demo.martechFailed = String(e);
    }
  }
}

function loadDelayed(martech) {
  if (window.hlx.rum && window.hlx.rum.sampleRUM) window.hlx.rum.sampleRUM.enhance();
  if (martech) setTimeout(() => martech.martechDelayed(), 3000);
}

async function loadPage() {
  const martech = await loadEager(document);
  await loadLazy(document, martech);
  loadDelayed(martech);
  window.__demo.done = true;
}

loadPage();
