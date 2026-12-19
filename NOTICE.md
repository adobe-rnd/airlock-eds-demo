# Notices

`scripts/airlock/alloy.min.js` is the Adobe Experience Platform Web SDK (Alloy) 2.31.1, copyright Adobe, licensed
under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). The licence header is kept in the
file. It is pinned by SHA-256 at build time in `build.mjs` of ramboz/airlockjs.

`scripts/aem.js` and the page scaffolding come from the AEM boilerplate (Apache-2.0, Adobe). The scripts of this site
(including `scripts/aem.js`, the blocks and `plugins/martech/src/index.js`) are served minified, and minification
strips their source comments; the unminified sources and their licence headers are in ramboz/airlockjs under
`demos/eds-target/`. The other files under `scripts/airlock/` are built from ramboz/airlockjs.

`plugins/martech/src/index.js` and `plugins/martech/src/acdl.min.js` are adobe-rnd/aem-martech at commit
1aa3dee3c4791636efa9ad2994342f861c8e149b (`index.js` served minified; Apache-2.0, Adobe; acdl.min.js is the Adobe Client Data Layer, Apache-2.0),
pinned by SHA-256. `plugins/martech/src/alloy.min.js` is the same pinned Alloy 2.31.1 as `scripts/airlock/alloy.min.js`.
