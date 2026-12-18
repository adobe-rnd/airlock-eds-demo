# Airlock EDS Target demo (hosted)

Generated output. Do not edit by hand: it is rebuilt from [ramboz/airlockjs](https://github.com/ramboz/airlockjs)
(`demos/eds-target/generate-hosted.mjs`, spec 072 slice 06). The `.airlock-generated` file records the source commit.

Open https://main--airlock-eds-demo--adobe-rnd.aem.page/index.html

- `/index.html?audience=vip` matches the Target XT audience and shows the VIP offer.
- `/index.html?rum=stock` runs the stock OpTel path instead of the Airlock one.
- `/direct.html` is the performance baseline (spec 072 slice 07): the same page with stock aem-martech and the same
  Alloy running on the main thread, no Airlock.
- The page is served from the code bus (a static `index.html` in the repo); no authored content is involved.
- The page sends requests to an Adobe test datastream and, on about 1 load in 100, telemetry to ot.aem.live.
