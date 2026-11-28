# Vendored code

- `jsqr.js` — [jsQR](https://github.com/cozmo/jsQR) 1.4.0 (Apache-2.0), bundled to a single ES module with
  `esbuild node_modules/jsqr/dist/jsQR.js --bundle --format=esm --minify`.
  Loaded lazily, only when a QR code has to be decoded and the browser has no native `BarcodeDetector`.
