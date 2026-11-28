// QR decoding: native BarcodeDetector when available, jsQR (lazy) otherwise.
let detectorPromise;
function nativeDetector() {
  detectorPromise ??= (async () => {
    try {
      if (!('BarcodeDetector' in globalThis)) return null;
      const formats = await BarcodeDetector.getSupportedFormats();
      return formats.includes('qr_code') ? new BarcodeDetector({ formats: ['qr_code'] }) : null;
    } catch { return null; }
  })();
  return detectorPromise;
}

let jsqrPromise;
const loadJsQR = () => (jsqrPromise ??= import('../vendor/jsqr.js').then((m) => m.default));

let canvas;
function imageData(source, w, h, maxSide) {
  const scale = Math.min(1, maxSide / Math.max(w, h));
  const cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(h * scale));
  canvas ??= document.createElement('canvas');
  canvas.width = cw;
  canvas.height = ch;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  // White backdrop so transparent PNGs decode.
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, cw, ch);
  ctx.drawImage(source, 0, 0, cw, ch);
  return ctx.getImageData(0, 0, cw, ch);
}

/** Decode one frame/bitmap. `sizes` are the max side lengths tried with jsQR. */
export async function decode(source, w, h, sizes = [1000, 500, 1800]) {
  const det = await nativeDetector();
  if (det) {
    try {
      const found = await det.detect(source);
      if (found.length) return found.map((f) => f.rawValue).filter(Boolean);
    } catch { /* fall back */ }
  }
  const jsQR = await loadJsQR();
  for (const size of sizes) {
    if (size > 1000 && Math.max(w, h) <= 1000) continue;
    const img = imageData(source, w, h, size);
    const r = jsQR(img.data, img.width, img.height);
    if (r?.data) return [r.data];
  }
  return [];
}

export async function decodeBlob(blob) {
  const bmp = await createImageBitmap(blob);
  try {
    return await decode(bmp, bmp.width, bmp.height);
  } finally {
    bmp.close?.();
  }
}

/**
 * Live camera scanner. Resolves nothing; calls onResult(text[]) until stop() is called.
 * @returns {Promise<() => void>} stop function
 */
export async function startScanner(video, onResult) {
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: false,
    video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } },
  });
  let stopped = false;
  let timer;
  const stop = () => {
    stopped = true;
    clearTimeout(timer);
    stream.getTracks().forEach((t) => t.stop());
    video.srcObject = null;
  };
  try {
    video.srcObject = stream;
    await video.play();
  } catch (e) {
    stop();
    throw e;
  }
  const tick = async () => {
    if (stopped) return;
    try {
      if (video.readyState >= 2 && video.videoWidth) {
        const res = await decode(video, video.videoWidth, video.videoHeight, [640]);
        if (res.length && !stopped && onResult(res) === true) return stop();
      }
    } catch { /* keep scanning */ }
    if (!stopped) timer = setTimeout(tick, 120);
  };
  tick();
  return stop;
}
