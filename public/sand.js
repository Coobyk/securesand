const SAND = [210, 150, 42];
const SAND_DARK = [88, 54, 14];
const SAND_LIGHT = [232, 186, 92];
const SHADES = 64;
const FALLING_SHADE = 0.84;
const FALL_SPEED = 40;
const FALL_STEP = 1 / FALL_SPEED;
const EASTER_EGG_HOLD_MS = 5000;
const EASTER_EGG_SPEED_MULTIPLIER = 4;
const SPAWN_RATE = 18;
const LIGHT_BLEND_TAU = 1.6;
const LIGHT_REFRESH_MS = 180;
const burstQueue = [];

function sandColor(shade) {
  const s = Math.max(0, Math.min(1, shade));
  let r;
  let g;
  let b;
  if (s <= 0.5) {
    const t = s / 0.5;
    r = SAND_DARK[0] + (SAND[0] - SAND_DARK[0]) * t;
    g = SAND_DARK[1] + (SAND[1] - SAND_DARK[1]) * t;
    b = SAND_DARK[2] + (SAND[2] - SAND_DARK[2]) * t;
  } else {
    const t = (s - 0.5) / 0.5;
    r = SAND[0] + (SAND_LIGHT[0] - SAND[0]) * t;
    g = SAND[1] + (SAND_LIGHT[1] - SAND[1]) * t;
    b = SAND[2] + (SAND_LIGHT[2] - SAND[2]) * t;
  }
  return [r | 0, g | 0, b | 0];
}

export function burstSandFromElement(el) {
  if (!el) return;
  const rect = el.getBoundingClientRect();
  burstQueue.push({ x: rect.left + rect.width / 2, y: rect.bottom - 5 });
}

export function initSandBackground() {
  const canvas = document.getElementById('sand-bg');
  if (!canvas) return;
  const ctx = canvas.getContext('2d', { alpha: true, desynchronized: true });
  if (!ctx) return;
  ctx.imageSmoothingEnabled = false;

  const reduceMotion = Boolean(
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  );

  let width = 0;
  let height = 0;
  let pixelSize = 8;
  let cols = 0;
  let rows = 0;
  let left = 0;
  let top = 0;
  let clearL = 0;
  let clearR = 0;

  let grid = null;
  let lightCur = null;
  let lightTgt = null;
  let fallingFlag = null;
  let heights = null;
  let smoothH = null;
  let paletteR = null;
  let paletteG = null;
  let paletteB = null;
  let pixels = null;
  let falling = null;
  let fallCount = 0;

  let seeds = [];
  let spawnAcc = 0;
  let fallAcc = 0;
  let lastTime = 0;
  let raf = 0;
  let resizeTimer = 0;
  let lightAge = 0;
  let heightsDirty = true;
  let spaceDownAt = 0;
  let speedBoost = false;

  let offCanvas = null;
  let offCtx = null;
  let imageData = null;

  function buildPalette() {
    paletteR = new Uint8Array(SHADES);
    paletteG = new Uint8Array(SHADES);
    paletteB = new Uint8Array(SHADES);
    for (let i = 0; i < SHADES; i++) {
      const c = sandColor(i / (SHADES - 1));
      paletteR[i] = c[0];
      paletteG[i] = c[1];
      paletteB[i] = c[2];
    }
  }

  function noise() {
    return 1 + ((Math.random() * 254) | 0);
  }

  function paint(idx) {
    const n = grid[idx];
    if (!n) return;
    const col = idx % cols;
    const row = (idx / cols) | 0;
    const checker = (col + row) & 1 ? 0.04 : -0.04;
    const grain = n * (0.18 / 255) - 0.09;
    let s;
    if (fallingFlag[idx]) {
      // Bright freefall — no pile shading yet.
      s = FALLING_SHADE + checker * 0.5 + grain * 0.5;
    } else {
      // Settled pile: mid base + slope/depth darkness.
      s = 0.5 + checker + grain + (0.5 - lightCur[idx]) * 0.7;
    }
    if (s < 0) s = 0;
    else if (s > 1) s = 1;
    const si = (s * (SHADES - 1)) | 0;
    const o = idx << 2;
    pixels[o] = paletteR[si];
    pixels[o + 1] = paletteG[si];
    pixels[o + 2] = paletteB[si];
    pixels[o + 3] = 255;
  }

  function erase(idx) {
    const o = idx << 2;
    pixels[o] = 0;
    pixels[o + 1] = 0;
    pixels[o + 2] = 0;
    pixels[o + 3] = 0;
  }

  function pushFalling(idx) {
    if (fallCount >= falling.length) return;
    falling[fallCount++] = idx;
  }

  function place(idx, n) {
    grid[idx] = n;
    fallingFlag[idx] = 1;
    lightCur[idx] = 0.5;
    lightTgt[idx] = 0.5;
    heightsDirty = true;
    paint(idx);
    pushFalling(idx);
  }

  function remove(idx) {
    grid[idx] = 0;
    fallingFlag[idx] = 0;
    lightCur[idx] = 0;
    lightTgt[idx] = 0;
    heightsDirty = true;
    erase(idx);
  }

  function rebuildHeights() {
    for (let c = 0; c < cols; c++) {
      let h = 0;
      for (let r = rows - 1; r >= 0; r--) {
        if (grid[r * cols + c]) h++;
        else if (h > 0) break;
      }
      heights[c] = h;
    }
    for (let c = 0; c < cols; c++) {
      let sum = 0;
      let w = 0;
      for (let d = -2; d <= 2; d++) {
        const x = c + d;
        if (x < 0 || x >= cols) continue;
        const ww = 3 - Math.abs(d);
        sum += heights[x] * ww;
        w += ww;
      }
      smoothH[c] = sum / w;
    }
    heightsDirty = false;
  }

  // Keep the settled surface at the cellular sand angle of repose: adjacent
  // columns may differ by at most one sand cell. Random falling can otherwise
  // leave isolated two-cell ledges when several grains settle in one tick.
  function relaxSurface() {
    if (heightsDirty) rebuildHeights();
    let changed = true;
    while (changed) {
      changed = false;
      for (let col = 0; col < cols; col++) {
        for (const dir of [-1, 1]) {
          const neighbor = col + dir;
          if (neighbor < 0 || neighbor >= cols || heights[col] <= heights[neighbor] + 1) continue;

          const fromRow = rows - heights[col];
          const toRow = rows - 1 - heights[neighbor];
          if (fromRow < 0 || toRow < 0 || toRow >= rows) continue;
          const from = fromRow * cols + col;
          const to = toRow * cols + neighbor;
          if (!grid[from] || fallingFlag[from] || grid[to]) continue;

          const grain = grid[from];
          remove(from);
          grid[to] = grain;
          fallingFlag[to] = 0;
          lightCur[to] = 0.35;
          lightTgt[to] = darkness(neighbor, toRow);
          heights[col]--;
          heights[neighbor]++;
          heightsDirty = false;
          paint(to);
          changed = true;
          break;
        }
        if (changed) break;
      }
    }
  }

  // 0 bright … 1 dark. Soft slope faces + gentle top→bottom depth.
  function darkness(col, row) {
    const sL = smoothH[col > 0 ? col - 1 : 0];
    const s0 = smoothH[col];
    const sR = smoothH[col < cols - 1 ? col + 1 : col];
    let face = (sR - sL) / 5;
    if (face > 1) face = 1;
    else if (face < -1) face = -1;

    const h = Math.max(1, heights[col]);
    const fromBottom = rows - 1 - row;
    let cellsFromTop = h - 1 - fromBottom;
    if (cellsFromTop < 0) cellsFromTop = 0;

    let mound = (s0 - 2) / 12;
    if (mound < 0) mound = 0;
    else if (mound > 1) mound = 1;

    // Crest slightly under freefall brightness; soft exp depth, mild faces.
    let dark = 0.28 + (1 - Math.exp(-0.09 * cellsFromTop)) * 0.35;
    dark -= face * (0.08 + 0.16 * mound);

    if (dark < 0.18) return 0.18;
    if (dark > 0.85) return 0.85;
    return dark;
  }

  function refreshLightTargets() {
    if (heightsDirty) rebuildHeights();
    const n = cols * rows;
    for (let i = 0; i < n; i++) {
      if (!grid[i] || fallingFlag[i]) continue;
      lightTgt[i] = darkness(i % cols, (i / cols) | 0);
    }
  }

  function blendLight(dt) {
    const t = 1 - Math.exp(-dt / LIGHT_BLEND_TAU);
    if (t < 0.001) return;
    const n = cols * rows;
    for (let i = 0; i < n; i++) {
      if (!grid[i] || fallingFlag[i]) continue;
      const cur = lightCur[i];
      const tgt = lightTgt[i];
      const d = tgt - cur;
      if (d > -0.003 && d < 0.003) continue;
      lightCur[i] = cur + d * t;
      paint(i);
    }
  }

  function setup() {
    const n = cols * rows;
    grid = new Uint8Array(n);
    lightCur = new Float32Array(n);
    lightTgt = new Float32Array(n);
    fallingFlag = new Uint8Array(n);
    heights = new Uint16Array(cols);
    smoothH = new Float32Array(cols);
    falling = new Int32Array(Math.min(n, 12000));
    fallCount = 0;
    offCanvas = document.createElement('canvas');
    offCanvas.width = cols;
    offCanvas.height = rows;
    offCtx = offCanvas.getContext('2d', { alpha: true });
    offCtx.imageSmoothingEnabled = false;
    imageData = offCtx.createImageData(cols, rows);
    pixels = imageData.data;
  }

  function placeSeeds() {
    seeds = [];
    const count = 3 + ((Math.random() * 3) | 0);
    const leftSlots = [];
    const rightSlots = [];
    for (let c = 3; c < clearL - 2; c++) leftSlots.push(c);
    for (let c = clearR + 2; c < cols - 3; c++) rightSlots.push(c);
    const pool = [];
    const leftN = Math.ceil(count / 2);
    for (let i = 0; i < leftN && leftSlots.length; i++) {
      pool.push(leftSlots.splice((Math.random() * leftSlots.length) | 0, 1)[0]);
    }
    while (pool.length < count && rightSlots.length) {
      pool.push(rightSlots.splice((Math.random() * rightSlots.length) | 0, 1)[0]);
    }
    while (pool.length < count && leftSlots.length) {
      pool.push(leftSlots.splice((Math.random() * leftSlots.length) | 0, 1)[0]);
    }
    pool.sort((a, b) => a - b);
    const gap = Math.max(6, (cols * 0.04) | 0);
    for (const c of pool) {
      if (seeds.some((s) => Math.abs(s - c) < gap)) continue;
      seeds.push(c);
    }
    if (!seeds.length) seeds.push(Math.max(2, (cols * 0.15) | 0));
  }

  function resize() {
    width = window.innerWidth | 0;
    height = window.innerHeight | 0;
    canvas.width = width;
    canvas.height = height;
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.imageSmoothingEnabled = false;

    pixelSize = width < 520 ? 6 : 8;
    cols = Math.max(1, (width / pixelSize) | 0);
    rows = Math.max(1, (height / pixelSize) | 0);
    left = ((width - cols * pixelSize) / 2) | 0;
    top = 0;

    const clearPx = Math.min(720, Math.max(360, width * 0.42));
    const clearHalf = Math.max(8, ((clearPx / 2) / pixelSize) | 0);
    const mid = (cols / 2) | 0;
    clearL = Math.max(4, mid - clearHalf);
    clearR = Math.min(cols - 4, mid + clearHalf);

    setup();
    buildPalette();
    placeSeeds();
    spawnAcc = 0;
    fallAcc = 0;
    lastTime = 0;
    lightAge = 0;
    heightsDirty = true;

    if (reduceMotion) draw();
  }

  function spawnAt(col) {
    let c = col | 0;
    if (c < 0 || c >= cols) return;
    let idx = c;
    if (grid[idx]) {
      let ok = false;
      for (let d = 1; d <= 8; d++) {
        for (const nc of [c + d, c - d]) {
          if (nc < 0 || nc >= cols) continue;
          if (!grid[nc]) {
            idx = nc;
            ok = true;
            break;
          }
        }
        if (ok) break;
      }
      if (!ok) return;
    }
    place(idx, noise());
  }

  function spawnPasses() {
    if (seeds.length) {
      spawnAt(seeds[(Math.random() * seeds.length) | 0] + (((Math.random() * 21) | 0) - 10));
      spawnAt(seeds[(Math.random() * seeds.length) | 0] + (((Math.random() * 21) | 0) - 10));
    }
    spawnAt((Math.random() * cols) | 0);
  }

  function settle(idx, col, row) {
    fallingFlag[idx] = 0;
    if (heightsDirty) rebuildHeights();
    lightCur[idx] = 0.35;
    lightTgt[idx] = darkness(col, row);
    paint(idx);
    relaxSurface();
  }

  function fallTick() {
    let write = 0;
    for (let i = 0; i < fallCount; i++) {
      const idx = falling[i];
      const n = grid[idx];
      if (!n) continue;

      const col = idx % cols;
      const row = (idx / cols) | 0;
      if (row >= rows - 1) {
        settle(idx, col, row);
        continue;
      }

      const below = idx + cols;
      let dest = -1;
      if (!grid[below]) {
        dest = below;
      } else {
        const dir = Math.random() < 0.5 ? -1 : 1;
        if (col + dir >= 0 && col + dir < cols && !grid[below + dir]) dest = below + dir;
        else if (col - dir >= 0 && col - dir < cols && !grid[below - dir]) dest = below - dir;
      }

      if (dest < 0) {
        settle(idx, col, row);
        continue;
      }

      remove(idx);
      grid[dest] = n;
      fallingFlag[dest] = 1;
      lightCur[dest] = 0.5;
      lightTgt[dest] = 0.5;
      heightsDirty = true;
      paint(dest);
      falling[write++] = dest;
    }
    fallCount = write;
  }

  function draw() {
    ctx.clearRect(0, 0, width, height);
    offCtx.putImageData(imageData, 0, 0);
    ctx.imageSmoothingEnabled = false;
    ctx.drawImage(offCanvas, 0, 0, cols, rows, left, top, cols * pixelSize, rows * pixelSize);
  }

  function frame(now) {
    if (!lastTime) lastTime = now;
    const dt = Math.min(0.05, (now - lastTime) / 1000);
    lastTime = now;

    if (spaceDownAt && !speedBoost && now - spaceDownAt >= EASTER_EGG_HOLD_MS) {
      speedBoost = true;
    }
    const speedMultiplier = speedBoost ? EASTER_EGG_SPEED_MULTIPLIER : 1;
    spawnAcc += dt;
    const spawnInterval = 1 / (SPAWN_RATE * speedMultiplier);
    while (spawnAcc >= spawnInterval) {
      spawnAcc -= spawnInterval;
      spawnPasses();
    }

    const fallStep = FALL_STEP / speedMultiplier;
    fallAcc += dt;
    let steps = 0;
    const maxSteps = speedBoost ? 24 : 6;
    while (fallAcc >= fallStep && steps < maxSteps) {
      fallAcc -= fallStep;
      fallTick();
      steps++;
    }
    if (steps === maxSteps) fallAcc = 0;

    while (burstQueue.length) {
      const b = burstQueue.shift();
      const c0 = ((b.x - left) / pixelSize) | 0;
      const r0 = ((b.y - top) / pixelSize) | 0;
      for (let i = 0; i < 16; i++) {
        const c = c0 + (((Math.random() - 0.5) * 8) | 0);
        const r = Math.max(0, r0 + (((Math.random() - 0.5) * 2) | 0));
        if (c < 0 || c >= cols || r < 0 || r >= rows) continue;
        const idx = r * cols + c;
        if (grid[idx]) continue;
        place(idx, noise());
      }
    }

    lightAge += dt * 1000;
    if (lightAge >= LIGHT_REFRESH_MS) {
      lightAge = 0;
      refreshLightTargets();
    }
    blendLight(dt);
    draw();
    raf = requestAnimationFrame(frame);
  }

  resize();
  function isTypingTarget(target) {
    return target instanceof HTMLElement && (
      target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName)
    );
  }
  window.addEventListener('keydown', (event) => {
    if (event.code !== 'Space' || event.repeat || isTypingTarget(event.target)) return;
    event.preventDefault();
    spaceDownAt = performance.now();
    speedBoost = false;
  });
  window.addEventListener('keyup', (event) => {
    if (event.code !== 'Space') return;
    spaceDownAt = 0;
    speedBoost = false;
  });
  window.addEventListener('blur', () => {
    spaceDownAt = 0;
    speedBoost = false;
  });
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(resize, 160);
  });

  if (reduceMotion) return;

  cancelAnimationFrame(raf);
  raf = requestAnimationFrame(frame);
}
