// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420) - Purrfect Software Limited

const params = new URLSearchParams(window.location.search);
const isScreenshotMode = params.get("screenshot") === "1";
const forcedP = params.has("p") ? Number(params.get("p")) : null;
const queryReducedMotion = params.get("reducedMotion") === "1";
const mediaReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
const finePointerQuery = window.matchMedia("(pointer: fine)");

const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const lerp = (a, b, t) => a + (b - a) * t;
const invLerp = (a, b, v) => clamp((v - a) / (b - a), 0, 1);
const smooth = (t) => t * t * (3 - 2 * t);

const isReducedMotion = () => queryReducedMotion || mediaReducedMotion.matches;

const els = {
  loader: document.getElementById("stage-loader"),
  header: document.getElementById("corner-header"),
  brandHome: document.getElementById("brand-home"),
  progress: document.getElementById("scroll-progress"),
  scenes: {
    1: document.getElementById("scene-1"),
    2: document.getElementById("scene-2"),
    3: document.getElementById("scene-3"),
    4: document.getElementById("scene-4"),
    5: document.getElementById("scene-5"),
  },
  layers: {
    s1Scene: document.getElementById("s1-scene"),
    s1Title: document.getElementById("cover-title-layer"),
    s1Mid: document.getElementById("s1-mid"),
    s1NearL: document.getElementById("s1-near-left"),
    s1NearR: document.getElementById("s1-near-right"),
    s2Scene: document.getElementById("s2-scene"),
    s2Mid: document.getElementById("s2-mid"),
    s2Near: document.getElementById("s2-near"),
    s3Scene: document.getElementById("s3-scene"),
    s3Mid: document.getElementById("s3-mid"),
    s3Near: document.getElementById("s3-near"),
    s4Scene: document.getElementById("s4-scene"),
    s4Mid: document.getElementById("s4-mid"),
    s4Near: document.getElementById("s4-near"),
    s5Scene: document.getElementById("s5-scene"),
    s5Mid: document.getElementById("s5-mid"),
    s5Near: document.getElementById("s5-near"),
    wipeCol: document.getElementById("wipe-col"),
    wipeDoorL: document.getElementById("wipe-doors-left"),
    wipeDoorR: document.getElementById("wipe-doors-right"),
    wipeHoriz: document.getElementById("wipe-horiz"),
  },
  beats: {
    1: document.getElementById("beat-1"),
    2: document.getElementById("beat-2"),
    3: document.getElementById("beat-3"),
    4: document.getElementById("beat-4"),
    5: document.getElementById("beat-5"),
  },
};

// Transition windows (aligned with QA stops)
const T1 = { start: 0.14, end: 0.20 }; // S1 -> S2 (vertical bulkhead column wipe)
const T2 = { start: 0.36, end: 0.42 }; // S2 -> S3 (vertical bulkhead column wipe)
const T3 = { start: 0.58, end: 0.64 }; // S3 -> S4 (symmetrical bronze vault doors)
const T4 = { start: 0.80, end: 0.86 }; // S4 -> S5 (horizontal parapet slab tilt)

// Pointer parallax state (fine pointers only, zero under reduced motion)
let pointerTargetX = 0;
let pointerTargetY = 0;
let pointerX = 0;
let pointerY = 0;

// Scroll state
let targetP = 0;
let currentP = 0;
let rafId = null;

function setLayerTransform(el, txPct, tyPct, scale = 1, active = true, blurPx = 0) {
  if (!el) return;
  if (!active) {
    el.style.visibility = "hidden";
    el.style.opacity = "0";
    el.style.willChange = "auto";
    el.style.filter = "none";
    return;
  }
  el.style.visibility = "visible";
  el.style.opacity = "1";
  el.style.willChange = "transform";
  el.style.transform = `translate3d(${txPct.toFixed(3)}%, ${tyPct.toFixed(3)}%, 0) scale(${scale.toFixed(4)})`;
  el.style.filter = blurPx > 0.15 ? `blur(${blurPx.toFixed(2)}px)` : "none";
}

function setSceneVisible(sceneNum, visible, clipPath = "none") {
  const el = els.scenes[sceneNum];
  if (!el) return;
  if (!visible) {
    el.classList.remove("is-active");
    el.style.visibility = "hidden";
    el.style.opacity = "0";
    el.style.clipPath = "none";
    return;
  }
  el.classList.add("is-active");
  el.style.visibility = "visible";
  el.style.opacity = "1";
  el.style.clipPath = clipPath;
}

function setBeatState(beatNum, opacity, dyPx = 0) {
  const el = els.beats[beatNum];
  if (!el) return;
  const active = opacity > 0.02;
  el.classList.toggle("is-active", active);
  el.inert = !active;
  el.style.opacity = active ? opacity.toFixed(3) : "0";
  el.style.visibility = active ? "visible" : "hidden";
  const centered = beatNum === 1 || beatNum === 5;
  if (centered) {
    el.style.transform = `translate3d(-50%, ${dyPx.toFixed(1)}px, 0)`;
  } else {
    el.style.transform = `translate3d(0, ${dyPx.toFixed(1)}px, 0)`;
  }
}

function render(p) {
  const reduced = isReducedMotion();
  const px = reduced ? 0 : pointerX;
  const py = reduced ? 0 : pointerY;

  // Hide top chrome completely at p = 0; reveal once scrolling begins
  const headerVisible = p >= 0.035;
  els.header.classList.toggle("is-visible", headerVisible);
  els.header.inert = !headerVisible;

  // Fallback progress bar if native CSS scroll-timeline is unavailable or in forced-p QA
  if (isScreenshotMode || !CSS.supports("(animation-timeline: scroll()) and (animation-range: entry)")) {
    els.progress.style.transform = `scaleX(${clamp(p, 0, 1).toFixed(4)})`;
  }

  // Transition progress values
  const t1 = p >= T1.start && p <= T1.end ? invLerp(T1.start, T1.end, p) : p > T1.end ? 1 : 0;
  const t2 = p >= T2.start && p <= T2.end ? invLerp(T2.start, T2.end, p) : p > T2.end ? 1 : 0;
  const t3 = p >= T3.start && p <= T3.end ? invLerp(T3.start, T3.end, p) : p > T3.end ? 1 : 0;
  const t4 = p >= T4.start && p <= T4.end ? invLerp(T4.start, T4.end, p) : p > T4.end ? 1 : 0;

  const inT1 = p >= T1.start && p < T1.end;
  const inT2 = p >= T2.start && p < T2.end;
  const inT3 = p >= T3.start && p < T3.end;
  const inT4 = p >= T4.start && p < T4.end;

  // Determine exact active scenes (zero pre-activation before transition.start!)
  const s1Active = p < T1.end;
  const s2Active = p >= T1.start && p < T2.end;
  const s3Active = p >= T2.start && (p < T3.start || (inT3 && t3 < 0.50));
  const s4Active = (inT3 && t3 >= 0.50) || (p >= T3.end && p < T4.end);
  const s5Active = p >= T4.start;

  // Reset wipes first; activate only inside their exact window
  setLayerTransform(els.layers.wipeCol, 120, 0, 1.06, false);
  setLayerTransform(els.layers.wipeDoorL, -110, 0, 1.04, false);
  setLayerTransform(els.layers.wipeDoorR, 110, 0, 1.04, false);
  setLayerTransform(els.layers.wipeHoriz, 0, 120, 1.06, false);

  // Scene clip paths locked strictly inside solid opaque wipe spines
  let s2Clip = "none";
  if (inT1) {
    const colTx = lerp(95, -95, t1);
    setLayerTransform(els.layers.wipeCol, colTx, 0, 1.08, true);
    const seamPct = clamp(50 + colTx, 0, 100);
    s2Clip = `inset(0 0 0 ${seamPct.toFixed(2)}%)`;
  }

  let s3Clip = "none";
  if (inT2) {
    const colTx = lerp(95, -95, t2);
    setLayerTransform(els.layers.wipeCol, colTx, 0, 1.08, true);
    const seamPct = clamp(50 + colTx, 0, 100);
    s3Clip = `inset(0 0 0 ${seamPct.toFixed(2)}%)`;
  }

  if (inT3) {
    // Doors close 0..0.45, hold sealed 0.45..0.55 (scene swap happens at 0.50), open 0.55..1.00
    let doorOpen = 0;
    if (t3 < 0.45) {
      doorOpen = 1 - smooth(invLerp(0, 0.45, t3));
    } else if (t3 > 0.55) {
      doorOpen = smooth(invLerp(0.55, 1, t3));
    }
    const leftTx = -doorOpen * 58;
    const rightTx = doorOpen * 58;
    setLayerTransform(els.layers.wipeDoorL, leftTx, 0, 1.04, true);
    setLayerTransform(els.layers.wipeDoorR, rightTx, 0, 1.04, true);
  }

  let s5Clip = "none";
  if (inT4) {
    const slabTy = lerp(95, -95, t4);
    setLayerTransform(els.layers.wipeHoriz, 0, slabTy, 1.08, true);
    const seamPct = clamp(50 + slabTy, 0, 100);
    s5Clip = `inset(${seamPct.toFixed(2)}% 0 0 0)`;
  }

  // Scene 1: Cover Observatory Terrace
  setSceneVisible(1, s1Active);
  if (s1Active) {
    const lp = invLerp(0, T1.end, p);
    const m = reduced ? 0 : lp;
    // z-scene slow push forward
    setLayerTransform(els.layers.s1Scene, -px * 0.9, -py * 0.6 - m * 1.4, 1.08 + m * 0.05, true);

    // Monumental Z-sandwiched cover title fades cleanly out by p = 0.045 as Beat 1 intro rises
    const titleFade = 1 - smooth(invLerp(0.012, 0.046, p));
    const titleEl = els.layers.s1Title;
    titleEl.style.opacity = titleFade.toFixed(3);
    titleEl.style.visibility = titleFade > 0.01 ? "visible" : "hidden";
    titleEl.style.transform = reduced
      ? "translate3d(0, 0, 0)"
      : `translate3d(${(-px * 1.4).toFixed(3)}%, ${(-py * 0.9 - m * 14).toFixed(3)}%, 0) scale(${(1 + m * 0.04).toFixed(4)})`;

    // z-mid monolith anchored bottom-center: tucks cleanly downward on scroll (and gently lower on ultrawide)
    const uwMidTuck = window.innerWidth / Math.max(1, window.innerHeight) > 1.9 ? 3.5 : 0;
    setLayerTransform(
      els.layers.s1Mid,
      px * 1.6,
      uwMidTuck + py * 0.9 + (reduced ? 0 : m * 12),
      1.04 + (reduced ? 0 : m * 0.04),
      true,
    );

    // z-near left/right archway pillars tucked slightly outward at rest, parting offscreen as you move forward
    const partAmt = reduced ? 0 : smooth(invLerp(0.0, 0.14, p)) * 24;
    const nearBlur = reduced ? 0 : smooth(invLerp(0.06, 0.14, p)) * 2.5;
    setLayerTransform(els.layers.s1NearL, -5.5 - partAmt + px * 2.4, py * 1.2, 1.06, true, nearBlur);
    setLayerTransform(els.layers.s1NearR, 5.5 + partAmt + px * 2.4, py * 1.2, 1.06, true, nearBlur);
  } else {
    setLayerTransform(els.layers.s1Scene, 0, 0, 1, false);
    setLayerTransform(els.layers.s1Mid, 0, 0, 1, false);
    setLayerTransform(els.layers.s1NearL, 0, 0, 1, false);
    setLayerTransform(els.layers.s1NearR, 0, 0, 1, false);
  }

  // Scene 2: Observation Gallery (Least-Privilege Read-First)
  setSceneVisible(2, s2Active, s2Clip);
  if (s2Active) {
    const lp = invLerp(T1.start, T2.end, p);
    const m = reduced ? 0 : lp;
    setLayerTransform(els.layers.s2Scene, 2 - m * 4.5 - px * 0.8, -py * 0.5, 1.10 + m * 0.03, true);
    // Bottom-left console desk (tuck outward on left/bottom only)
    setLayerTransform(els.layers.s2Mid, -2.5 - m * 6 + px * 1.4, 2 + m * 3 + py * 0.8, 1.06, true);
    // Far-right steel column & pendant lamp
    setLayerTransform(els.layers.s2Near, 5.5 - m * 4.5 + px * 2.3, py * 1.1, 1.06, true);
  } else {
    setLayerTransform(els.layers.s2Scene, 0, 0, 1, false);
    setLayerTransform(els.layers.s2Mid, 0, 0, 1, false);
    setLayerTransform(els.layers.s2Near, 0, 0, 1, false);
  }

  // Scene 3: Quarantine Chamber (Untrusted Content & Attachment Staging)
  setSceneVisible(3, s3Active, s3Clip);
  if (s3Active) {
    const lp = invLerp(T2.start, T3.end, p);
    const m = reduced ? 0 : lp;
    setLayerTransform(els.layers.s3Scene, 2 - m * 4 - px * 0.8, -py * 0.5, 1.10 + m * 0.03, true);
    // Bottom-right specimen bench
    setLayerTransform(els.layers.s3Mid, 2.5 + m * 4 + px * 1.4, 2 + m * 3 + py * 0.8, 1.06, true);
    // Far-left airlock column & pendant lamp (tucked outward so left glass vitrine stays 100% open)
    setLayerTransform(els.layers.s3Near, -6.5 - m * 3.5 + px * 2.2, py * 1.1, 1.06, true);
  } else {
    setLayerTransform(els.layers.s3Scene, 0, 0, 1, false);
    setLayerTransform(els.layers.s3Mid, 0, 0, 1, false);
    setLayerTransform(els.layers.s3Near, 0, 0, 1, false);
  }

  // Scene 4: Triple-Gate Relay Chamber
  setSceneVisible(4, s4Active);
  if (s4Active) {
    const lp = invLerp(T3.end, T4.end, p);
    const m = reduced ? 0 : lp;
    setLayerTransform(els.layers.s4Scene, -px * 0.8, 1.5 - m * 3.5 - py * 0.6, 1.10 + m * 0.03, true);
    // Bottom-left 3-toggle interlock plinth
    setLayerTransform(els.layers.s4Mid, -2.5 - m * 4 + px * 1.5, 2 + m * 5 + py * 0.8, 1.06, true);
    // Far-right obsidian reveal column (tucked generously outward so all 3 brass alcoves stay unobstructed)
    setLayerTransform(els.layers.s4Near, 10.5 + m * 4 + px * 2.2, py * 1.1, 1.06, true);
  } else {
    setLayerTransform(els.layers.s4Scene, 0, 0, 1, false);
    setLayerTransform(els.layers.s4Mid, 0, 0, 1, false);
    setLayerTransform(els.layers.s4Near, 0, 0, 1, false);
  }

  // Scene 5: Blue-Hour Rooftop Overlook Finale
  setSceneVisible(5, s5Active, s5Clip);
  if (s5Active) {
    const lp = invLerp(T4.start, 1, p);
    const m = reduced ? 0 : lp;
    setLayerTransform(els.layers.s5Scene, -px * 0.8, 2 - m * 3.5 - py * 0.5, 1.09 + m * 0.03, true);
    // Bottom-right observatory beacon bollard
    setLayerTransform(els.layers.s5Mid, 2 + px * 1.5, 4 - m * 3 + py * 0.8, 1.05, true);
    // Subtle far-left edge framing column tucked outward so coastal skyline stays unobstructed
    setLayerTransform(els.layers.s5Near, -12.5 - m * 2 + px * 2.1, py * 1.0, 1.05, true);
  } else {
    setLayerTransform(els.layers.s5Scene, 0, 0, 1, false);
    setLayerTransform(els.layers.s5Mid, 0, 0, 1, false);
    setLayerTransform(els.layers.s5Near, 0, 0, 1, false);
  }

  // Copy beat opacity windows (strictly separated from transition wipes for clean reading!)
  const beatOpacity = (inStart, inEnd, outStart, outEnd) => {
    if (p < inStart || p > outEnd) return 0;
    if (p < inEnd) return smooth(invLerp(inStart, inEnd, p));
    if (p > outStart) return 1 - smooth(invLerp(outStart, outEnd, p));
    return 1;
  };

  const b1 = beatOpacity(0.042, 0.058, 0.115, 0.136);
  const b2 = beatOpacity(0.205, 0.222, 0.335, 0.356);
  const b3 = beatOpacity(0.425, 0.442, 0.555, 0.576);
  const b4 = beatOpacity(0.645, 0.662, 0.775, 0.796);
  const b5 = p >= 0.865 ? smooth(invLerp(0.865, 0.885, p)) : 0;

  setBeatState(1, b1, reduced ? 0 : (1 - b1) * 14);
  setBeatState(2, b2, reduced ? 0 : (1 - b2) * 14);
  setBeatState(3, b3, reduced ? 0 : (1 - b3) * 14);
  setBeatState(4, b4, reduced ? 0 : (1 - b4) * 14);
  setBeatState(5, b5, reduced ? 0 : (1 - b5) * 14);
}

function readScrollProgress() {
  const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
  return clamp(window.scrollY / maxScroll, 0, 1);
}

function tick() {
  rafId = null;
  if (isScreenshotMode || isReducedMotion()) {
    currentP = targetP;
    pointerX = 0;
    pointerY = 0;
    render(currentP);
    return;
  }

  const dp = targetP - currentP;
  const dx = pointerTargetX - pointerX;
  const dy = pointerTargetY - pointerY;
  currentP += dp * 0.18;
  pointerX += dx * 0.12;
  pointerY += dy * 0.12;

  if (Math.abs(dp) < 0.0002) currentP = targetP;
  if (Math.abs(dx) < 0.001) pointerX = pointerTargetX;
  if (Math.abs(dy) < 0.001) pointerY = pointerTargetY;

  render(currentP);

  if (currentP !== targetP || pointerX !== pointerTargetX || pointerY !== pointerTargetY) {
    rafId = requestAnimationFrame(tick);
  }
}

function scheduleTick() {
  if (rafId === null) {
    rafId = requestAnimationFrame(tick);
  }
}

function wireControls() {
  els.brandHome.addEventListener("click", () => {
    window.scrollTo({
      top: 0,
      behavior: isReducedMotion() ? "auto" : "smooth",
    });
  });

  // Modern Web Guidance fallback: Invoker Commands (command / commandfor)
  if (!("commandForElement" in HTMLButtonElement.prototype)) {
    document.addEventListener("click", (event) => {
      const btn = event.target instanceof Element ? event.target.closest("button[commandfor][command]") : null;
      if (!btn) return;
      const targetId = btn.getAttribute("commandfor");
      const command = btn.getAttribute("command");
      const target = targetId ? document.getElementById(targetId) : null;
      if (!(target instanceof HTMLDialogElement)) return;
      if (command === "show-modal" && !target.open) {
        target.showModal();
      } else if (command === "close" && target.open) {
        target.close();
      }
    });
  }

  // Modern Web Guidance fallback: Light-dismiss (<dialog closedby="any">)
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      dialog.addEventListener("click", (event) => {
        if (event.target !== dialog) return;
        const rect = dialog.getBoundingClientRect();
        const inside =
          rect.top <= event.clientY &&
          event.clientY <= rect.top + rect.height &&
          rect.left <= event.clientX &&
          event.clientX <= rect.left + rect.width;
        if (!inside) dialog.close();
      });
    }
  }

  // Copy buttons inside Quickstart modal
  for (const btn of document.querySelectorAll(".copy-btn[data-copy-target]")) {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy-target");
      const pre = id ? document.getElementById(id) : null;
      if (!pre) return;
      try {
        await navigator.clipboard.writeText(pre.textContent || "");
        const prev = btn.textContent;
        btn.textContent = "Copied";
        window.setTimeout(() => {
          btn.textContent = prev || "Copy";
        }, 1600);
      } catch (_err) {
        btn.textContent = "Select text";
      }
    });
  }

  window.addEventListener(
    "scroll",
    () => {
      if (forcedP !== null && Number.isFinite(forcedP) && isScreenshotMode) return;
      targetP = readScrollProgress();
      scheduleTick();
    },
    { passive: true },
  );

  window.addEventListener(
    "pointermove",
    (event) => {
      if (!finePointerQuery.matches || isReducedMotion() || isScreenshotMode) return;
      pointerTargetX = (event.clientX / Math.max(1, window.innerWidth) - 0.5) * 2;
      pointerTargetY = (event.clientY / Math.max(1, window.innerHeight) - 0.5) * 2;
      scheduleTick();
    },
    { passive: true },
  );

  mediaReducedMotion.addEventListener("change", () => {
    render(currentP);
  });

  window.addEventListener(
    "resize",
    () => {
      render(currentP);
    },
    { passive: true },
  );
}

function waitForImage(img, timeoutMs = 4000) {
  if (!img) return Promise.resolve();
  if (img.complete && img.naturalWidth > 0) return Promise.resolve();
  return new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      img.removeEventListener("load", done);
      img.removeEventListener("error", done);
      resolve();
    };
    img.addEventListener("load", done, { once: true });
    img.addEventListener("error", done, { once: true });
    window.setTimeout(done, timeoutMs);
  });
}

async function boot() {
  wireControls();

  if (isScreenshotMode) {
    document.body.classList.add("screenshot-mode");
    const pVal = forcedP !== null && Number.isFinite(forcedP) ? clamp(forcedP, 0, 1) : 0;
    targetP = pVal;
    currentP = pVal;
    render(pVal);

    const visibleImgs = Array.from(document.querySelectorAll("img")).filter((img) => {
      const style = getComputedStyle(img);
      return style.visibility !== "hidden" && parseFloat(style.opacity || "1") > 0;
    });
    await Promise.all([
      ...visibleImgs.map((img) => waitForImage(img, 8000)),
      document.fonts ? document.fonts.ready.catch(() => {}) : Promise.resolve(),
    ]);
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    document.body.id = "screenshot-ready";
    return;
  }

  const initialP = forcedP !== null && Number.isFinite(forcedP) ? clamp(forcedP, 0, 1) : readScrollProgress();
  targetP = initialP;
  currentP = initialP;
  render(initialP);

  // Gate boot loader strictly on Beat-0 critical layers
  await Promise.all([
    waitForImage(els.layers.s1Scene, 2800),
    waitForImage(els.layers.s1Mid, 2800),
  ]);
  els.loader.classList.add("is-ready");

  // Asynchronously warm-decode remaining 4K layers after Beat 0 boots
  const offscreenLayers = Object.values(els.layers).filter(
    (el) => el instanceof HTMLImageElement && el !== els.layers.s1Scene && el !== els.layers.s1Mid,
  );
  window.setTimeout(() => {
    for (const img of offscreenLayers) {
      if (typeof img.decode === "function") {
        img.decode().catch(() => {});
      }
    }
  }, 250);
}

boot();
