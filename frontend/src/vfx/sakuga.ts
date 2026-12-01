/**
 * Sakuga VFX — in-house anime/manga-style effect kit built on Anime.js v4.
 *
 * "Sakuga" (作画) refers to the high-effort animation cuts in anime. These helpers
 * reproduce their grammar for UI: impact frames, speed lines, smear entrances,
 * screen shake, kinetic counters and glitch text. All effects respect
 * `prefers-reduced-motion`.
 */
import { animate, createTimeline, stagger, utils } from "animejs";

export const reducedMotion = () =>
  typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

type Targets = string | Element | Element[] | NodeListOf<Element> | null | undefined;

/** Panels slide in with a motion-blur "smear" and overshoot, staggered like manga panels. */
export function smearIn(targets: Targets, opts: { delay?: number; from?: "left" | "bottom" } = {}) {
  if (!targets || reducedMotion()) return;
  const horizontal = (opts.from ?? "bottom") === "left";
  return animate(targets as any, {
    opacity: [0, 1],
    ...(horizontal ? { translateX: [-60, 0], skewX: [-18, 0] } : { translateY: [40, 0], skewY: [4, 0] }),
    filter: ["blur(6px)", "blur(0px)"],
    duration: 650,
    delay: stagger(55, { start: opts.delay ?? 0 }),
    ease: "outExpo",
  });
}

/** Rows cascade in (lists, tables). */
export function cascade(targets: Targets) {
  if (!targets || reducedMotion()) return;
  return animate(targets as any, {
    opacity: [0, 1],
    translateX: [-14, 0],
    duration: 380,
    delay: stagger(18, { start: 40 }),
    ease: "outQuad",
  });
}

/** Full-screen impact frame: inverted flash + radial burst, used for important actions. */
export function impactFrame(color = "var(--neon-pink)") {
  if (reducedMotion()) return;
  const el = document.createElement("div");
  el.className = "vfx-impact";
  el.style.setProperty("--impact-color", color);
  el.innerHTML = '<div class="vfx-impact-burst"></div>';
  document.body.appendChild(el);
  createTimeline({ onComplete: () => el.remove() })
    .add(el, { opacity: [0, 1], duration: 40 })
    .add(el.firstElementChild!, { scale: [0.2, 2.6], opacity: [1, 0], duration: 420, ease: "outExpo" }, 0)
    .add(el, { opacity: [1, 0], duration: 260, ease: "inQuad" }, 120);
}

/** Camera shake (e.g. on errors or critical alerts). */
export function shake(target: Targets, intensity = 8) {
  if (!target || reducedMotion()) return;
  return animate(target as any, {
    translateX: [0, -intensity, intensity, -intensity / 2, intensity / 2, 0],
    duration: 360,
    ease: "linear",
  });
}

/** Animated number counter with a slight overshoot "pop" at the end. */
export function countUp(el: HTMLElement | null, to: number, duration = 1100) {
  if (!el) return;
  if (reducedMotion()) {
    el.textContent = to.toLocaleString();
    return;
  }
  const state = { v: 0 };
  animate(state, {
    v: to,
    duration,
    ease: "outExpo",
    onUpdate: () => {
      el.textContent = Math.round(state.v).toLocaleString();
    },
  });
  animate(el, { scale: [1.25, 1], duration: 500, delay: duration * 0.6, ease: "outElastic(1, .5)" });
}

/** Glitch/scramble reveal for headings. */
export function glitchText(el: HTMLElement | null, text: string) {
  if (!el) return;
  if (reducedMotion()) {
    el.textContent = text;
    return;
  }
  const glyphs = "アイウエオカキクケコサシスセソ01#$%&*<>/\\";
  const state = { p: 0 };
  animate(state, {
    p: 1,
    duration: 700,
    ease: "outQuad",
    onUpdate: () => {
      const n = Math.floor(text.length * state.p);
      el.textContent =
        text.slice(0, n) +
        Array.from(text.slice(n), (c) => (c === " " ? " " : glyphs[utils.random(0, glyphs.length - 1)])).join("");
    },
    onComplete: () => {
      el.textContent = text;
    },
  });
}

/** Burst of speed lines radiating from an element (button press, success). */
export function speedBurst(origin: HTMLElement | null, color = "var(--neon-cyan)") {
  if (!origin || reducedMotion()) return;
  const r = origin.getBoundingClientRect();
  const host = document.createElement("div");
  host.className = "vfx-burst";
  host.style.left = `${r.left + r.width / 2}px`;
  host.style.top = `${r.top + r.height / 2}px`;
  const lines: HTMLElement[] = [];
  for (let i = 0; i < 14; i++) {
    const l = document.createElement("span");
    l.style.background = color;
    l.style.transform = `rotate(${(360 / 14) * i}deg)`;
    host.appendChild(l);
    lines.push(l);
  }
  document.body.appendChild(host);
  animate(lines, {
    scaleX: [0, 1],
    translateX: [10, 70],
    opacity: [1, 0],
    duration: 520,
    delay: stagger(8),
    ease: "outExpo",
    onComplete: () => host.remove(),
  });
}

/** Status stamp ("判" hanko style) slammed onto a target. */
export function stamp(target: HTMLElement | null) {
  if (!target || reducedMotion()) return;
  return animate(target, { scale: [2.4, 1], rotate: [-25, -8], opacity: [0, 1], duration: 450, ease: "outBack(2)" });
}
