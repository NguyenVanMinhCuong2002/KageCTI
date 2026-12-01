import { useEffect, useRef, type ReactNode } from "react";
import { cascade, countUp, glitchText, reducedMotion, smearIn } from "./sakuga";

/** Canvas background: drifting anime speed-lines + neon grid + halftone. */
export function SpeedLinesBackground({ intensity = 1 }: { intensity?: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current!;
    const ctx = canvas.getContext("2d")!;
    let raf = 0;
    const lines = Array.from({ length: Math.round(70 * intensity) }, () => spawn());
    function spawn() {
      return {
        x: Math.random() * window.innerWidth,
        y: Math.random() * window.innerHeight,
        len: 40 + Math.random() * 220,
        speed: 2 + Math.random() * 9,
        hue: Math.random() > 0.5 ? 320 : 185,
        alpha: 0.05 + Math.random() * 0.25,
      };
    }
    const resize = () => {
      canvas.width = window.innerWidth * devicePixelRatio;
      canvas.height = window.innerHeight * devicePixelRatio;
      ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
    };
    resize();
    window.addEventListener("resize", resize);
    const draw = () => {
      ctx.clearRect(0, 0, window.innerWidth, window.innerHeight);
      for (const l of lines) {
        const g = ctx.createLinearGradient(l.x, l.y, l.x + l.len, l.y);
        g.addColorStop(0, `hsla(${l.hue},100%,60%,0)`);
        g.addColorStop(1, `hsla(${l.hue},100%,65%,${l.alpha})`);
        ctx.strokeStyle = g;
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(l.x, l.y);
        ctx.lineTo(l.x + l.len, l.y);
        ctx.stroke();
        l.x += l.speed;
        if (l.x > window.innerWidth + 20) Object.assign(l, spawn(), { x: -l.len });
      }
      raf = requestAnimationFrame(draw);
    };
    if (!reducedMotion()) draw();
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
    };
  }, [intensity]);
  return <canvas ref={ref} className="vfx-speedlines" aria-hidden />;
}

/** Wrap a section: its direct `.panel` children smear in on mount. */
export function PanelStage({ children, className = "", deps = [] }: { children: ReactNode; className?: string; deps?: unknown[] }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    smearIn(ref.current?.querySelectorAll(":scope > .panel, :scope > * > .panel"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return (
    <div ref={ref} className={className}>
      {children}
    </div>
  );
}

/** Cascade table rows whenever `dep` changes (new page/filter). */
export function useCascade<T extends HTMLElement>(dep: unknown) {
  const ref = useRef<T>(null);
  useEffect(() => {
    cascade(ref.current?.querySelectorAll("tbody tr, .cascade-item"));
  }, [dep]);
  return ref;
}

export function CountUp({ value }: { value: number }) {
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => countUp(ref.current, value), [value]);
  return <span ref={ref}>0</span>;
}

export function GlitchTitle({ text, as: Tag = "h1" }: { text: string; as?: "h1" | "h2" | "h3" }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => glitchText(ref.current, text), [text]);
  return (
    <Tag ref={ref} className="glitch-title" data-text={text}>
      {text}
    </Tag>
  );
}
