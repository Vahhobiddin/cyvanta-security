import { useEffect, useRef } from 'react';

/**
 * AuroraBackdrop — full-screen animated background for the marketing site.
 *
 * Draws bundles of thin luminous strands ("light ribbons") in sky blue,
 * indigo and violet that slowly flow on their own and, as the visitor scrolls,
 * sweep vertically, twist and shift their brightness — smoothed with easing so
 * the motion stays fluid. A light layer of drifting particles adds depth, and
 * the ribbons lean slightly toward the cursor.
 *
 * Performance: one <canvas>, additive blending, DPR capped, fewer strands on
 * small screens, paused while the tab is hidden. Respects
 * prefers-reduced-motion by rendering a single static frame.
 */

type Ribbon = {
  color: [number, number, number];
  baseY: number; // vertical anchor as a fraction of viewport height
  amp: number; // wave amplitude as a fraction of viewport height
  freq: number; // wave cycles across the viewport width
  speed: number; // radians per millisecond of idle flow
  phase: number;
  lines: number; // strands in the bundle
  spread: number; // px thickness of the bundle
  tilt: number; // diagonal lean as a fraction of viewport height
  scrollSweep: number; // how far (fraction of height) scrolling moves it
};

const WEBSITE_RIBBONS: Ribbon[] = [
  { color: [56, 189, 248], baseY: 0.34, amp: 0.15, freq: 1.25, speed: 0.00017, phase: 0.0, lines: 26, spread: 52, tilt: -0.22, scrollSweep: 0.28 },
  { color: [99, 102, 241], baseY: 0.56, amp: 0.19, freq: 0.85, speed: 0.00012, phase: 2.1, lines: 22, spread: 70, tilt: 0.16, scrollSweep: -0.24 },
  { color: [168, 85, 247], baseY: 0.74, amp: 0.11, freq: 1.65, speed: 0.00021, phase: 4.2, lines: 18, spread: 40, tilt: -0.1, scrollSweep: 0.2 },
];

// Admin portal: violet-led palette, steeper diagonals, slower and calmer flow.
const ADMIN_RIBBONS: Ribbon[] = [
  { color: [168, 85, 247], baseY: 0.24, amp: 0.1, freq: 0.95, speed: 0.0001, phase: 1.0, lines: 24, spread: 58, tilt: 0.42, scrollSweep: 0.12 },
  { color: [79, 70, 229], baseY: 0.52, amp: 0.14, freq: 0.7, speed: 0.00008, phase: 3.0, lines: 20, spread: 80, tilt: -0.36, scrollSweep: -0.1 },
  { color: [56, 189, 248], baseY: 0.84, amp: 0.08, freq: 1.4, speed: 0.00014, phase: 5.1, lines: 14, spread: 34, tilt: 0.22, scrollSweep: 0.08 },
];

// SOC monitor: cyan-led "telemetry" palette, flatter and lower so the
// dashboard's data panels stay calm and readable.
const SOC_RIBBONS: Ribbon[] = [
  { color: [34, 211, 238], baseY: 0.3, amp: 0.07, freq: 1.1, speed: 0.00011, phase: 0.6, lines: 20, spread: 44, tilt: -0.12, scrollSweep: 0.1 },
  { color: [59, 130, 246], baseY: 0.62, amp: 0.1, freq: 0.8, speed: 0.00009, phase: 2.6, lines: 18, spread: 62, tilt: 0.1, scrollSweep: -0.08 },
  { color: [139, 92, 246], baseY: 0.88, amp: 0.06, freq: 1.5, speed: 0.00013, phase: 4.6, lines: 12, spread: 30, tilt: -0.06, scrollSweep: 0.06 },
];

const RIBBON_SETS = { website: WEBSITE_RIBBONS, admin: ADMIN_RIBBONS, soc: SOC_RIBBONS };

export default function AuroraBackdrop({ variant = 'website' }: { variant?: 'website' | 'admin' | 'soc' }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const RIBBONS = RIBBON_SETS[variant];

    let reduceMotion = false;
    try {
      reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    } catch {
      reduceMotion = false;
    }

    let width = 0;
    let height = 0;
    let lineScale = 1;
    let raf = 0;
    let scrollTarget = 0;
    let scrollCurrent = 0;
    let mouseX = 0.5;
    let mouseY = 0.5;
    let mouseCurX = 0.5;
    let mouseCurY = 0.5;

    const particles = Array.from({ length: 70 }, () => ({
      x: Math.random(),
      y: Math.random(),
      r: Math.random() * 1.2 + 0.3,
      drift: Math.random() * 0.000012 + 0.000004,
      alpha: Math.random() * 0.45 + 0.15,
      twinkle: Math.random() * Math.PI * 2,
      depth: Math.random() * 0.6 + 0.2,
    }));

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.75);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      lineScale = width < 768 ? 0.55 : 1;
    };

    const readScroll = () => {
      const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      scrollTarget = Math.min(1, Math.max(0, window.scrollY / max));
    };

    const onMouse = (e: MouseEvent) => {
      if (!width || !height) return;
      mouseX = e.clientX / width;
      mouseY = e.clientY / height;
    };

    const ribbonCenterY = (rb: Ribbon, u: number, t: number, s: number) => {
      const sweep = Math.sin(s * Math.PI * 2 + rb.phase) * rb.scrollSweep;
      const wave =
        Math.sin(u * rb.freq * Math.PI * 2 + t * rb.speed + s * 5 + rb.phase) * rb.amp;
      const secondary = Math.sin(u * rb.freq * 4.3 + t * rb.speed * 0.6 + rb.phase * 1.7) * rb.amp * 0.25;
      const lean = rb.tilt * (u - 0.5);
      const parallax = (mouseCurY - 0.5) * 0.04;
      return height * (rb.baseY + sweep + wave + secondary + lean + parallax);
    };

    const draw = (t: number) => {
      scrollCurrent += (scrollTarget - scrollCurrent) * 0.06;
      mouseCurX += (mouseX - mouseCurX) * 0.04;
      mouseCurY += (mouseY - mouseCurY) * 0.04;
      const s = scrollCurrent;

      ctx.clearRect(0, 0, width, height);
      ctx.globalCompositeOperation = 'lighter';
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';

      const steps = Math.max(40, Math.round(width / 22));

      for (const rb of RIBBONS) {
        const [r, g, b] = rb.color;
        const intensity = 0.55 + 0.45 * Math.sin(s * Math.PI * 3 + rb.phase);
        const xShift = (mouseCurX - 0.5) * 30;

        // Soft glow: two wide, faint strokes along the ribbon's centre line.
        for (const [w, a] of [
          [110, 0.022],
          [38, 0.05],
        ] as const) {
          ctx.beginPath();
          for (let k = 0; k <= steps; k++) {
            const u = -0.1 + (1.2 * k) / steps;
            const x = u * width + xShift;
            const y = ribbonCenterY(rb, u, t, s);
            if (k === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          }
          ctx.strokeStyle = `rgba(${r}, ${g}, ${b}, ${a * intensity})`;
          ctx.lineWidth = w;
          ctx.stroke();
        }

        // The bundle of fine strands.
        const count = Math.max(6, Math.round(rb.lines * lineScale));
        for (let i = 0; i < count; i++) {
          const o = count === 1 ? 0 : i / (count - 1) - 0.5;
          const centrality = Math.max(0, 1 - Math.abs(o) * 1.7);
          const alpha = (0.03 + centrality * 0.13) * intensity;
          ctx.beginPath();
          for (let k = 0; k <= steps; k++) {
            const u = -0.1 + (1.2 * k) / steps;
            const x = u * width + xShift;
            const fan = 1 + 0.7 * Math.sin(u * 3.1 + t * rb.speed * 0.8 + i * 0.18 + s * 4);
            const y = ribbonCenterY(rb, u, t, s) + o * rb.spread * fan;
            if (k === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          }
          ctx.strokeStyle = `rgba(${Math.min(255, r + 40)}, ${Math.min(255, g + 40)}, ${Math.min(255, b + 20)}, ${alpha})`;
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      }

      // Drifting particles with scroll parallax.
      for (const p of particles) {
        if (!reduceMotion) {
          p.y -= p.drift * 16;
          if (p.y < -0.05) {
            p.y = 1.05;
            p.x = Math.random();
          }
        }
        const py = ((p.y - s * 0.35 * p.depth) % 1 + 1) % 1;
        const tw = 0.6 + 0.4 * Math.sin(t * 0.0015 + p.twinkle);
        ctx.beginPath();
        ctx.arc(p.x * width, py * height, p.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(186, 230, 253, ${p.alpha * tw})`;
        ctx.fill();
      }

      ctx.globalCompositeOperation = 'source-over';
    };

    const loop = (t: number) => {
      draw(t);
      raf = requestAnimationFrame(loop);
    };

    const start = () => {
      cancelAnimationFrame(raf);
      if (reduceMotion) {
        scrollCurrent = scrollTarget;
        draw(0);
      } else {
        raf = requestAnimationFrame(loop);
      }
    };

    const onVisibility = () => {
      if (document.hidden) cancelAnimationFrame(raf);
      else start();
    };

    const onScrollReduced = () => {
      readScroll();
      if (reduceMotion) {
        scrollCurrent = scrollTarget;
        draw(0);
      }
    };

    resize();
    readScroll();
    scrollCurrent = scrollTarget;
    start();

    const onResize = () => {
      resize();
      if (reduceMotion) draw(0);
    };

    window.addEventListener('resize', onResize);
    window.addEventListener('scroll', onScrollReduced, { passive: true });
    window.addEventListener('mousemove', onMouse, { passive: true });
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onScrollReduced);
      window.removeEventListener('mousemove', onMouse);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [variant]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="fixed inset-0 z-0 pointer-events-none"
      style={{ opacity: 0.9 }}
    />
  );
}
