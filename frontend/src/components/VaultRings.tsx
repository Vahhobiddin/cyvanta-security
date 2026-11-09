import { useEffect, useRef } from 'react';

/**
 * VaultRings — admin-portal backdrop: a "secured vault" dial behind the
 * sign-in card. Concentric dotted rings with lock-dial gaps rotate in
 * alternating directions, a scanning beam sweeps around, sonar pulses ripple
 * outward every few seconds, and the whole dial brightens as the cursor nears
 * it. In `dashboard` mode the dial glides to the upper-right corner, shrinks
 * and dims so the data stays readable.
 */

type Mode = 'login' | 'dashboard';

const RINGS = [
  { r: 0.42, dots: 54, speed: 0.00022, gap: [0.2, 0.55], color: [56, 189, 248] },
  { r: 0.58, dots: 78, speed: -0.00014, gap: [2.3, 2.9], color: [99, 102, 241] },
  { r: 0.74, dots: 104, speed: 0.0001, gap: [4.1, 4.5], color: [139, 92, 246] },
  { r: 0.9, dots: 132, speed: -0.00007, gap: [5.4, 6.0], color: [168, 85, 247] },
  { r: 1.06, dots: 168, speed: 0.00005, gap: [1.0, 1.25], color: [129, 140, 248] },
] as const;

export default function VaultRings({ mode = 'login' }: { mode?: Mode }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const modeRef = useRef<Mode>(mode);
  modeRef.current = mode;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let reduceMotion = false;
    try {
      reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    } catch {
      reduceMotion = false;
    }

    let width = 0;
    let height = 0;
    let raf = 0;
    let mx = -9999;
    let my = -9999;
    // eased layout state
    let cxF = modeRef.current === 'login' ? 0.5 : 0.86;
    let cyF = modeRef.current === 'login' ? 0.6 : 0.26;
    let scale = modeRef.current === 'login' ? 1 : 0.55;
    let dim = modeRef.current === 'login' ? 1 : 0.45;
    let glow = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.75);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const onMouse = (e: MouseEvent) => {
      mx = e.clientX;
      my = e.clientY;
    };

    const inGap = (a: number, gap: readonly [number, number]) => {
      const x = ((a % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
      return x > gap[0] && x < gap[1];
    };

    const draw = (t: number) => {
      const login = modeRef.current === 'login';
      const k = reduceMotion ? 1 : 0.05;
      cxF += ((login ? 0.5 : 0.86) - cxF) * k;
      cyF += ((login ? 0.6 : 0.26) - cyF) * k;
      scale += ((login ? 1 : 0.55) - scale) * k;
      dim += ((login ? 1 : 0.45) - dim) * k;

      const R = Math.min(width, height) * 0.42 * scale;
      const cx = cxF * width;
      const cy = cyF * height;
      const dist = Math.hypot(mx - cx, my - cy);
      const near = Math.max(0, 1 - dist / (R * 1.4));
      glow += (near - glow) * 0.06;
      const intensity = dim * (0.75 + glow * 0.6);

      ctx.clearRect(0, 0, width, height);
      ctx.globalCompositeOperation = 'lighter';

      // core glow
      const core = ctx.createRadialGradient(cx, cy, 0, cx, cy, R * 1.15);
      core.addColorStop(0, `rgba(99, 102, 241, ${0.12 * intensity})`);
      core.addColorStop(0.5, `rgba(139, 92, 246, ${0.05 * intensity})`);
      core.addColorStop(1, 'rgba(0,0,0,0)');
      ctx.fillStyle = core;
      ctx.fillRect(cx - R * 1.2, cy - R * 1.2, R * 2.4, R * 2.4);

      // scanning beam
      const beamA = t * 0.0007;
      const beamW = 0.55;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, R * 1.1, beamA - beamW, beamA);
      ctx.closePath();
      const beam = ctx.createRadialGradient(cx, cy, R * 0.2, cx, cy, R * 1.1);
      beam.addColorStop(0, 'rgba(56, 189, 248, 0)');
      beam.addColorStop(1, `rgba(56, 189, 248, ${0.09 * intensity})`);
      ctx.fillStyle = beam;
      ctx.fill();

      // dotted dial rings
      RINGS.forEach((ring, ri) => {
        const rot = reduceMotion ? 0 : t * ring.speed;
        const [r, g, b] = ring.color;
        for (let i = 0; i < ring.dots; i++) {
          const a = (i / ring.dots) * Math.PI * 2 + rot;
          if (inGap(a - rot, ring.gap)) continue;
          // brighter where the scanning beam has just passed
          const behind = (((beamA - a) % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
          const lit = behind < beamW ? 1 - behind / beamW : 0;
          const x = cx + Math.cos(a) * ring.r * R;
          const y = cy + Math.sin(a) * ring.r * R;
          const major = i % 6 === 0;
          ctx.beginPath();
          ctx.arc(x, y, major ? 1.8 : 1.1, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(${Math.min(255, r + 60)}, ${Math.min(255, g + 50)}, 255, ${(0.35 + lit * 0.6) * intensity})`;
          ctx.fill();
        }
        // tick marks on the outer ring
        if (ri === RINGS.length - 1) {
          ctx.strokeStyle = `rgba(165, 180, 252, ${0.35 * intensity})`;
          ctx.lineWidth = 1;
          for (let i = 0; i < 24; i++) {
            const a = (i / 24) * Math.PI * 2 + rot;
            const len = i % 6 === 0 ? 0.09 : 0.04;
            ctx.beginPath();
            ctx.moveTo(cx + Math.cos(a) * (ring.r + 0.03) * R, cy + Math.sin(a) * (ring.r + 0.03) * R);
            ctx.lineTo(cx + Math.cos(a) * (ring.r + 0.03 + len) * R, cy + Math.sin(a) * (ring.r + 0.03 + len) * R);
            ctx.stroke();
          }
        }
      });

      // sonar pulses
      if (!reduceMotion) {
        for (let p = 0; p < 2; p++) {
          const phase = ((t / 4200 + p * 0.5) % 1 + 1) % 1;
          const pr = R * (0.3 + phase * 0.95);
          ctx.beginPath();
          ctx.arc(cx, cy, pr, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(167, 139, 250, ${(1 - phase) * 0.22 * intensity})`;
          ctx.lineWidth = 1.5;
          ctx.stroke();
        }
      }

      ctx.globalCompositeOperation = 'source-over';
    };

    const loop = (t: number) => {
      draw(t);
      raf = requestAnimationFrame(loop);
    };
    const start = () => {
      cancelAnimationFrame(raf);
      if (reduceMotion) draw(0);
      else raf = requestAnimationFrame(loop);
    };
    const onVisibility = () => {
      if (document.hidden) cancelAnimationFrame(raf);
      else start();
    };
    const onResize = () => {
      resize();
      if (reduceMotion) draw(0);
    };

    resize();
    start();
    window.addEventListener('resize', onResize);
    window.addEventListener('mousemove', onMouse, { passive: true });
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('mousemove', onMouse);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);

  // reduced-motion: redraw once when the mode flips
  useEffect(() => {
    try {
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) window.dispatchEvent(new Event('resize'));
    } catch {
      /* ignore */
    }
  }, [mode]);

  return <canvas ref={canvasRef} aria-hidden="true" className="fixed inset-0 z-0 pointer-events-none" />;
}
