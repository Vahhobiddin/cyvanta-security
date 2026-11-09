import { useEffect, useRef } from 'react';

/**
 * MatrixRain — "digital rain" backdrop for the signed-in admin dashboard,
 * recoloured to the CYVANTA palette: each stream has a bright ice-blue head and
 * a trail that runs from blue into violet before fading out.
 *
 * It reacts to scrolling: while the page is still only a few sparse streams
 * drift down; as soon as the admin scrolls, new streams spawn, fall faster and
 * glow brighter, then the rain calms down again a moment after scrolling
 * stops. Trails fade via `destination-out`, so the canvas stays transparent
 * and the ribbons / vault dial behind it remain visible.
 */

const GLYPHS =
  '01ABCDEF0123456789アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホ#$%&<>/{}[]=+*';

export default function MatrixRain() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    try {
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    } catch {
      /* ignore */
    }

    const FONT = 15;
    const COL_W = 18;
    let width = 0;
    let height = 0;
    let rows = 0;
    let raf = 0;
    let last = 0;
    let lastScrollY = window.scrollY;
    let activity = 0; // 0 = calm, >1 = heavy scrolling

    type Drop = { y: number; speed: number; active: boolean; trail: number; glyph: string };
    let drops: Drop[] = [];

    const pick = () => GLYPHS[(Math.random() * GLYPHS.length) | 0];

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.75);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      rows = Math.ceil(height / FONT) + 1;
      const cols = Math.ceil(width / COL_W);
      drops = Array.from({ length: cols }, (_, i) => drops[i] ?? {
        y: -Math.random() * rows,
        speed: 0.5 + Math.random() * 0.7,
        active: Math.random() < 0.08,
        trail: 0,
        glyph: pick(),
      });
    };

    const onScroll = () => {
      const y = window.scrollY;
      activity = Math.min(1.6, activity + Math.abs(y - lastScrollY) * 0.004);
      lastScrollY = y;
    };

    const frame = (t: number) => {
      const dt = last ? Math.min(64, t - last) : 16;
      last = t;
      activity *= Math.pow(0.965, dt / 16);
      const energy = Math.min(1, activity);

      // Fade previous frames toward transparent (keeps layers behind visible).
      ctx.globalCompositeOperation = 'destination-out';
      ctx.fillStyle = `rgba(0, 0, 0, ${0.07 + 0.03 * (1 - energy)})`;
      ctx.fillRect(0, 0, width, height);
      ctx.globalCompositeOperation = 'source-over';
      ctx.font = `600 ${FONT}px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`;
      ctx.textBaseline = 'top';

      const spawnChance = (0.0015 + energy * 0.035) * (dt / 16);
      const speedMul = (0.18 + energy * 0.55) * (dt / 16);
      const glow = 0.3 + energy * 0.7;

      for (let i = 0; i < drops.length; i++) {
        const d = drops[i];
        if (!d.active) {
          if (Math.random() < spawnChance) {
            d.active = true;
            d.y = -Math.random() * 6;
            d.speed = 0.5 + Math.random() * 0.8;
            d.trail = 0;
          }
          continue;
        }
        const prevRow = Math.floor(d.y);
        d.y += d.speed * speedMul;
        const row = Math.floor(d.y);
        if (row === prevRow) continue;

        const x = i * COL_W;
        // Previous head becomes trail: blue near the head, drifting to violet.
        d.trail++;
        const mix = Math.min(1, d.trail / 18);
        const r = 59 + (168 - 59) * mix;
        const g = 130 + (85 - 130) * mix;
        const b = 246 + (247 - 246) * mix;
        ctx.clearRect(x, prevRow * FONT, COL_W, FONT);
        ctx.fillStyle = `rgba(${r | 0}, ${g | 0}, ${b | 0}, ${0.75 * glow})`;
        ctx.fillText(d.glyph, x + 2, prevRow * FONT);

        // New head: bright ice blue.
        d.glyph = pick();
        ctx.fillStyle = `rgba(224, 242, 254, ${0.95 * glow})`;
        ctx.fillText(d.glyph, x + 2, row * FONT);

        if (row > rows + 2) {
          // finished the screen: keep going only while the page is busy
          d.active = Math.random() < 0.1 + energy * 0.6;
          d.y = -Math.random() * 8;
          d.trail = 0;
        }
      }

      raf = requestAnimationFrame(frame);
    };

    const onVisibility = () => {
      cancelAnimationFrame(raf);
      last = 0;
      if (!document.hidden) raf = requestAnimationFrame(frame);
    };

    resize();
    raf = requestAnimationFrame(frame);
    window.addEventListener('resize', resize);
    window.addEventListener('scroll', onScroll, { passive: true });
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', resize);
      window.removeEventListener('scroll', onScroll);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="fixed inset-0 z-0 pointer-events-none"
      style={{ opacity: 0.55 }}
    />
  );
}
