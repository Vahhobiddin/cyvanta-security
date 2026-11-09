import { useEffect, useRef } from 'react';

/**
 * CyberMorph — scroll-driven storytelling object for the marketing site.
 *
 * A cloud of glowing particles holds a cybersecurity shape while a section is
 * on screen, and as the visitor scrolls into the next section it glides to a
 * new position and re-forms into the next shape, each particle travelling on
 * its own slightly delayed, swirling path:
 *
 *   Home        -> Shield            01 // DEFEND
 *   About       -> Network globe     02 // MONITOR THE NETWORK
 *   Services    -> Radar scope       03 // DETECT THREATS
 *   Approach    -> Padlock           04 // HARDEN ACCESS
 *   Technology  -> AI chip           05 // AI ANALYSIS
 *   Why Cyvanta -> Verified shield   06 // SECURED
 *   Contact     -> Verified shield   (moves only)
 *
 * Desktop only (>= 900px wide); a single static frame for reduced motion.
 */

type P3 = [number, number, number];
type Spin = 'sway' | 'globe' | 'radar';

const N = 560;
const SECTION_IDS = ['home', 'about', 'services', 'approach', 'technology', 'why-cyvanta', 'contact'];

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pointInPoly(x: number, y: number, poly: [number, number][]) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

function alongPolyline(pts: [number, number][], count: number, closed: boolean): [number, number][] {
  const segs: { a: [number, number]; b: [number, number]; len: number }[] = [];
  const last = closed ? pts.length : pts.length - 1;
  let total = 0;
  for (let i = 0; i < last; i++) {
    const a = pts[i];
    const b = pts[(i + 1) % pts.length];
    const len = Math.hypot(b[0] - a[0], b[1] - a[1]);
    segs.push({ a, b, len });
    total += len;
  }
  const out: [number, number][] = [];
  for (let k = 0; k < count; k++) {
    let d = (k / count) * total;
    for (const s of segs) {
      if (d <= s.len) {
        const f = s.len === 0 ? 0 : d / s.len;
        out.push([s.a[0] + (s.b[0] - s.a[0]) * f, s.a[1] + (s.b[1] - s.a[1]) * f]);
        break;
      }
      d -= s.len;
    }
  }
  while (out.length < count) out.push(pts[0]);
  return out;
}

function fillPoly(poly: [number, number][], count: number, rand: () => number): [number, number][] {
  const out: [number, number][] = [];
  let guard = 0;
  while (out.length < count && guard < count * 200) {
    guard++;
    const x = rand() * 2 - 1;
    const y = rand() * 2 - 1;
    if (pointInPoly(x, y, poly)) out.push([x, y]);
  }
  return out;
}

function flat(points: [number, number][], rand: () => number): P3[] {
  return points.map(([x, y]) => [x, y, (rand() - 0.5) * 0.08]);
}

function finish(points: P3[], rand: () => number): P3[] {
  // Exactly N points, shuffled so morphs pair particles across regions.
  const out = points.slice(0, N);
  while (out.length < N) out.push(out[Math.floor(rand() * out.length)] ?? [0, 0, 0]);
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

const SHIELD: [number, number][] = [
  [0, -0.95], [0.78, -0.68], [0.76, 0.0], [0.58, 0.48], [0.3, 0.8], [0, 0.97],
  [-0.3, 0.8], [-0.58, 0.48], [-0.76, 0.0], [-0.78, -0.68],
];

function shieldShape(withCheck: boolean): P3[] {
  const rand = mulberry32(withCheck ? 61 : 11);
  const outline = alongPolyline(SHIELD, withCheck ? 200 : 240, true);
  const inner = alongPolyline(SHIELD.map(([x, y]) => [x * 0.82, y * 0.82 + 0.02] as [number, number]), withCheck ? 110 : 140, true);
  const pts: [number, number][] = [...outline, ...inner];
  if (withCheck) {
    const check = alongPolyline([[-0.36, 0.04], [-0.1, 0.32], [0.4, -0.26]], 170, false);
    pts.push(...check.map(([x, y]) => [x + (rand() - 0.5) * 0.04, y + (rand() - 0.5) * 0.04] as [number, number]));
  }
  pts.push(...fillPoly(SHIELD.map(([x, y]) => [x * 0.75, y * 0.75] as [number, number]), N - pts.length, rand));
  return finish(flat(pts, rand), rand);
}

function globeShape(): P3[] {
  const rand = mulberry32(23);
  const pts: P3[] = [];
  const golden = Math.PI * (3 - Math.sqrt(5));
  const sphere = Math.floor(N * 0.72);
  for (let i = 0; i < sphere; i++) {
    const y = 1 - (i / (sphere - 1)) * 2;
    const r = Math.sqrt(1 - y * y);
    const th = golden * i;
    pts.push([Math.cos(th) * r * 0.82, y * 0.82, Math.sin(th) * r * 0.82]);
  }
  // Orbit ring (satellite / network link)
  const ring = N - sphere;
  for (let i = 0; i < ring; i++) {
    const a = (i / ring) * Math.PI * 2;
    pts.push([Math.cos(a) * 1.08, Math.sin(a) * 0.22, Math.sin(a) * 1.08 * 0.6]);
  }
  return finish(pts, rand);
}

function radarShape(): P3[] {
  const rand = mulberry32(37);
  const pts: [number, number][] = [];
  for (const [r, n] of [[0.32, 60], [0.62, 100], [0.92, 150]] as const) {
    for (let i = 0; i < n; i++) {
      const a = (i / n) * Math.PI * 2;
      pts.push([Math.cos(a) * r, Math.sin(a) * r]);
    }
  }
  pts.push(...alongPolyline([[-0.92, 0], [0.92, 0]], 40, false));
  pts.push(...alongPolyline([[0, -0.92], [0, 0.92]], 40, false));
  while (pts.length < N - 12) {
    const r = Math.sqrt(rand()) * 0.92;
    const a = -rand() * 0.75;
    pts.push([Math.cos(a) * r, Math.sin(a) * r]);
  }
  // Detected "threat" blips
  for (const [bx, by] of [[0.45, -0.3], [-0.5, 0.42], [0.2, 0.62]] as const) {
    for (let i = 0; i < 4; i++) pts.push([bx + (rand() - 0.5) * 0.06, by + (rand() - 0.5) * 0.06]);
  }
  return finish(flat(pts, rand), rand);
}

function lockShape(): P3[] {
  const rand = mulberry32(47);
  const body: [number, number][] = [[-0.62, -0.08], [0.62, -0.08], [0.62, 0.92], [-0.62, 0.92]];
  const pts: [number, number][] = [...alongPolyline(body, 190, true)];
  const shackle: [number, number][] = [];
  for (let i = 0; i <= 40; i++) {
    const a = Math.PI + (i / 40) * Math.PI;
    shackle.push([Math.cos(a) * 0.4, -0.08 + Math.sin(a) * 0.62]);
  }
  pts.push(...alongPolyline(shackle, 110, false));
  pts.push(...alongPolyline(shackle.map(([x, y]) => [x * 0.72, -0.08 + (y + 0.08) * 0.82] as [number, number]), 70, false));
  for (let i = 0; i < 26; i++) {
    const a = (i / 26) * Math.PI * 2;
    pts.push([Math.cos(a) * 0.11, 0.32 + Math.sin(a) * 0.11]);
  }
  pts.push(...alongPolyline([[0, 0.42], [0, 0.66]], 14, false));
  pts.push(...fillPoly(body.map(([x, y]) => [x * 0.88, (y - 0.42) * 0.88 + 0.42] as [number, number]), N - pts.length, rand));
  return finish(flat(pts, rand), rand);
}

function chipShape(): P3[] {
  const rand = mulberry32(53);
  const sq: [number, number][] = [[-0.52, -0.52], [0.52, -0.52], [0.52, 0.52], [-0.52, 0.52]];
  const pts: [number, number][] = [...alongPolyline(sq, 170, true)];
  pts.push(...alongPolyline(sq.map(([x, y]) => [x * 0.55, y * 0.55] as [number, number]), 80, true));
  for (let k = 0; k < 5; k++) {
    const o = -0.38 + k * 0.19;
    pts.push(...alongPolyline([[o, -0.55], [o, -0.92]], 9, false));
    pts.push(...alongPolyline([[o, 0.55], [o, 0.92]], 9, false));
    pts.push(...alongPolyline([[-0.55, o], [-0.92, o]], 9, false));
    pts.push(...alongPolyline([[0.55, o], [0.92, o]], 9, false));
  }
  // Neural "traces" inside the die
  while (pts.length < N) {
    const x = (rand() * 2 - 1) * 0.27;
    const y = (rand() * 2 - 1) * 0.27;
    pts.push(rand() < 0.5 ? [x, Math.round(y * 6) / 6 * 1.0] : [Math.round(x * 6) / 6, y]);
  }
  return finish(flat(pts, rand), rand);
}

const STAGES: { shape: P3[]; spin: Spin; cx: number; cy: number; label: string }[] = [
  { shape: shieldShape(false), spin: 'sway', cx: 0.79, cy: 0.54, label: '01 // DEFEND' },
  { shape: globeShape(), spin: 'globe', cx: 0.17, cy: 0.52, label: '02 // MONITOR THE NETWORK' },
  { shape: radarShape(), spin: 'radar', cx: 0.83, cy: 0.5, label: '03 // DETECT THREATS' },
  { shape: lockShape(), spin: 'sway', cx: 0.17, cy: 0.54, label: '04 // HARDEN ACCESS' },
  { shape: chipShape(), spin: 'sway', cx: 0.83, cy: 0.5, label: '05 // AI ANALYSIS' },
  { shape: shieldShape(true), spin: 'sway', cx: 0.17, cy: 0.52, label: '06 // SECURED' },
  { shape: shieldShape(true), spin: 'sway', cx: 0.84, cy: 0.56, label: '06 // SECURED' },
];

const PARTICLE = Array.from({ length: N }, (_, i) => {
  const r = mulberry32(1000 + i);
  return { delay: r(), angle: r() * Math.PI * 2, swirl: 0.25 + r() * 0.45, hue: r() };
});

const easeInOut = (x: number) => (x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2);
const smoothstep = (a: number, b: number, x: number) => {
  const t = Math.min(1, Math.max(0, (x - a) / (b - a)));
  return t * t * (3 - 2 * t);
};

function transform(p: P3, spin: Spin, t: number): P3 {
  let [x, y, z] = p;
  if (spin === 'radar') {
    const a = t * 0.0006;
    const c = Math.cos(a);
    const s = Math.sin(a);
    [x, y] = [x * c - y * s, x * s + y * c];
    // gentle tilt so the scope reads as a 3D disc
    const tilt = 0.35;
    [y, z] = [y * Math.cos(tilt), y * Math.sin(tilt)];
    return [x, y, z];
  }
  const a = spin === 'globe' ? t * 0.00035 : Math.sin(t * 0.0004) * 0.38;
  const c = Math.cos(a);
  const s = Math.sin(a);
  return [x * c + z * s, y, -x * s + z * c];
}

export default function CyberMorph() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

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
    let stageTarget = 0;
    let stageCurrent = 0;
    const bufA: P3[] = Array.from({ length: N }, () => [0, 0, 0]);
    const bufB: P3[] = Array.from({ length: N }, () => [0, 0, 0]);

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

    const readStage = () => {
      const anchor = window.innerHeight * 0.55;
      let k = 0;
      let local = 0;
      for (let i = 0; i < SECTION_IDS.length; i++) {
        const el = document.getElementById(SECTION_IDS[i]);
        if (!el) continue;
        const r = el.getBoundingClientRect();
        if (r.top <= anchor) {
          k = i;
          local = r.height > 0 ? (anchor - r.top) / r.height : 0;
        }
      }
      const morph = k < STAGES.length - 1 ? smoothstep(0.55, 1.0, local) : 0;
      stageTarget = Math.min(STAGES.length - 1, k + morph);
    };

    const draw = (t: number) => {
      ctx.clearRect(0, 0, width, height);
      if (width < 900) return;

      readStage();
      stageCurrent += (stageTarget - stageCurrent) * (reduceMotion ? 1 : 0.07);
      const s = Math.max(0, Math.min(STAGES.length - 1, stageCurrent));
      const ai = Math.floor(s);
      const bi = Math.min(STAGES.length - 1, ai + 1);
      const f = s - ai;
      const A = STAGES[ai];
      const B = STAGES[bi];
      const fe = easeInOut(f);

      const R = Math.max(110, Math.min(230, Math.min(width * 0.15, height * 0.3)));
      const cx = (A.cx + (B.cx - A.cx) * fe) * width;
      const cy = (A.cy + (B.cy - A.cy) * fe) * height;
      // Shrink a little mid-flight, like an object being lifted and carried.
      const travelScale = 1 - Math.sin(Math.PI * fe) * 0.18;

      for (let i = 0; i < N; i++) {
        bufA[i] = transform(A.shape[i], A.spin, t);
        bufB[i] = transform(B.shape[i], B.spin, t);
      }

      ctx.globalCompositeOperation = 'lighter';
      for (let i = 0; i < N; i++) {
        const p = PARTICLE[i];
        const fi = easeInOut(Math.min(1, Math.max(0, (f - p.delay * 0.35) / 0.65)));
        const a = bufA[i];
        const b = bufB[i];
        let x = a[0] + (b[0] - a[0]) * fi;
        let y = a[1] + (b[1] - a[1]) * fi;
        const z = a[2] + (b[2] - a[2]) * fi;
        const bulge = Math.sin(Math.PI * fi) * p.swirl;
        x += Math.cos(p.angle + t * 0.0012) * bulge;
        y += Math.sin(p.angle + t * 0.0012) * bulge;

        const persp = 1 / (1 + z * 0.32);
        const px = cx + x * R * persp * travelScale;
        const py = cy + y * R * persp * travelScale;
        const depth = 0.55 + 0.45 * (1 - (z + 1) / 2);

        // sky blue -> indigo -> violet across the cloud
        const h = (p.hue + s * 0.12) % 1;
        const cr = h < 0.5 ? 56 + (99 - 56) * (h / 0.5) : 99 + (168 - 99) * ((h - 0.5) / 0.5);
        const cg = h < 0.5 ? 189 + (102 - 189) * (h / 0.5) : 102 + (85 - 102) * ((h - 0.5) / 0.5);
        const cb = h < 0.5 ? 248 + (241 - 248) * (h / 0.5) : 241 + (247 - 241) * ((h - 0.5) / 0.5);

        ctx.beginPath();
        ctx.arc(px, py, 3.6 * persp, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${cr | 0}, ${cg | 0}, ${cb | 0}, ${0.07 * depth})`;
        ctx.fill();
        ctx.beginPath();
        ctx.arc(px, py, 1.25 * persp, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${Math.min(255, cr + 70) | 0}, ${Math.min(255, cg + 50) | 0}, 255, ${0.85 * depth})`;
        ctx.fill();
      }
      ctx.globalCompositeOperation = 'source-over';

      // Stage caption under the object, cross-fading between stages.
      const labelAlpha = Math.max(0, 1 - Math.abs(f - (f < 0.5 ? 0 : 1)) * 3);
      const label = f < 0.5 ? A.label : B.label;
      if (labelAlpha > 0.01) {
        ctx.font = '600 11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
        ctx.textAlign = 'center';
        ctx.fillStyle = `rgba(125, 211, 252, ${0.75 * labelAlpha})`;
        ctx.fillText(label, cx, cy + R * 1.18 * travelScale);
      }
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
    const onScroll = () => {
      if (reduceMotion) draw(0);
    };

    resize();
    readStage();
    stageCurrent = stageTarget;
    start();

    window.addEventListener('resize', onResize);
    window.addEventListener('scroll', onScroll, { passive: true });
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onScroll);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="fixed inset-0 z-20 pointer-events-none"
      style={{ mixBlendMode: 'screen', opacity: 0.85 }}
    />
  );
}
