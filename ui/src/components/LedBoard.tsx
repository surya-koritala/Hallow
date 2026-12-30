import { createEffect, onCleanup, onMount } from 'solid-js';

/** From the middle of one lamp to the next, in px */
const PITCH = 9;
/** The text is drawn this much larger, to see which lamps it covers. */
const FINE = 8;
const SWEEP_MS = 700;

interface Lamps {
  cols: number;
  rows: number;
  lit: Uint8Array;
}

/** The lamps that a text needs on a board of this size. */
function lampsOf(text: string, cols: number, rows: number, family: string): Lamps {
  const lit = new Uint8Array(cols * rows);
  const plan = document.createElement('canvas');
  plan.width = cols * FINE;
  plan.height = rows * FINE;
  const pen = plan.getContext('2d', { willReadFrequently: true });
  if (!pen) return { cols, rows, lit };
  pen.font = `800 ${rows * FINE * 0.9}px ${family}`;
  pen.textBaseline = 'alphabetic';
  const size = pen.measureText(text);
  const fit = Math.min(1, (plan.width * 0.92) / size.width);
  const tall = size.actualBoundingBoxAscent + size.actualBoundingBoxDescent;
  pen.setTransform(fit, 0, 0, fit, plan.width * 0.04, 0);
  const base = (plan.height / fit - tall) / 2 + size.actualBoundingBoxAscent;
  pen.fillText(text, 0, base);
  const ink = pen.getImageData(0, 0, plan.width, plan.height).data;
  for (let row = 0; row < rows; row += 1) {
    for (let col = 0; col < cols; col += 1) {
      let hits = 0;
      for (let y = 1; y < FINE; y += 2) {
        for (let x = 1; x < FINE; x += 2) {
          hits += ink[((row * FINE + y) * plan.width + col * FINE + x) * 4 + 3] > 127 ? 1 : 0;
        }
      }
      lit[row * cols + col] = hits >= 8 ? 1 : 0;
    }
  }
  return { cols, rows, lit };
}

/** A board of lamps with a short text on it. It lights up from the left when the text changes. */
export default function LedBoard(props: { text: string; label: string }) {
  let canvas: HTMLCanvasElement | undefined;
  let frame = 0;
  let shown = '';

  function draw() {
    if (!canvas) return;
    const pen = canvas.getContext('2d');
    const { width, height } = canvas.getBoundingClientRect();
    if (!pen || width < PITCH) return;
    const scale = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    const look = getComputedStyle(canvas);
    const [on, off] = ['--led-on', '--led-off'].map((name) => look.getPropertyValue(name).trim());
    const cols = Math.floor(width / PITCH);
    const rows = Math.floor(height / PITCH);
    const { lit } = lampsOf(props.text, cols, rows, look.fontFamily);
    const [left, top] = [(width - cols * PITCH) / 2, (height - rows * PITCH) / 2];
    const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const start = shown === props.text || calm ? -Infinity : performance.now();
    shown = props.text;

    const paint = (now: number) => {
      const edge = Math.min(cols, ((now - start) / SWEEP_MS) * cols);
      pen.setTransform(scale, 0, 0, scale, 0, 0);
      pen.clearRect(0, 0, width, height);
      for (const isLit of [false, true]) {
        pen.fillStyle = isLit ? on : off;
        pen.beginPath();
        for (let i = 0; i < lit.length; i += 1) {
          const col = i % cols;
          if ((lit[i] === 1 && col <= edge) !== isLit) continue;
          const x = left + (col + 0.5) * PITCH;
          const y = top + (Math.floor(i / cols) + 0.5) * PITCH;
          const radius = PITCH * (isLit ? 0.43 : 0.32);
          pen.moveTo(x + radius, y);
          pen.arc(x, y, radius, 0, Math.PI * 2);
        }
        pen.fill();
      }
      if (edge < cols) frame = requestAnimationFrame(paint);
    };
    cancelAnimationFrame(frame);
    paint(performance.now());
  }

  onMount(() => {
    const redraw = new ResizeObserver(draw);
    if (canvas) redraw.observe(canvas);
    // The colours change with the theme, and the letters with the font.
    const theme = new MutationObserver(draw);
    theme.observe(document.head, { subtree: true, attributeFilter: ['content'] });
    const scheme = window.matchMedia('(prefers-color-scheme: dark)');
    scheme.addEventListener('change', draw);
    void document.fonts.load('800 100px "Mona Sans"').then(draw);
    onCleanup(() => {
      redraw.disconnect();
      theme.disconnect();
      scheme.removeEventListener('change', draw);
      cancelAnimationFrame(frame);
    });
  });
  createEffect(() => {
    if (props.text !== shown) draw();
  });

  return <canvas ref={canvas} class="led-board" role="img" aria-label={props.label} />;
}
