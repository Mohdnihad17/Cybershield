// Orthographically project a tilted sphere. Clip its hidden hemisphere.
export function mountGlobe(canvas) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const motion = matchMedia('(prefers-reduced-motion: reduce)');
  let frame, visible = true;
  function draw(time) {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    const scale = Math.min(devicePixelRatio, 2);
    if (canvas.width !== Math.round(w * scale) || canvas.height !== Math.round(h * scale)) {
      canvas.width = Math.round(w * scale);
      canvas.height = Math.round(h * scale);
    }
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const r = Math.min(h * .43, w * .38);
    const rotation = motion.matches ? .45 : time * .00009;
    function point(lat, lon) {
      const a = lon + rotation, x = Math.cos(lat) * Math.cos(a), y = Math.sin(lat), z = Math.cos(lat) * Math.sin(a);
      return [w * .5 + r * (x * .94 - y * .34), h * .5 + r * (x * .34 + y * .94), z];
    }
    function curve(sample) {
      ctx.beginPath();
      let previous = false;
      for (let i = 0; i <= 100; i++) {
        const [x,y,z] = sample(i / 100);
        if (z >= 0) { if (previous) ctx.lineTo(x,y); else ctx.moveTo(x,y); }
        previous = z >= 0;
      }
      ctx.stroke();
    }
    ctx.strokeStyle = '#54e6be80';
    for (let i = -8; i <= 8; i++) curve(t => point(i * Math.PI / 18, t * 2 * Math.PI));
    for (let i = 0; i < 32; i++) curve(t => point((t - .5) * Math.PI, i * Math.PI / 16));
    ctx.strokeStyle = '#99ffda';
    ctx.beginPath(); ctx.arc(w/2,h/2,r,0,2*Math.PI); ctx.stroke();
    for (let i = 0; i < 38; i++) {
      const [x,y,z] = point(Math.asin(2*(i+.5)/38-1),i*2.4);
      if (z < 0) continue;
      ctx.fillStyle = '#c4ffe0'; ctx.beginPath(); ctx.arc(x,y,2,0,2*Math.PI); ctx.fill();
    }
    if (visible && !motion.matches && !document.hidden) frame = requestAnimationFrame(draw);
  }
  function refresh() { cancelAnimationFrame(frame); if (visible) draw(performance.now()); }
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; refresh(); }).observe(canvas);
  new ResizeObserver(refresh).observe(canvas);
  motion.addEventListener('change', refresh);
  document.addEventListener('visibilitychange', refresh);
}
