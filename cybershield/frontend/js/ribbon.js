// A projected, rippling annulus drawn as concentric filaments.
export function mountRibbon(canvas) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  let frame, visible = true, pointer = 0, lean = 0;
  canvas.parentElement.addEventListener('pointermove', event => {
    const bounds = canvas.parentElement.getBoundingClientRect();
    pointer = (event.clientX - bounds.left) / bounds.width - .5;
  });
  canvas.parentElement.addEventListener('pointerleave', () => { pointer = 0; });
  function paint(time) {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    const dpr = Math.min(devicePixelRatio, 1.75);
    if (canvas.width !== Math.round(w*dpr) || canvas.height !== Math.round(h*dpr)) {
      canvas.width = Math.round(w*dpr); canvas.height = Math.round(h*dpr);
    }
    ctx.setTransform(dpr,0,0,dpr,0,0); ctx.clearRect(0,0,w,h);
    ctx.translate(w*.52,h*.5);
    lean += (pointer-lean)*.035;
    const t = reduce.matches ? .7 : time*.00048;
    ctx.rotate(-.35 + (reduce.matches ? 0 : lean*.16));
    const r = Math.min(w*.34,h*.52);
    const ink = ctx.createLinearGradient(-r,-r*.5,r,r*.5);
    for (const [stop,color] of [[0,'#685af4'],[.22,'#9895ff'],[.46,'#9efaff'],[.63,'#7861ff'],[.84,'#fc9de7'],[1,'#a454fc']]) ink.addColorStop(stop,color);
    ctx.strokeStyle = ink;
    for (let band=0; band<45; band++) {
      const v=band/44, radius=r*(.51+v*.57);
      ctx.beginPath();
      for (let j=0;j<=140;j++) {
        const a=j*Math.PI*2/140, fold=Math.sin(3*a+t+v*1.8);
        const x=Math.cos(a)*radius*(1+.14*fold);
        const y=Math.sin(a)*radius*.52+fold*r*(.18+.14*v)+Math.cos(a*2-t)*r*.09;
        if(j) ctx.lineTo(x,y); else ctx.moveTo(x,y);
      }
      ctx.globalAlpha=.52+.43*v; ctx.stroke();
    }
    ctx.globalAlpha=1;
    if(visible && !document.hidden && !reduce.matches) frame=requestAnimationFrame(paint);
  }
  function refresh(){cancelAnimationFrame(frame); if(visible && !document.hidden) paint(performance.now());}
  new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;refresh();}).observe(canvas);
  new ResizeObserver(refresh).observe(canvas);
  reduce.addEventListener('change',refresh);
  document.addEventListener('visibilitychange',refresh);
}
