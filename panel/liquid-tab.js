"use strict";
/* Jetpack Compose LiquidBottomTabs 复刻（非 Rust）：弹簧拖动、速度拉伸、
   按压透镜升起、停留切页、SDF 折射位移图。其余面板逻辑仍是 Rust wasm。 */
(function () {
  var S = { x: 0, v: 0, target: 0, p: 0, pv: 0, sel: 0, init: false,
            drag: false, moved: false, downX: 0, dwellIdx: -1, dwellAt: 0,
            suppressClick: false, raf: 0, last: 0, hx: 50 };
  var TABS = 4;

  function nav() { return document.querySelector(".navbar"); }
  function reduced() {
    var app = document.querySelector(".app");
    return (app && app.dataset.anim === "0") ||
      (window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches);
  }
  function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }

  /* ---------- SDF 折射位移图（对应 Compose lens() AGSL） ---------- */
  function sdf(px, py, w, h, r) {
    var qx = Math.abs(px - w / 2) - (w / 2 - r);
    var qy = Math.abs(py - h / 2) - (h / 2 - r);
    var ax = Math.max(qx, 0), ay = Math.max(qy, 0);
    return Math.hypot(ax, ay) + Math.min(Math.max(qx, qy), 0) - r;
  }
  function dispMap(w, h, refrH, refrAmt, scale) {
    w = Math.max(2, Math.round(w)); h = Math.max(2, Math.round(h));
    var c = document.createElement("canvas"); c.width = w; c.height = h;
    var ctx = c.getContext("2d"), img = ctx.createImageData(w, h), d = img.data;
    var r = h / 2;
    for (var y = 0; y < h; y++) for (var x = 0; x < w; x++) {
      var dist = -sdf(x + .5, y + .5, w, h, r); /* >0 在胶囊内 */
      var dx = 0, dy = 0;
      if (dist > 0 && dist < refrH) {
        var e = 1.5;
        var gx = sdf(x + e, y, w, h, r) - sdf(x - e, y, w, h, r);
        var gy = sdf(x, y + e, w, h, r) - sdf(x, y - e, w, h, r);
        var gl = Math.hypot(gx, gy) || 1;
        var t = 1 - dist / refrH;
        var amt = refrAmt * t * t * (3 - 2 * t); /* smoothstep 衰减 */
        dx = -(gx / gl) * amt; dy = -(gy / gl) * amt; /* 向内采样=边缘弯折 */
      }
      var i = (y * w + x) * 4;
      d[i] = clamp(128 + dx / scale * 127, 0, 255);
      d[i + 1] = clamp(128 + dy / scale * 127, 0, 255);
      d[i + 2] = 128; d[i + 3] = 255;
    }
    ctx.putImageData(img, 0, 0);
    return c.toDataURL("image/png");
  }
  var SVGNS = "http://www.w3.org/2000/svg";
  function el(name, attrs) {
    var e = document.createElementNS(SVGNS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }
  var filtersReady = false;
  function buildFilters() {
    var n = nav(); if (!n) return;
    var rect = n.getBoundingClientRect();
    if (rect.width < 50) return;
    var lensW = (rect.width - 8) / TABS, lensH = rect.height - 8;
    var svg = document.getElementById("nora-lq-svg");
    if (!svg) {
      svg = el("svg", { id: "nora-lq-svg", width: 0, height: 0,
        style: "position:absolute;width:0;height:0;pointer-events:none" });
      var defs = el("defs", {});
      /* bar: lens(24,24) */
      var fb = el("filter", { id: "nora-lq-bar", x: "-20%", y: "-60%", width: "140%", height: "220%", "color-interpolation-filters": "sRGB" });
      fb.appendChild(el("feImage", { id: "nora-lq-bar-map", result: "map", preserveAspectRatio: "none" }));
      fb.appendChild(el("feDisplacementMap", { in: "SourceGraphic", in2: "map", scale: 24, xChannelSelector: "R", yChannelSelector: "G" }));
      defs.appendChild(fb);
      /* indicator: lens(10p,14p) + chromaticAberration 三通道色散 */
      var fl = el("filter", { id: "nora-lq-lens", x: "-30%", y: "-70%", width: "160%", height: "240%", "color-interpolation-filters": "sRGB" });
      fl.appendChild(el("feImage", { id: "nora-lq-lens-map", result: "map", preserveAspectRatio: "none" }));
      /* 单通道折射；色散用 CSS 红/蓝边缘内阴影随 p 出现（Chromium 三通道合成会压暗） */
      fl.appendChild(el("feDisplacementMap", { id: "nora-lq-disp-G",
        in: "SourceGraphic", in2: "map", scale: 3,
        xChannelSelector: "R", yChannelSelector: "G" }));
      defs.appendChild(fl);
      svg.appendChild(defs);
      document.body.appendChild(svg);
    }
    var bm = document.getElementById("nora-lq-bar-map");
    bm.setAttribute("href", dispMap(rect.width, rect.height, 24, 24, 24));
    bm.setAttribute("width", rect.width); bm.setAttribute("height", rect.height);
    var lm = document.getElementById("nora-lq-lens-map");
    lm.setAttribute("href", dispMap(lensW, lensH, 10, 14, 14));
    lm.setAttribute("width", lensW); lm.setAttribute("height", lensH);
    filtersReady = true;
    if (window.CSS && CSS.supports && CSS.supports("backdrop-filter", "url(#nora-lq-bar)"))
      n.classList.add("lq-refract");
  }

  /* ---------- 渲染 ---------- */
  function apply() {
    var n = nav(); if (!n) return;
    var lens = n.querySelector(".nav-lens"); if (!lens) return;
    var w = n.getBoundingClientRect().width;
    var tabW = (w - 8) / TABS;
    var stretch = 1 + Math.min(.30, Math.abs(S.v) * .060) * (.35 + .65 * S.p);
    var sy = 1 + .13 * S.p - (stretch - 1) * .55;
    lens.style.transform =
      "translateX(" + (S.x * tabW).toFixed(2) + "px) scale(" +
      stretch.toFixed(4) + "," + sy.toFixed(4) + ")";
    lens.style.setProperty("--lq-p", S.p.toFixed(3));
    lens.style.setProperty("--lq-hx", S.hx.toFixed(1) + "%");
    var btns = n.querySelectorAll(".nav-btn");
    for (var i = 0; i < btns.length; i++) {
      var a = clamp(1 - Math.abs(S.x - i), 0, 1);
      btns[i].style.setProperty("--lq-a", (a * a * (3 - 2 * a)).toFixed(3));
    }
  }
  function spring(cur, vel, target, k, c, dt) {
    var a = k * (target - cur) - c * vel;
    vel += a * dt; cur += vel * dt;
    return [cur, vel];
  }
  function tick(now) {
    if (S.raf) cancelAnimationFrame(S.raf);
    if (S.timer) clearTimeout(S.timer);
    S.raf = 0; S.timer = 0;
    var dt = Math.min(.05, Math.max(.001, (now - S.last) / 1000 || .016));
    S.last = now;
    if (reduced()) { S.x = S.target; S.v = 0; S.p = 0; S.pv = 0; apply(); return; }
    var steps = 5, h = dt / steps, r;
    for (var i = 0; i < steps; i++) {
      r = spring(S.x, S.v, S.target, 380, 34, h); S.x = r[0]; S.v = r[1];
      r = spring(S.p, S.pv, S.drag ? 1 : 0, 460, 38, h); S.p = r[0]; S.pv = r[1];
    }
    S.p = clamp(S.p, 0, 1.15);
    /* 色散/折射强度随按压进度 p（Compose lens(10p,14p)） */
    if (filtersReady) {
      var base = 3 + 11 * S.p;
      [["R", 1.10], ["G", 1.0], ["B", .90]].forEach(function (ch) {
        var d = document.getElementById("nora-lq-disp-" + ch[0]);
        if (d) d.setAttribute("scale", (base * ch[1]).toFixed(2));
      });
    }
    apply();
    var busy = S.drag || Math.abs(S.x - S.target) > .0006 || Math.abs(S.v) > .004 ||
               Math.abs(S.p - (S.drag ? 1 : 0)) > .003 || Math.abs(S.pv) > .01;
    if (busy) kick();
    else { S.x = S.target; S.v = 0; S.last = 0; apply(); }
  }
  function kick() {
    if (S.raf || S.timer) return;
    if (!S.last) S.last = performance.now();
    S.raf = requestAnimationFrame(tick);
    S.timer = setTimeout(function () { tick(performance.now()); }, 80); /* rAF 被节流时兜底 */
  }

  /* ---------- 增强（面板每次重渲染后） ---------- */
  function enhance() {
    var n = nav(); if (!n) return;
    if (!n.querySelector(".nav-lens")) {
      var lens = document.createElement("span");
      lens.className = "nav-lens"; lens.setAttribute("aria-hidden", "true");
      n.insertBefore(lens, n.firstChild);
      if (!filtersReady) buildFilters();
      else if (window.CSS && CSS.supports && CSS.supports("backdrop-filter", "url(#nora-lq-bar)"))
        n.classList.add("lq-refract");
    }
    var btns = n.querySelectorAll(".nav-btn"), sel = 0;
    for (var i = 0; i < btns.length; i++)
      if (btns[i].classList.contains("on")) sel = i;
    if (!S.init) { S.init = true; S.x = S.target = S.sel = sel; }
    else if (!S.drag && sel !== S.sel) { S.sel = sel; S.target = sel; kick(); }
    apply();
  }
  var root = document.getElementById("root");
  if (root && window.MutationObserver)
    new MutationObserver(enhance).observe(root, { childList: true });

  /* ---------- 手势 ---------- */
  function idxFloat(e, n) {
    var rect = n.getBoundingClientRect();
    var tabW = (rect.width - 8) / TABS;
    return clamp((e.clientX - rect.left - 4) / tabW - .5, 0, TABS - 1);
  }
  function select(i) {
    var n = nav(); if (!n) return;
    var btn = n.querySelectorAll(".nav-btn")[i];
    if (!btn || i === S.sel) return;
    S.sel = i; S.target = i;
    var sup = S.suppressClick; S.suppressClick = false;
    btn.click(); /* 走原有 click 桥：Rust 切页 + 震动 */
    S.suppressClick = sup;
    kick();
  }
  document.addEventListener("pointerdown", function (e) {
    var n = e.target.closest && e.target.closest(".navbar");
    if (!n || e.button > 0) return;
    S.drag = true; S.moved = false; S.downX = e.clientX;
    S.dwellIdx = -1;
    try { n.setPointerCapture(e.pointerId); } catch (err) {}
    S.target = idxFloat(e, n);
    var rect = n.getBoundingClientRect(), tabW = (rect.width - 8) / TABS;
    S.hx = clamp(((e.clientX - rect.left - 4) - S.target * tabW) / tabW * 100, 0, 100);
    kick();
  });
  document.addEventListener("pointermove", function (e) {
    if (!S.drag) return;
    var n = nav(); if (!n) return;
    e.preventDefault();
    if (Math.abs(e.clientX - S.downX) > 6) S.moved = true;
    S.target = idxFloat(e, n);
    var rect = n.getBoundingClientRect(), tabW = (rect.width - 8) / TABS;
    S.hx = clamp(((e.clientX - rect.left - 4) - S.target * tabW) / tabW * 100, 0, 100);
    /* 停留切页：拖到某页停 120ms 先切，不用等抬手 */
    var near = Math.round(S.target), now = performance.now();
    if (near !== S.dwellIdx) { S.dwellIdx = near; S.dwellAt = now; }
    else if (S.moved && near !== S.sel && now - S.dwellAt > 120) select(near);
    kick();
  }, { passive: false });
  function endDrag(e) {
    if (!S.drag) return;
    S.drag = false;
    S.suppressClick = true;
    setTimeout(function () { S.suppressClick = false; }, 350);
    var near = Math.round(clamp(S.target, 0, TABS - 1));
    S.target = near;
    if (near !== S.sel) select(near);
    kick();
  }
  document.addEventListener("pointerup", endDrag);
  document.addEventListener("pointercancel", endDrag);
  document.addEventListener("click", function (e) {
    if (S.suppressClick && e.target.closest && e.target.closest(".navbar")) {
      e.preventDefault(); e.stopPropagation();
    }
  }, true);
  var resizeTimer = 0;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { buildFilters(); apply(); }, 160);
  });
  enhance();
})();
