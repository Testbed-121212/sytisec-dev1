/* =========================================================
   SYTISEC — main interactions
   Notes on security posture of THIS file:
   - Never references any email address or secret. The backend
     origin is the only remote endpoint this file talks to.
   - All server responses are treated as untrusted text and are
     rendered with textContent, never innerHTML.
   - No eval, no Function(), no inline event handlers.
   ========================================================= */
(function(){
  "use strict";

  // Backend API origin. Change this single constant when you deploy
  // the backend from /backend (see backend/README.md).
  var API_BASE = window.SYTISEC_API_BASE || "http://localhost:4000";

  document.getElementById("year").textContent = new Date().getFullYear();

  /* ---------------- Honeytoken trap link ----------------
     Points at the backend's honeytoken route. Never hardcoded as a
     static href in index.html so it can't be spotted by a static
     view-source scan without also seeing this file — and because the
     backend origin itself is only known at runtime. Real visitors
     never trigger this: it isn't in the tab order (tabindex="-1"),
     isn't in the accessibility tree (aria-hidden), and isn't clipped
     into view by any CSS anywhere on the page. */
  var trapLink = document.getElementById("trapLink");
  if (trapLink){
    trapLink.setAttribute("href", API_BASE + "/api/__canary");
  }

  /* ---------------- Custom cursor ---------------- */
  var hasFinePointer = window.matchMedia && window.matchMedia("(pointer: fine)").matches;
  if (!hasFinePointer){
    document.body.classList.add("no-fine-pointer");
  } else {
    var dot = document.querySelector(".cursor-dot");
    var ring = document.querySelector(".cursor-ring");
    var rx = 0, ry = 0, mx = 0, my = 0;
    window.addEventListener("mousemove", function(e){
      mx = e.clientX; my = e.clientY;
      dot.style.left = mx + "px"; dot.style.top = my + "px";
      if (!dot.classList.contains("is-live")){
        dot.classList.add("is-live");
        ring.classList.add("is-live");
        rx = mx; ry = my;
      }
    }, { passive: true });
    (function raf(){
      rx += (mx - rx) * 0.18; ry += (my - ry) * 0.18;
      ring.style.left = rx + "px"; ring.style.top = ry + "px";
      requestAnimationFrame(raf);
    })();
    document.querySelectorAll("a, button, input, textarea, select, label").forEach(function(el){
      el.addEventListener("mouseenter", function(){ ring.classList.add("is-active"); });
      el.addEventListener("mouseleave", function(){ ring.classList.remove("is-active"); });
    });
  }

  /* ---------------- Preloader handshake ---------------- */
  var LOG_LINES = [
    "resolving endpoint …",
    "negotiating cipher suite …",
    "verifying integrity …",
    "synchronized."
  ];
  var logEl = document.getElementById("handshakeLog");
  var fillEl = document.getElementById("progressFill");
  var preloader = document.getElementById("preloader");

  LOG_LINES.forEach(function(text, i){
    var span = document.createElement("div");
    span.className = "line" + (i === LOG_LINES.length - 1 ? " ok" : "");
    span.style.animationDelay = (i * 0.35) + "s";
    span.textContent = text;
    logEl.appendChild(span);
  });

  var pct = 0;
  var fillTimer = setInterval(function(){
    pct = Math.min(100, pct + Math.random() * 22);
    fillEl.style.width = pct + "%";
    if (pct >= 100) clearInterval(fillTimer);
  }, 220);

  window.addEventListener("load", function(){
    setTimeout(function(){
      preloader.classList.add("is-hidden");
      preloader.setAttribute("aria-hidden", "true");
      lockOscilloscope();
    }, 1400);
  });

  /* ---------------- Hero oscilloscope: negotiating -> locked ---------------- */
  function jaggedPath(){
    var pts = ["M0,130"];
    for (var x = 0; x <= 400; x += 20){
      var y = 130 + (Math.random() - 0.5) * 90;
      pts.push("L" + x + "," + y.toFixed(1));
    }
    return pts.join(" ");
  }
  function sinePath(){
    var pts = [];
    for (var x = 0; x <= 400; x += 4){
      var y = 130 + Math.sin(x / 18) * 46;
      pts.push((x === 0 ? "M" : "L") + x + "," + y.toFixed(1));
    }
    return pts.join(" ");
  }

  var trace = document.getElementById("scopeTrace");
  var scopeState = document.getElementById("scopeState");
  var jaggedTimer = null;

  if (trace){
    trace.setAttribute("d", jaggedPath());
    jaggedTimer = setInterval(function(){
      trace.setAttribute("d", jaggedPath());
    }, 220);
  }

  function lockOscilloscope(){
    if (!trace) return;
    clearInterval(jaggedTimer);
    trace.setAttribute("d", sinePath());
    trace.classList.add("locked");
    scopeState.textContent = "LOCKED";
    scopeState.classList.add("locked");
  }

  /* ---------------- Rail nav: active section + smooth scroll ---------------- */
  var dots = Array.prototype.slice.call(document.querySelectorAll(".rail-dot"));
  var sections = dots.map(function(d){ return document.querySelector(d.getAttribute("href")); }).filter(Boolean);

  if ("IntersectionObserver" in window){
    var navObserver = new IntersectionObserver(function(entries){
      entries.forEach(function(entry){
        if (entry.isIntersecting){
          var id = "#" + entry.target.id;
          dots.forEach(function(d){ d.classList.toggle("is-active", d.getAttribute("href") === id); });
        }
      });
    }, { threshold: 0.4 });
    sections.forEach(function(s){ navObserver.observe(s); });

    /* ---------------- Reveal on scroll ---------------- */
    var revealObserver = new IntersectionObserver(function(entries, obs){
      entries.forEach(function(entry){
        if (entry.isIntersecting){
          entry.target.classList.add("in-view");
          obs.unobserve(entry.target);
        }
      });
    }, { threshold: 0.15 });
    document.querySelectorAll(".reveal").forEach(function(el){ revealObserver.observe(el); });
  } else {
    // Fallback for very old browsers: just show everything.
    document.querySelectorAll(".reveal").forEach(function(el){ el.classList.add("in-view"); });
  }

  /* ================================================================
     CONTACT / FEEDBACK FORM
     Security posture (client side):
       - No destination email address anywhere in this file or the DOM.
       - CSRF token fetched fresh from the backend and sent back on submit.
       - Honeypot field must stay empty (bots that autofill every field
         are rejected server-side; we don't rely on this alone).
       - All validation the browser can skip is re-checked on the server;
         this file's checks are only a fast, friendly first pass.
       - Server responses are rendered with textContent only.
     ================================================================ */
  var form = document.getElementById("contactForm");
  var statusEl = document.getElementById("cf-status");
  var submitBtn = document.getElementById("cf-submit");
  var csrfInput = document.getElementById("cf-csrf");

  function fetchCsrfToken(){
    fetch(API_BASE + "/api/csrf-token", { credentials: "include" })
      .then(function(r){ return r.ok ? r.json() : Promise.reject(); })
      .then(function(data){ if (data && data.csrfToken) csrfInput.value = data.csrfToken; })
      .catch(function(){ /* Backend not reachable yet — form will still submit and server re-validates */ });
  }
  fetchCsrfToken();

  function setStatus(text, kind){
    statusEl.textContent = text;               // textContent only — never render server text as HTML
    statusEl.className = "form-status" + (kind ? " " + kind : "");
  }

  if (form){
    form.addEventListener("submit", function(e){
      e.preventDefault();

      // Honeypot: if this hidden field has any value, silently drop the
      // submission client-side too (defense in depth; the server enforces
      // this independently and will not indicate to the sender either way).
      var hp = form.querySelector("#cf-website");
      if (hp && hp.value){
        setStatus("Message received.", "ok");
        form.reset();
        return;
      }

      var name = form.name.value.trim();
      var email = form.email.value.trim();
      var message = form.message.value.trim();

      if (name.length < 2 || name.length > 120){
        setStatus("Please enter your name.", "err"); return;
      }
      var emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailPattern.test(email) || email.length > 180){
        setStatus("Please enter a valid email address.", "err"); return;
      }
      if (message.length < 10 || message.length > 4000){
        setStatus("Message should be between 10 and 4000 characters.", "err"); return;
      }

      var payload = {
        name: name,
        email: email,
        organization: form.organization.value.trim().slice(0, 160),
        message: message,
        rating: (form.querySelector("input[name=rating]:checked") || {}).value || null,
        website: hp ? hp.value : "",
        csrfToken: csrfInput.value
      };

      submitBtn.disabled = true;
      setStatus("Sending securely …");

      fetch(API_BASE + "/api/contact", {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfInput.value
        },
        body: JSON.stringify(payload)
      })
      .then(function(res){ return res.json().then(function(body){ return { ok: res.ok, body: body }; }); })
      .then(function(result){
        submitBtn.disabled = false;
        if (result.ok){
          setStatus(result.body.message || "Message received. We'll be in touch.", "ok");
          form.reset();
          fetchCsrfToken(); // rotate token after use
        } else {
          setStatus(result.body.message || "Something went wrong. Please try again.", "err");
        }
      })
      .catch(function(){
        submitBtn.disabled = false;
        setStatus("Could not reach the server. Please try again shortly, or email us via the details provided to you directly.", "err");
      });
    });
  }
})();
