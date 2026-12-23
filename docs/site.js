// Shared by every page. Phones only: a slim buy bar that slides up once the
// page's first buy button (or, on pages without one, the nav) has scrolled
// away, and gets out of the way again near the page's own closing button and
// the footer, so it never covers either.
(() => {
  const bar = document.querySelector(".buybar");
  if (!bar || !("IntersectionObserver" in window)) return;
  const phone = matchMedia("(max-width: 759px)");
  const start = document.querySelector(".hero .btn") || document.querySelector(".nav");
  const ends = document.querySelectorAll("#buy, .solo .cta, .foot");
  const near = new Set();
  let past = false;
  const update = () => bar.classList.toggle("show", phone.matches && past && near.size === 0);
  new IntersectionObserver(([e]) => {
    past = !e.isIntersecting && e.boundingClientRect.top < 0;
    update();
  }).observe(start);
  const io = new IntersectionObserver(entries => {
    entries.forEach(e => (e.isIntersecting ? near.add(e.target) : near.delete(e.target)));
    update();
  });
  ends.forEach(el => io.observe(el));
  if (phone.addEventListener) phone.addEventListener("change", update);
  bar.hidden = false;
})();

// What people say: the row of quotes loops for ever. It's cloned enough times
// to cover the widest screen, then slides left by exactly one row and starts
// again, so the copy takes the original's place without a jump. About 40px a
// second, however many quotes there are. Anyone who asked their system for
// less motion keeps the plain row, which they can swipe.
(() => {
  const box = document.querySelector(".quotes");
  const track = box && box.querySelector(".quotes-track");
  if (!track || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const cards = [...track.children];
  box.classList.add("loop");
  const row = cards.at(-1).offsetLeft + cards.at(-1).offsetWidth - cards[0].offsetLeft;
  if (row < 1) { box.classList.remove("loop"); return; }
  const copies = Math.ceil(Math.max(innerWidth, screen.width || 0) / row) + 1;
  for (let n = 0; n < copies; n++) {
    cards.forEach(card => {
      const copy = card.cloneNode(true);
      copy.setAttribute("aria-hidden", "true");
      copy.inert = true;
      track.appendChild(copy);
    });
  }
  const shift = track.children[cards.length].offsetLeft - cards[0].offsetLeft;
  box.style.setProperty("--shift", `${shift}px`);
  box.style.setProperty("--loop", `${Math.round(shift / 40)}s`);
  const pause = document.querySelector(".quotes-pause");
  if (!pause) return;
  pause.hidden = false;
  pause.addEventListener("click", () => {
    const paused = box.classList.toggle("paused");
    pause.setAttribute("aria-pressed", String(paused));
    pause.textContent = paused ? "Play" : "Pause";
  });
})();

// The price goes from $19 to $29 on January 1, 2027. Until then every buy
// button says so. The note stops by itself once December 31 is over in every
// time zone, so it can't outlive the offer.
(() => {
  if (Date.now() >= Date.UTC(2027, 0, 1, 12)) return;
  document.querySelectorAll('a.btn[href*="get-vpnonly"]').forEach(btn => {
    if (btn.closest(".buybar")) return;
    const note = document.createElement("p");
    note.className = "deal";
    note.innerHTML = "<b>$19 until December 31.</b> $29 from January 1.";
    (btn.closest(".cta") || btn).after(note);
  });
})();
