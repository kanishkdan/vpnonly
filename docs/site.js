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
// button says so, a banner at the top counts the days, and it snows. All of it
// stops by itself once December 31 is over in every time zone, so it can't
// outlive the offer.
(() => {
  if (Date.now() >= Date.UTC(2027, 0, 1, 12)) return;
  const days = Math.ceil((new Date(2027, 0, 1) - Date.now()) / 864e5);
  const when = days > 1 ? `in ${days} days` : days === 1 ? "tomorrow" : "today";
  const promo = document.createElement("aside");
  promo.className = "promo";
  promo.setAttribute("aria-label", "Price change");
  promo.innerHTML = `<b>Price goes up ${when}.</b> VPNonly is $19 now and $29 from January 1. <a href="https://dodo.pe/get-vpnonly">Buy now</a>`;
  promo.querySelector("a").addEventListener("click", () => window.goatcounter?.count?.({ path: "buy-banner", event: true }));
  const snow = document.createElement("div");
  snow.className = "snow";
  snow.setAttribute("aria-hidden", "true");
  const some = (min, max) => (min + Math.random() * (max - min)).toFixed(2);
  snow.innerHTML = Array.from({ length: 90 }, () =>
    `<i style="left:${some(0, 100)}%;--size:${some(.6, 1.3)};--sway:${some(-40, 40)}px;--fall:${some(11, 26)}s;--from:-${some(0, 26)}s;opacity:${some(.35, .9)}"></i>`).join("");
  document.body.prepend(promo, snow);
  document.querySelectorAll('a.btn[href*="get-vpnonly"]').forEach(btn => {
    if (btn.closest(".buybar")) return;
    const note = document.createElement("p");
    note.className = "deal";
    note.innerHTML = "<b>$19 until December 31.</b> $29 from January 1.";
    (btn.closest(".cta") || btn).after(note);
  });
})();

// "Will it work with my VPN?", on the home page. Some people bought VPNonly
// for a VPN that can't hand out a WireGuard config, or without having a VPN
// at all, so the answer sits before the buy button, the no's included.
(() => {
  const box = document.querySelector(".fit");
  if (!box) return;
  const file = "Download a WireGuard config from your account and drop it in.";
  const answers = {
    nordvpn: ["Yes.", "Paste an access token once and pick a country or city."],
    mullvad: ["Yes.", file],
    protonvpn: ["Yes, the free plan too.", file],
    surfshark: ["Yes.", file],
    ivpn: ["Yes.", file],
    airvpn: ["Yes.", file],
    windscribe: ["Yes, on a paid plan.", "The free plan can't make the WireGuard config it needs."],
    torguard: ["Yes.", file],
    azirevpn: ["Yes.", file],
    ovpn: ["Yes.", file],
    server: ["Yes.", "Drop in the .conf file you'd give any WireGuard app.", "mullvad-proton"],
    expressvpn: ["No.", "ExpressVPN doesn't give out WireGuard configs, so there's nothing to import. Its own Mac app can do this."],
    clearvpn: ["No.", "ClearVPN doesn't give out a WireGuard config VPNonly can use.", ""],
    nymvpn: ["No.", "NymVPN can't export a WireGuard config, so there's nothing to import.", ""],
    other: ["If it gives you a WireGuard file, yes.", "Look for a .conf download in your account, often under manual setup. If there isn't one, VPNonly can't use it, so please don't buy it.", ""],
    none: ["You'll need one first.", "VPNonly isn't a VPN. It decides which apps use the one you have. Proton's free plan works, if you want to try it without paying for a VPN.", "protonvpn"],
  };
  const pick = box.querySelector("select"), out = box.querySelector("p");
  pick.addEventListener("change", () => {
    out.textContent = "";
    const a = answers[pick.value];
    if (!a) return;
    const yes = document.createElement("b");
    yes.textContent = a[0];
    out.append(yes, " " + a[1]);
    const guide = a[2] ?? pick.value;
    if (guide) {
      const link = document.createElement("a");
      link.href = `guides/${guide}-split-tunneling-mac.html`;
      link.textContent = "See how";
      out.append(" ", link);
    }
    window.goatcounter?.count?.({ path: "fit-" + pick.value, event: true });
  });
  box.hidden = false;
})();
