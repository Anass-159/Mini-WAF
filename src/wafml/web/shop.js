"use strict";
const el = (t, text) => { const e = document.createElement(t); if (text !== undefined) e.textContent = text; return e; };
const load = () => { try { const d = JSON.parse(localStorage.getItem("panier")); return d && typeof d === "object" ? d : {}; } catch { return {}; } };
let cart = load();
const save = () => { try { localStorage.setItem("panier", JSON.stringify(cart)); } catch { /* stockage indisponible */ } };
const badge = () => { document.getElementById("count").textContent = Object.values(cart).reduce((a, b) => a + Number(b || 0), 0); };
badge();
for (const b of document.querySelectorAll("[data-add]")) b.addEventListener("click", () => {
  cart[b.dataset.add] = (cart[b.dataset.add] || 0) + 1; save(); badge(); fly(b);
  b.dataset.label ||= b.textContent;  // deux clics rapides ne figent pas « Ajouté »
  b.textContent = "Ajouté"; clearTimeout(b.timer); b.timer = setTimeout(() => { b.textContent = b.dataset.label; }, 1200);
});

const review = document.getElementById("review");
if (review) review.addEventListener("submit", async ev => {
  ev.preventDefault();
  const msg = document.getElementById("rvmsg"), box = document.getElementById("rv");
  try {
    const r = await fetch("/comment", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ comment: box.value }) });
    msg.textContent = r.status === 201 ? "Merci, votre avis a été reçu." : r.status === 403 ? "Votre avis a été bloqué par le pare-feu." : "L’avis n’a pas pu être envoyé.";
    if (r.status === 201) box.value = "";
  } catch { msg.textContent = "La boutique ne répond pas."; }
});

const basket = document.getElementById("basket");
if (basket) (async () => {
  const eur = v => v.toFixed(2).replace(".", ",") + " €";
  let cat;
  try { cat = await (await fetch("/catalogue.json")).json(); } catch { basket.append(el("p", "Le panier est indisponible.")); return; }
  const draw = () => {
    basket.replaceChildren();
    const ids = Object.keys(cart).filter(i => Object.hasOwn(cat, i));
    if (!ids.length) {
      const a = el("a", "Voir les produits"); a.href = "/search?q="; a.className = "btn";
      basket.append(el("p", "Votre panier est vide."), a); return;
    }
    const t = el("table"), h = el("tr"); for (const x of ["Produit", "Quantité", "Total"]) h.append(el("th", x));
    t.append(h); let sum = 0;
    for (const i of ids) { const s = cat[i].price * cart[i]; sum += s; const tr = el("tr"); const q = el("div"), td = el("td"); q.className = "qty";
      const step = (sign, label, d) => { const b = el("button", sign); b.type = "button"; b.setAttribute("aria-label", label + " : " + cat[i].name);
        b.addEventListener("click", () => { cart[i] = Number(cart[i]) + d; if (!(cart[i] > 0)) delete cart[i]; save(); badge(); draw();
          const next = [...basket.querySelectorAll("button")].find(x => x.getAttribute("aria-label") === b.getAttribute("aria-label")) || basket.querySelector("button, a"); if (next) next.focus(); });
        return b; };
      q.append(step("−", "Retirer un article", -1), el("span", cart[i]), step("+", "Ajouter un article", 1)); td.append(q);
      tr.append(el("td", cat[i].name), td, el("td", eur(s))); t.append(tr); }
    const f = el("tr"); f.append(el("th", "Total"), el("th", ""), el("th", eur(sum))); t.append(f);
    const b = el("button", "Vider le panier"); b.className = "btn ghost";
    b.addEventListener("click", () => { cart = {}; save(); badge(); draw(); });
    basket.append(t, b);
  };
  draw();
})();

// --- effets (GSAP). Sans script ou avec animations réduites, tout reste visible et utilisable.
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches || typeof gsap === "undefined";
function fly(button) {
  if (calm) return;
  const box = button.closest(".card, .detail"), src = box && box.querySelector(".pic svg");
  if (!src) return;
  const a = src.getBoundingClientRect(), b = document.getElementById("count").getBoundingClientRect(), f = el("div");
  f.className = "flyer"; f.setAttribute("aria-hidden", "true"); f.append(src.cloneNode(true)); document.body.append(f);
  gsap.set(f, { width: a.width, height: a.height, x: a.left, y: a.top });
  const x = b.left + b.width / 2 - a.width / 2, y = b.top + b.height / 2 - a.height / 2;
  gsap.timeline({ onComplete: () => f.remove() })
    .to(f, { x, duration: .75, ease: "power2.inOut" }, 0)
    .to(f, { y, duration: .75, ease: "back.in(1.1)" }, 0)
    .to(f, { scale: .08, rotation: 200, duration: .75, ease: "power2.in" }, 0)
    .fromTo("#count", { scale: 1.9 }, { scale: 1, duration: .5, ease: "expo.out" });
}
if (!calm) {
  const hero = document.querySelector(".hero");
  if (hero) {
    const items = [...hero.querySelectorAll(".float")];
    gsap.timeline()
      .from(".sun", { scale: 0, duration: 1.1, ease: "expo.out" })
      .from(".hero h1 span", { yPercent: 115, duration: 1, stagger: .09, ease: "expo.out" }, .1)
      .from(".hero p, .hero .btn", { opacity: 0, y: 24, duration: .7, stagger: .1, ease: "expo.out" }, .5)
      .from(items, { y: 380, rotation: () => gsap.utils.random(-70, 70), opacity: 0, duration: 1.1, stagger: .08, ease: "back.out(1.2)" }, .25);
    // flottement sur le dessin, parallaxe sur son conteneur : les deux ne se disputent pas la même propriété
    const drift = items.map((e, i) => gsap.to(e.firstElementChild, { y: i % 2 ? 16 : -18, rotation: i % 2 ? 4 : -5, transformOrigin: "50% 50%", duration: 2.4 + i * .35, repeat: -1, yoyo: true, ease: "sine.inOut" }));
    new IntersectionObserver(es => { const on = es[es.length - 1].isIntersecting; for (const t of drift) t.paused(!on); }).observe(hero);
    if (matchMedia("(hover: hover)").matches) {
      const px = items.map(e => gsap.quickTo(e, "xPercent", { duration: .8, ease: "power3" }));
      hero.addEventListener("pointermove", ev => { const k = ev.clientX / innerWidth - .5; px.forEach((f, i) => f(k * (i % 2 ? -22 : 16 + i * 3))); });
    }
  }
  const reveal = new IntersectionObserver(es => {
    const seen = es.filter(e => e.isIntersecting).map(e => e.target);
    for (const e of seen) reveal.unobserve(e);
    if (seen.length) gsap.from(seen, { y: 60, opacity: 0, duration: .8, stagger: .06, ease: "expo.out", clearProps: "transform,opacity" });
  }, { rootMargin: "0px 0px -20px" });
  for (const e of document.querySelectorAll(".card, .aisle, .greet")) reveal.observe(e);
  if (document.querySelector(".detail")) gsap.from(".detail .pic svg", { scale: .4, rotation: -35, opacity: 0, transformOrigin: "50% 50%", duration: 1, ease: "back.out(1.5)" });
  if (document.querySelector(".welcome")) gsap.from(".welcome", { yPercent: 12, opacity: 0, duration: .8, ease: "expo.out" });
}
