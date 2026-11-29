"use strict";
const el = (t, text) => { const e = document.createElement(t); if (text !== undefined) e.textContent = text; return e; };
const load = () => { try { const d = JSON.parse(localStorage.getItem("panier")); return d && typeof d === "object" ? d : {}; } catch { return {}; } };
let cart = load();
const save = () => { try { localStorage.setItem("panier", JSON.stringify(cart)); } catch { /* stockage indisponible */ } };
const badge = () => { document.getElementById("count").textContent = Object.values(cart).reduce((a, b) => a + Number(b || 0), 0); };
badge();
for (const b of document.querySelectorAll("[data-add]")) b.addEventListener("click", () => {
  cart[b.dataset.add] = (cart[b.dataset.add] || 0) + 1; save(); badge();
  const t = b.textContent; b.textContent = "Ajouté"; setTimeout(() => { b.textContent = t; }, 1200);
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
    for (const i of ids) { const s = cat[i].price * cart[i]; sum += s; const tr = el("tr"); tr.append(el("td", cat[i].name), el("td", cart[i]), el("td", eur(s))); t.append(tr); }
    const f = el("tr"); f.append(el("th", "Total"), el("th", ""), el("th", eur(sum))); t.append(f);
    const b = el("button", "Vider le panier"); b.className = "btn ghost";
    b.addEventListener("click", () => { cart = {}; save(); badge(); draw(); });
    basket.append(t, b);
  };
  draw();
})();
