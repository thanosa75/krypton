"use strict";
// Shared by the pages. Every part is drawn from /api/state alone, which the engine computes from its event log.
const TOKEN = "__TOKEN__", $ = id => document.getElementById(id), drawn = {};

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null && v !== false) n.setAttribute(k, v === true ? "" : v);
  n.append(...kids.flat().filter(k => k != null && k !== false).map(k => k.nodeType ? k : String(k)));
  return n;
}
function link(url, text) { return /^https?:\/\//.test(url) ? el("a", {href: url, target: "_blank", rel: "noopener"}, text) : el("span", {}, text); }
function span(s) {
  s = Math.max(0, Math.floor(s));
  const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60, two = x => String(x).padStart(2, "0");
  return h ? `${h}:${two(m)}:${two(s % 60)}` : `${m}:${two(s % 60)}`;
}
function clock(t) { return new Date(t * 1000).toLocaleTimeString("en-GB"); }
function draw(id, data, make) {  // touches the page only when its data changed, so selections and input survive
  const key = JSON.stringify(data);
  if (drawn[id] === key) return;
  drawn[id] = key;
  $(id).replaceChildren(...[make()].flat().filter(Boolean));
}

const MODEL = {haiku: ["H", "Haiku"], sonnet: ["S", "Sonnet"], opus: ["O", "Opus"]};
function letter(m) { return (MODEL[m] || [m[0].toUpperCase()])[0]; }
function modelName(m) { return (MODEL[m] || ["", m])[1]; }
function badge(m) { return el("span", {class: `badge ${letter(m)}`, title: modelName(m)}, letter(m)); }
function legend() { return el("div", {class: "legend"}, ...Object.keys(MODEL).map(m => el("span", {}, badge(m), ` ${modelName(m)}`)), el("span", {}, el("span", {class: "badge P"}, "\u2022"), " Program, no model")); }

function drawNudges(s) {
  const nudges = Object.values(s.nudges).reverse();
  draw("nudges", nudges, () => nudges.map(n => el("li", {}, el("span", {class: n.state === "failed" ? "no" : n.state === "delivered" ? "yes" : "quiet"}, `${clock(n.t)} ${n.state} (${n.via})`), el("div", {}, n.text))));
}

async function post(path, body) {
  try {
    const r = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json", "X-Factory-Token": TOKEN}, body: JSON.stringify(body)});
    return r.ok ? "" : (await r.json()).error;
  } catch { return "The factory did not answer."; }
}
$("send").onsubmit = async e => {
  e.preventDefault();
  const error = await post("/api/nudge", {text: $("text").value});
  $("sent").textContent = error;
  if (!error) $("text").value = "";
};

async function tick() {
  try {
    const r = await fetch("/api/state");
    if (!r.ok) throw new Error(r.status);
    const s = await r.json();
    render(s);
    $("fresh").textContent = `Page refreshed ${clock(s.now)}` + (s.looked ? `, GitHub read ${clock(s.looked)}` : "");
    $("gone").hidden = true;
  } catch (e) { $("gone").hidden = false; console.error(e); }
  setTimeout(tick, 1000);
}
tick();
