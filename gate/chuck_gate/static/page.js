// The gate's page. Everything shown comes from the gate as plain values and
// is put on the page as text, never as markup.
"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) { e.textContent = String(text); }
  if (cls) { e.className = cls; }
  return e;
}
function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } return node; }
function say(text) { $("message").textContent = text || ""; }
function fact(parent, name, value, cls) {
  const row = el("div", null, "fact");
  row.append(el("span", name), el("span", value === null || value === undefined ? "-" : value, cls));
  parent.append(row);
}
function button(text, onClick, cls) {
  const b = el("button", text, cls);
  b.type = "button";
  let note = null;
  b.addEventListener("click", async () => {
    b.disabled = true;
    if (note) { note.remove(); note = null; }
    try { await onClick(); } catch (e) {
      const words = "Not done: " + problem(e);
      say(words);
      // Said beside the button too. The message line is at the top of a long
      // page: on a phone a button far down looked as if it did nothing.
      if (b.isConnected) {
        note = el("p", words, "failed");
        note.setAttribute("role", "alert");
        b.after(note);
      }
    }
    b.disabled = false;
  });
  return b;
}
function input(labelText, type, parent) {
  const l = el("label", labelText);
  const i = el("input");
  i.type = type || "text";
  i.autocomplete = "off";
  l.append(i);
  parent.append(l);
  return i;
}
function problem(e) {
  if (e && e.gate) { return e.gate; }
  if (e && e.name === "NotAllowedError") { return "the approver was cancelled or timed out"; }
  return (e && e.message) || String(e);
}

// ---- money: the gate counts in millionths of a dollar --------------------

function dollars(micro) {
  if (micro === null || micro === undefined) { return "-"; }
  const sign = micro < 0 ? "-" : "";
  const m = Math.abs(micro);
  const whole = Math.floor(m / 1e6);
  let frac = String(m % 1e6).padStart(6, "0").replace(/0+$/, "");
  if (frac.length < 2) { frac = frac.padEnd(2, "0"); }
  return sign + "$" + whole + "." + frac;
}
function micro(text) {
  const m = /^\s*\$?(\d{1,7})(?:\.(\d{1,6}))?\s*$/.exec(text);
  if (!m) { throw new Error("write an amount like 12.50"); }
  return Number(m[1]) * 1e6 + Number((m[2] || "").padEnd(6, "0"));
}
function whole(text) {
  if (!/^\s*\d{1,12}\s*$/.test(text)) { throw new Error("write a whole number, digits only"); }
  return Number(text);
}
function megabytes(bytes) {
  return bytes === null || bytes === undefined ? "-" : (bytes / 1048576).toFixed(1) + " MB";
}
function when(seconds) {
  return seconds ? new Date(seconds * 1000).toLocaleString() : "-";
}

// ---- talking to the gate --------------------------------------------------

async function ask(name, args) {
  const r = await fetch("/page/" + name, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(args || {}), cache: "no-store", credentials: "omit",
    redirect: "error", referrerPolicy: "no-referrer",
  });
  return r.json();
}
async function must(name, args) {
  const out = await ask(name, args);
  if (!out.ok) { const e = new Error(out.error); e.gate = "the gate said " + out.error; throw e; }
  return out;
}

// ---- a new release brings a new page ---------------------------------------
// An open tab keeps running the script it was loaded with, and "Refresh"
// only fetches numbers. So the page notes which release the gate ran when
// the page was loaded, and loads itself again when the gate runs another.
let pageRelease = null;       // the release this script came from, once known
let loadedBlind = false;      // the gate did not answer before that was known
let updateExpected = false;   // an update or a "go back" is on its way
function pageIsOld(s) {
  const now = s.release && s.release.installed;
  if (!now) { return false; }
  if (pageRelease === null) {
    // The gate gave no answer when this page was loaded (it was restarting,
    // say): which release the script came from is not known. Load once more.
    if (loadedBlind) { return true; }
    pageRelease = now;
  }
  return now !== pageRelease;
}
function loadPageAgain() {
  say("The gate runs another release now. Loading its page ...");
  location.reload();
}

// ---- the approver (a passkey) ---------------------------------------------

function fromB64u(text) {
  const s = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}
function toB64u(buffer) {
  let s = "";
  for (const b of new Uint8Array(buffer)) { s += String.fromCharCode(b); }
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
let approverIds = [];   // every registered approver
let workingIds = [];    // the ones that work now (one from a recovery paper waits 24 hours)
function setApprovers(list) {
  approverIds = list.map((a) => a.id);
  workingIds = list.filter((a) => a.works).map((a) => a.id);
}

async function newPasskey() {
  const begun = await must("begin_registration");
  const cred = await navigator.credentials.create({ publicKey: {
    challenge: fromB64u(begun.challenge),
    rp: { id: begun.rp_id, name: "Gate" },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "owner", displayName: "Owner" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 },
      { type: "public-key", alg: -257 }],
    authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
    excludeCredentials: approverIds.map((id) => ({ type: "public-key", id: fromB64u(id) })),
    attestation: "none", timeout: 120000,
  } });
  return { registration_id: begun.registration_id, registration: {
    clientDataJSON: toB64u(cred.response.clientDataJSON),
    attestationObject: toB64u(cred.response.attestationObject),
  } };
}
async function confirmWithApprover(begun) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: fromB64u(begun.challenge), rpId: begun.rp_id, userVerification: "required",
    allowCredentials: workingIds.map((id) => ({ type: "public-key", id: fromB64u(id) })),
    timeout: 120000,
  } });
  return { id: toB64u(cred.rawId), clientDataJSON: toB64u(cred.response.clientDataJSON),
    authenticatorData: toB64u(cred.response.authenticatorData),
    signature: toB64u(cred.response.signature) };
}
async function change(kind, params) {
  const begun = await must("begin_change", { kind: kind, params: params || {} });
  const answer = await confirmWithApprover(begun);
  return must("complete_change", { change_id: begun.change_id, answer: answer });
}

// ---- the place in the log, kept in this browser ---------------------------

function savedPlace() {
  try {
    const p = JSON.parse(localStorage.getItem("gate-place"));
    return p && typeof p.lines === "number" ? p : null;
  } catch (e) { return null; }
}
// The number of the last part of the log this phone has seen removed. Kept
// beside the place and not inside it: a release from before the parts reads
// the place as it is and would refuse a field it does not know.
function seenRemoved() {
  const n = Number(localStorage.getItem("gate-removed"));
  return Number.isInteger(n) && n >= 0 && localStorage.getItem("gate-removed") !== null ? n : null;
}
// Asked before anything is drawn, so a hold it causes is shown at once.
async function placeVerdict() {
  const saved = savedPlace();
  if (!saved) { return null; }
  let out;
  try {
    const seen = seenRemoved();
    out = await ask("check_saved_place", seen === null ? saved
      : { epoch: saved.epoch, lines: saved.lines, fingerprint: saved.fingerprint, removed_through: seen });
  } catch (e) { return "not_compared"; }
  if (out.ok && out.verdict === "gate_in_setup") {
    // a rebuilt gate: the place is the old gate's, and means nothing here
    localStorage.removeItem("gate-place");
    localStorage.removeItem("gate-removed");
    return null;
  }
  // No answer is not "the same log": the saved place is kept as it is.
  return out.ok ? out.verdict : "not_compared";
}
// every reason the gate has for its hold: the first, and any that came after
function holdReasons(hold) {
  return [hold.why].concat(hold.also || []).join(". Also: ");
}
function showPlace(status, verdict) {
  const box = clear($("log"));
  let saved = savedPlace();
  if (verdict === "log_is_behind" || verdict === "log_differs" || verdict === "parts_removed_unseen") {
    // the saved place is the evidence: it is kept until the gate has resumed
    box.append(el("p", verdict === "log_is_behind"
      ? "This phone has seen a later place in the log than the gate has now. The gate was probably restored from a backup. It is on hold."
      : verdict === "parts_removed_unseen"
      ? "Older parts of the gate's log are gone, and this phone did not see them removed. If you removed them with another phone or browser, that is the reason. If not, someone changed the gate's own files. The gate is on hold."
      : "The gate's log is not the log this phone saw before. The gate is on hold.", "card alert"));
  } else if (verdict === "not_compared" && saved) {
    box.append(el("p", "The gate did not compare its log with the place saved in this phone. The saved place is kept. Press Refresh to try again.", "card alert"));
  } else if (status.on_hold && saved) {
    // On hold the gate may be a restored copy, and the real one may answer
    // here again later: the place saved from before the hold is the
    // evidence, and stays until the gate has resumed.
    box.append(el("p", "The gate is on hold: the place saved in this phone is kept as it is until the gate has resumed.", "quiet"));
  } else {
    if (verdict === "saved_before_last_resume") {
      // the phone that resumes the gate drops its saved place, so this is another one
      box.append(el("p", "The gate was resumed since this phone last looked. If that was you, with another phone or browser, all is well. If not, someone changed the gate's own files. The place is saved anew.", "card"));
    }
    if (verdict === "place_removed") {
      box.append(el("p", "The place saved in this phone lay in an older part of the log that was removed on your decision. It could not be compared. The place is saved anew.", "card"));
    }
    saved = { epoch: status.log_epoch, lines: status.log_lines, fingerprint: status.log_fingerprint };
    localStorage.setItem("gate-place", JSON.stringify(saved));
    if (status.log_parts) { localStorage.setItem("gate-removed", String(status.log_parts.removed_through)); }
  }
  fact(box, "Lines in the log", status.log_lines);
  const parts = status.log_parts;
  if (parts && (parts.older || parts.removed_through)) {
    // the log is kept in parts: a start checks the newest, the older ones afterwards
    fact(box, "Parts of the log", "part " + parts.newest + " is being written; " + parts.older + " older kept" +
      (parts.removed_through ? "; parts up to " + parts.removed_through + " were removed on your decision" : ""));
    fact(box, "Older parts checked since the gate started",
      parts.not_yet_checked ? (parts.older - parts.not_yet_checked) + " of " + parts.older + ": the rest is NOT YET CHECKED, one more about every half minute" : "all " + parts.older);
  }
  if (parts && parts.oldest && parts.oldest.length) {
    // the oldest parts, one by one: these are the ones that can be removed to free disk space
    const list = el("div", null, "quiet");
    for (const p of parts.oldest) {
      fact(list, "Part " + p.part + ", from " + when(p.from), p.lines + " lines, " + megabytes(p.bytes) + (p.checked ? "" : ", not yet checked"));
    }
    if (parts.older > parts.oldest.length) { list.append(el("p", "... and " + (parts.older - parts.oldest.length) + " newer ones.")); }
    box.append(list);
  }
  if (parts && parts.problem) { box.append(el("p", "The gate could not begin a new part of its log (" + parts.problem + "). It tries again by itself.", "card alert")); }
  fact(box, "Place saved in this phone", saved.lines + " lines");
  fact(box, "Its fingerprint", saved.fingerprint, "mono");
  const lines = el("div");
  box.append(button("Show the latest lines", async () => {
    const out = await must("view_log");
    clear(lines);
    lines.append(el("p", "The latest " + out.lines.length + " of " + out.of + " lines, newest first. A request's content is never shown here.", "quiet"));
    for (const l of out.lines.slice().reverse()) {
      const facts = Object.keys(l.facts).sort().map((k) => k + " " + (k.endsWith("_micro") ? dollars(l.facts[k]) : l.facts[k]));
      fact(lines, l.seq + ", " + when(l.at), l.kind + (facts.length ? ": " + facts.join(", ") : ""));
    }
  }), lines);
}

// ---- drawing ---------------------------------------------------------------

function drawAlerts(s, here) {
  const box = clear($("alerts"));
  const alerts = [];
  if (s.test_mode_made_up_provider) { alerts.push("TEST MODE: this gate talks to a made-up provider, not a real one."); }
  if (s.on_hold) { alerts.push("ON HOLD since " + when(s.on_hold.since) + ": " + holdReasons(s.on_hold)); }
  if (s.server_not_known) { alerts.push("The gate could not read which server it runs on. Until it can, a restore from a copy is only noticed after a long gap or by this phone."); }
  if (s.release.problem) { alerts.push("No paid calls: " + s.release.problem + "."); }
  if (s.log_broken) { alerts.push("No paid calls: the log cannot be written or does not verify (" + s.log_broken + ")."); }
  if (s.disk_low) { alerts.push("The disk is nearly full: paid calls are stopped."); }
  if (s.clock_behind_log) { alerts.push("The server's clock is behind its own log until " + when(s.clock_behind_log_until) + "."); }
  if (s.log_lines_owed) { alerts.push(s.log_lines_owed + " log lines are still owed and will be written late."); }
  if (s.certificate_problem) { alerts.push("The page's certificate could not be checked."); }
  if (s.quiet_hours === null && s.setup === "ready") { alerts.push("No quiet hours are set: a request that can wait a day rings at night too. Set them under Changes."); }
  for (const a of s.apps) {
    if (a.paused_since !== null) { alerts.push(a.app + " is PAUSED since " + when(a.paused_since) + ": its paid calls are refused. Lift the pause under Changes, with the approver."); }
  }
  for (const a of s.standing_approvals) {
    if (a.ends !== null && !a.covers_now) { alerts.push("The standing approval of " + a.app + " for " + a.operation + " has ENDED: its private requests now wait for you one by one."); }
    else if (a.ends !== null && a.ends - Date.now() / 1000 < 7 * 86400) { alerts.push("The standing approval of " + a.app + " for " + a.operation + " ends " + when(a.ends) + "."); }
  }
  if (s.certificate_days_left !== null && s.certificate_days_left < 14) {
    alerts.push("The page's certificate ends in " + s.certificate_days_left + " days.");
  }
  for (const o of s.stopped_operations) { alerts.push("Stopped operation " + o.operation + ": " + o.why + "."); }
  for (const p of s.stopped_providers) {
    alerts.push("Stopped provider " + p.provider + ": " + p.why + " (by " + dollars(p.difference_micro) + ").");
  }
  if (s.requests_ended_unclear.length) { alerts.push(s.requests_ended_unclear.length + " approved requests ended unclear. See the review pile."); }
  if (s.release.stepped_back && Date.now() / 1000 - s.release.stepped_back.at < 7 * 86400) {
    alerts.push("The update of " + when(s.release.stepped_back.at) + " did not start. The gate put the release from before back by itself and runs on it. Nothing else changed.");
  }
  if (s.release.installed_needs_restart) {
    alerts.push("An update is installed but the gate has not restarted with it. Restart the server from your cloud account's page.");
  } else if (s.release.waiting_for_installer) {
    alerts.push("An update is being installed. If nothing happens within 10 minutes it is withdrawn and you can try again.");
  }
  // the laptop's own check of this page's door (it should find it closed)
  for (const c of s.laptop_checks_of_this_page) {
    if (c.warn) {
      // stays for a week after the last such report: a later "closed" is the laptop's word too
      alerts.push("The laptop said it can reach this page (app " + c.app + ", " + when(c.last_reached) + ")." + (c.reached ? "" : " Its latest report says closed.") + " It should not be able to: look at the private network's rules and at its list of machines.");
    }
  }
  // the doorbell: found at the server trial, where nobody could see whether it would ring
  if (s.setup === "ready") {
    if (!s.doorbells.length) {
      alerts.push("No doorbell is on: nothing rings when something waits. Turn it on under Doorbell.");
    } else if (["off", "unknown_to_gate", "blocked"].includes(here.state)) {
      alerts.push("This browser's doorbell is off: it will not ring here. See Doorbell.");
    }
    const last = s.rings[s.rings.length - 1];
    if (last && ringFailed(last)) { alerts.push("The last ring, " + when(last.at) + ", did not get through. See Doorbell."); }
  }
  for (const a of alerts) { box.append(el("p", a, "card alert")); }
}

function drawSetup(s) {
  const box = clear($("setup"));
  box.hidden = s.setup === "ready";
  if (s.setup === "ready") { return; }
  box.append(el("h2", "First setup"));
  if (s.setup === "await_approver") {
    box.append(el("p", "Type the setup code you made up when you created the server. Then this phone makes the approver."));
    if (s.setup_code_ends) {
      const over = Date.now() / 1000 > s.setup_code_ends;
      box.append(el("p", over ? "The setup code's hour is over (it ended " + when(s.setup_code_ends) + "). It no longer works: the server has to be created again."
        : "The setup code works until " + when(s.setup_code_ends) + ".", over ? "card alert" : "quiet"));
    }
    if (navigator.brave) {
      // found at the trial: Brave on Android offers a new passkey only Google's own store
      box.append(el("p", "This looks like the Brave browser. Open this page in Chrome instead: there you can choose where the approver's passkey is kept.", "card alert"));
    }
    const code = input("Setup code", "password", box);
    box.append(button("Register this phone as the approver", async () => {
      const reg = await newPasskey();
      const out = await must("setup_register", { setup_code: code.value, ...reg });
      showCodes(box, out.recovery_codes);
    }, "yes"));
  } else {
    box.append(el("p", "The approver is registered. Two recovery codes must be written on paper and typed back. If you no longer have them, ask for two new ones."));
    box.append(button("Give me two new recovery codes", async () => {
      const out = await change("new_recovery_codes");
      showCodes(box, out.recovery_codes);
    }));
    typeBack(box);
  }
}
function showCodes(box, codes) {
  box.append(el("p", "Write each code on its own paper now. They are shown once."));
  for (const c of codes) { box.append(el("p", c, "mono big")); }
  typeBack(box);
}
function typeBack(box) {
  const a = input("Type the first code back", "text", box);
  const b = input("Type the second code back", "text", box);
  box.append(button("These are my two codes", async () => {
    await must("confirm_recovery_codes", { first: a.value, second: b.value });
    say("Recovery codes confirmed.");
    await draw();
  }, "yes"));
}

function drawHold(s) {
  const box = clear($("hold"));
  box.hidden = !s.on_hold;
  if (!s.on_hold) { return; }
  box.append(el("h2", "The gate is on hold"));
  box.append(el("p", holdReasons(s.on_hold) + ". No paid call is made until you resume. Do these in order:"));
  box.append(el("p", "1. In the weekly comparison below, type in each provider's own figure for this month."));
  box.append(el("p", "2. Go through the apps, approvers, standing approvals and budgets below. Correct anything you changed since the backup: cancel tokens, pause apps and remove approvers again."));
  box.append(el("p", "3. If you used a recovery code since the backup, make two new recovery papers under Make a change, and destroy the old ones."));
  const checked = input("I went through the lists and corrected them", "checkbox", box);
  const used = input("I used a recovery code since the backup", "checkbox", box);
  box.append(button("4. Resume (approver)", async () => {
    const resumed = await change("resume_gate", { lists_checked: checked.checked, used_recovery_code: used.checked });
    if (resumed.ended_waiting) { say(resumed.ended_waiting + " requests that waited for approval were ended. The apps ask again."); }
    localStorage.removeItem("gate-place");
    localStorage.removeItem("gate-removed");
    say("The gate has resumed.");
    await draw();
  }, "yes"));
}

async function drawWaiting() {
  const out = await must("view_waiting");
  const box = clear($("waiting"));
  if (!out.waiting.length) { box.append(el("p", "Nothing is waiting.", "quiet")); }
  for (const w of out.waiting) {
    const card = el("div", null, "card");
    fact(card, "App", w.app + (w.app_folder_is_private ? " (private folder)" : ""));
    fact(card, "Provider", w.provider);
    fact(card, "Goes to", w.destination, "mono");
    fact(card, "Operation, model", w.operation + ", " + w.model);
    fact(card, "It can cost at most", dollars(w.worst_case_micro));
    fact(card, "Budget left right now", dollars(w.budget_left_micro));
    // nothing is set aside while a request waits: it is counted when it runs
    if (!w.fits_now) { card.append(el("div", "This does not fit the budget right now. If you approve it, it will not run.", "unchecked")); }
    if (w.app_waiting_worst_case_micro !== w.worst_case_micro) { fact(card, "All of this app's waiting requests together, at most", dollars(w.app_waiting_worst_case_micro)); }
    fact(card, "Asked", when(w.asked));
    fact(card, "Waits until", when(w.expires) + (w.wait === "long" ? " (a request that can wait a day)" : " (a request that cannot wait: 15 minutes)"));
    fact(card, "Size", w.bytes + " bytes");
    fact(card, "Fingerprint", w.fingerprint, "mono");
    fact(card, "Why it needs you", w.why.join("; "));
    if (w.refused_while_waiting) { fact(card, "Refused while this waited", w.refused_while_waiting); }
    if (w.written_by_the_app_not_checked) { card.append(el("div", w.written_by_the_app_not_checked, "unchecked")); }
    const content = el("pre");
    content.hidden = true;
    card.append(button("Approve", async () => {
      const begun = await must("begin_approval", { request_id: w.request_id });
      const answer = await confirmWithApprover(begun);
      const done = await must("complete_approval", { request_id: w.request_id, answer: answer });
      say(done.ran ? "Approved and run. Cost " + dollars(done.cost_micro) + "." : "Approved, but it did not run: " + done.error);
      await draw();
    }, "yes"));
    card.append(button("Deny", async () => {
      await must("deny", { request_id: w.request_id });
      say("Denied.");
      await drawWaiting();
    }, "no"));
    card.append(button("Deny and pause " + w.app, async () => {
      const out = await must("pause_app", { app: w.app });
      say(w.app + " is paused, and what waited of it is denied (" + out.denied + "). Lifting the pause takes the approver.");
      await draw();
    }, "no"));
    card.append(button("View content", async () => {
      const c = await must("view_content", { request_id: w.request_id });
      content.textContent = c.content;
      content.hidden = false;
    }));
    card.append(content);
    box.append(card);
  }
}

async function drawMoney(s) {
  const box = clear($("money"));
  const b = await must("view_budgets");
  fact(box, "Total cap (never resets by itself)", dollars(b.total_cap));
  fact(box, "Spent in total", dollars(b.spent_total));
  fact(box, "Daily budgets start again at", new Date(s.day_resets_at * 1000).toLocaleTimeString() + " your time");
  for (const name of Object.keys(b.apps).sort()) {
    const a = b.apps[name];
    const card = el("div", null, "card");
    card.append(el("h3", name));
    fact(card, "Today", dollars(a.spent_today) + " of " + dollars(a.daily));
    fact(card, "This month", dollars(a.spent_month) + " of " + dollars(a.monthly));
    fact(card, "Per call, without asking", dollars(a.per_call));
    box.append(card);
  }
  if (b.to_review.length) {
    box.append(el("h3", "To review: counted in full until you clear them"));
    box.append(el("p", "Look at the provider's own usage page first.", "quiet"));
    for (const r of b.to_review) {
      const card = el("div", null, "card");
      fact(card, r.app + ", " + r.operation + ", " + r.day, dollars(r.reserved_micro));
      const real = input("What it really cost", "text", card);
      card.append(button("Clear (approver)", async () => {
        await change("clear_review", { ledger_id: r.id, actual_micro: micro(real.value) });
        await draw();
      }));
      box.append(card);
    }
    // at most 200 in one change; with more, the rest shows after the first 200 are cleared
    const ids = b.to_review.map((r) => r.id).slice(0, 200);
    box.append(button("Clear all " + ids.length + ": none was charged (approver)", async () => {
      await change("clear_review_all", { ledger_ids: ids, charged: false });
      await draw();
    }));
    box.append(button("Clear all " + ids.length + ": all were charged in full (approver)", async () => {
      await change("clear_review_all", { ledger_ids: ids, charged: true });
      await draw();
    }));
  }
}

function drawComparison(s) {
  const box = clear($("comparison"));
  box.append(el("p", "Once a week, open each provider's own usage page and type in its figure for this month. If it is higher than the gate's count by more than " + dollars(s.comparison_tolerance_micro) + ", spending there stops. The provider's month may begin a few hours before or after the gate's, which counts in UTC.", "quiet"));
  if (s.to_review_count) {
    box.append(el("p", "Clear the " + s.to_review_count + " items under To review first. They are counted in full in the gate's count, so they can hide the same amount of spending outside the gate.", "card alert"));
  }
  for (const c of s.comparison) {
    const card = el("div", null, c.due ? "card alert" : "card");
    card.append(el("h3", c.provider + (c.due ? " (due)" : "")));
    if (c.key_changed_since) {
      card.append(el("p", "The key was changed. No paid call is made at " + c.provider + " until its figure is typed in once more: a new key may belong to another account.", "quiet"));
    }
    if (c.new_account_since) {
      card.append(el("p", "A key of a new account was entered on " + when(c.new_account_since) + ". In the month of that change, the figure of the new account is compared with what the gate spent since then.", "quiet"));
    }
    fact(card, "Last typed", c.typed_at ? dollars(c.typed_micro) + " on " + when(c.typed_at) : "never");
    if (c.typed_at) { fact(card, "The gate counted then", dollars(c.gate_micro_then)); }
    const figure = input("Provider's figure for this month", "text", card);
    card.append(button("Enter (approver)", async () => {
      const out = await change("enter_provider_figure", { provider: c.provider, micro: micro(figure.value) });
      say(out.stopped ? "Higher than the gate's count by " + dollars(out.difference_micro) + ": spending at " + c.provider + " is stopped."
        : "In line with the gate's count (" + dollars(out.gate_micro) + ").");
      await draw();
    }));
    box.append(card);
    if (c.old_account) {
      // asked once after the key of a new account was entered
      const ocard = el("div", null, "card alert");
      ocard.append(el("h3", c.provider + ", the OLD account's last figure for " + c.old_account.month + (c.old_account.taken_now ? " (due)" : " (from " + when(c.old_account.taken_from) + ")")));
      ocard.append(el("p", "Open the usage page of the account that the key before belonged to, and type what it shows for " + c.old_account.month + ". Higher than what the gate spent there: someone else used the old key. The difference is then counted at once against the total cap, and nothing is stopped, because the gate no longer uses that account. Asked once: type it with care.", "quiet"));
      if (!c.old_account.taken_now) {
        ocard.append(el("p", "Taken from " + when(c.old_account.taken_from) + ", a day after the key change: until then the old account's usage page may still be filling in.", "quiet"));
      }
      const oldFigure = input("Old account's figure for " + c.old_account.month, "text", ocard);
      ocard.append(button("Enter (approver)", async () => {
        const out = await change("enter_old_account_figure", { provider: c.provider, micro: micro(oldFigure.value) });
        say(out.counted_micro ? "Higher than the gate's count for the old account (" + dollars(out.gate_micro) + ") by " + dollars(out.difference_micro) + ": counted against the total cap. Cancel the old key at the provider if it still works."
          : "In line with the gate's count for the old account (" + dollars(out.gate_micro) + ").");
        await draw();
      }));
      box.append(ocard);
    }
    const last = c.last_month;
    if (last) {
      // the weekly comparison sees the running month only: a month's last days
      // are compared once, in the next month, with the provider's final figure
      const lcard = el("div", null, last.due ? "card alert" : "card");
      lcard.append(el("h3", c.provider + ", final figure for " + last.month + (last.due ? " (due)" : "")));
      fact(lcard, "Typed", last.typed_at ? dollars(last.typed_micro) + " on " + when(last.typed_at) : "not yet");
      if (last.typed_at) { fact(lcard, "The gate counted for that month", dollars(last.gate_micro_then)); }
      if (last.lifts_stop) {
        lcard.append(el("p", "Spending at " + c.provider + " is stopped over " + last.month + ". Only that month's final figure settles it: in line with the gate's count, it lifts the stop; higher, the difference is counted when you resume the provider. A figure typed wrongly can be typed again here.", "quiet"));
      }
      if (last.of_old_account) {
        lcard.append(el("p", "That month ended before the key of the new account was entered: its final figure stands on the OLD account's usage page.", "quiet"));
      }
      if (!last.taken_now) {
        lcard.append(el("p", "Taken from the second day of the month (UTC): on the first, the provider's page may still be filling in.", "quiet"));
      }
      const final = input("Provider's final figure for " + last.month, "text", lcard);
      lcard.append(button("Enter (approver)", async () => {
        const out = await change("enter_last_month_figure", { provider: c.provider, micro: micro(final.value) });
        say(out.stopped ? "Higher than the gate's count for " + out.month + " by " + dollars(out.difference_micro) + ": spending at " + c.provider + " is stopped."
          : "In line with the gate's count for " + out.month + " (" + dollars(out.gate_micro) + ").");
        await draw();
      }));
      box.append(lcard);
    }
  }
}

function drawLists(s) {
  const box = clear($("lists"));
  box.append(el("h3", "Apps"));
  for (const a of s.apps) {
    fact(box, a.app + (a.private ? " (private)" : ""), (a.paused_since === null ? "" : "PAUSED since " + when(a.paused_since) + "; ") + (a.has_token ? "has a token" : "no token") + "; " + (a.operations.join(", ") || "no operations"));
    if (a.paused_since === null) {
      box.append(button("Pause " + a.app, async () => {
        const out = await must("pause_app", { app: a.app });
        say(a.app + " is paused. Requests of it that were denied: " + out.denied + ". Lifting the pause takes the approver.");
        await draw();
      }, "no"));
    }
  }
  box.append(el("h3", "Approvers"));
  for (const a of s.approvers) {
    let text = a.source + (a.works ? "" : ", works from " + when(a.works_from));
    if (a.can_be_copied_to_other_devices) { text += ", can be copied to other devices"; }
    if (a.cannot_remove_older_approvers_until) { text += ", cannot remove older approvers until " + when(a.cannot_remove_older_approvers_until); }
    fact(box, a.id.slice(0, 12) + "...", text);
  }
  box.append(el("h3", "Standing approvals"));
  for (const a of s.standing_approvals) {
    let text = "up to " + a.max_bytes + " bytes a call";
    if (a.ends === null) {
      text += "; HAS NO END DATE AND NO DAILY AMOUNT, so it covers nothing: cancel it and make it anew";
    } else {
      text += "; today " + a.used_today + " of " + a.daily_bytes + " bytes; " + (a.covers_now ? "ends " + when(a.ends) : "ENDED " + when(a.ends));
    }
    fact(box, a.app + " to " + a.operation, text + " (id " + a.id + ")");
  }
  box.append(el("h3", "Can the laptop reach this page?"));
  box.append(el("p", "The laptop's gate command tries this page's door about once an hour and tells the gate. It should find it closed. This is the laptop's own word: your look at the private network's rules stays the real check.", "quiet"));
  for (const c of s.laptop_checks_of_this_page) {
    fact(box, c.app, c.at === null ? "no report yet" : (c.reached ? "REACHED" : "closed") + ", checked " + when(c.at) + (c.warn && !c.reached ? "; REACHED on " + when(c.last_reached) : ""));
  }
  box.append(el("h3", "Other"));
  fact(box, "Keys entered for", s.keys_entered_for.join(", ") || "none");
  fact(box, "Recovery codes left", s.recovery_codes_left);
}

// Every change the gate knows, and what the owner fills in for it.
const CHANGES = {
  issue_token: ["New token for an app (shows a pairing code)", [["app", "text", "App name"], ["private", "choice", "Is the app's folder private? (new apps only)"]]],
  cancel_token: ["Cancel an app's token", [["app", "text", "App name"]]],
  set_private: ["Mark an app's folder private or not", [["app", "text", "App name"], ["private", "yesno", "Private"]]],
  grant: ["Let an app use an operation", [["app", "text", "App name"], ["operation", "text", "Operation"]]],
  ungrant: ["Stop an app using an operation", [["app", "text", "App name"], ["operation", "text", "Operation"]]],
  set_budget: ["Set an app's budget", [["app", "text", "App name"], ["per_call", "money", "Per call, without asking"], ["daily", "money", "Per day"], ["monthly", "money", "Per month"]]],
  set_total_cap: ["Set the total cap", [["micro", "money", "Total cap"]]],
  set_key: ["Enter a provider key", [["provider", "provider", "Provider"], ["key", "secret", "Key"], ["same_account", "account", "Does this key belong to the same account at the provider as the key before it? A new account is compared from nothing, and the old account's last figure is asked for once"]]],
  add_standing_approval: ["Standing approval for private data (takes the place of the one this app has for the operation)", [["app", "text", "App name"], ["operation", "text", "Operation"], ["max_bytes", "int", "Largest size of one call, in bytes"], ["daily_bytes", "int", "Most in one day, in bytes"], ["days", "int", "Ends after how many days"]]],
  resume_app: ["Lift the pause of an app", [["app", "text", "App name"]]],
  cancel_standing_approval: ["Cancel a standing approval", [["standing_id", "text", "Its id"]]],
  resume_operation: ["Resume a stopped operation", [["operation", "text", "Operation"]]],
  resume_provider: ["Resume a stopped provider (counts the difference)", [["provider", "provider", "Provider"]]],
  set_comparison_tolerance: ["Set the tolerance of the weekly comparison", [["micro", "money", "Tolerance"]]],
  add_approver: ["Add another approver (a new passkey)", []],
  remove_approver: ["Remove an approver", [["credential_id", "approver", "Approver"]]],
  cancel_recovery: ["Cancel a recovery that is waiting", [["credential_id", "approver", "Approver"]]],
  new_recovery_codes: ["Make two new recovery papers", []],
  remove_doorbell: ["Remove a doorbell", [["doorbell_id", "text", "Its id"]]],
  set_quiet_hours: ["Set the quiet hours (requests that can wait a day do not ring then)", [["start", "text", "From, as 23:00"], ["end", "text", "Until, as 08:00"], ["time_zone", "text", "Your time zone, as Europe/Paris"]]],
  no_quiet_hours: ["No quiet hours: ring at any hour", []],
  remove_old_log: ["Free disk space: remove the oldest parts of the log", [["through", "int", "Remove every part up to and including part number (see the list under The log). Their lines, the request texts kept with them, and the stored results from that time are gone for good. A result the laptop has not collected yet is kept for 7 days"]]],
};

function drawChanges(s) {
  const box = clear($("changes"));
  const pick = el("select");
  pick.append(el("option", "Choose..."));
  for (const kind of Object.keys(CHANGES)) {
    const o = el("option", CHANGES[kind][0]);
    o.value = kind;
    pick.append(o);
  }
  const form = el("div");
  const result = el("div");
  box.append(pick, form, result);
  pick.addEventListener("change", () => {
    clear(form);
    clear(result);
    const def = CHANGES[pick.value];
    if (!def) { return; }
    const read = [];
    for (const [name, type, labelText] of def[1]) {
      if (type === "provider") {
        // a list, not a box to type in: a key can then never land in this field
        const l = el("label", labelText);
        const sel = el("select");
        for (const p of s.providers) { const o = el("option", p); o.value = p; sel.append(o); }
        l.append(sel);
        form.append(l);
        read.push(() => [name, sel.value]);
      } else if (type === "yesno" || type === "choice" || type === "approver" || type === "account") {
        const l = el("label", labelText);
        const sel = el("select");
        const options = type === "approver" ? s.approvers.map((a) => [a.id, a.id.slice(0, 12) + "... (" + a.source + ")"])
          : type === "account" ? [["", "(this provider's first key)"], ["yes", "Yes, the same account"], ["no", "No, a new account"]]
          : (type === "choice" ? [["", "(existing app)"]] : []).concat([["yes", "Yes"], ["no", "No"]]);
        for (const [value, text] of options) { const o = el("option", text); o.value = value; sel.append(o); }
        l.append(sel);
        form.append(l);
        read.push(() => (type === "approver" ? [name, sel.value] : sel.value === "" ? null : [name, sel.value === "yes"]));
      } else {
        const i = input(labelText, type === "secret" ? "password" : "text", form);
        read.push(() => [name, type === "money" ? micro(i.value) : type === "int" ? whole(i.value) : i.value]);
      }
    }
    form.append(button("Confirm with the approver", async () => {
      let params = {};
      for (const r of read) { const pair = r(); if (pair) { params[pair[0]] = pair[1]; } }
      if (pick.value === "add_approver") { params = await newPasskey(); }
      const out = await change(pick.value, params);
      clear(form);
      clear(result);
      result.append(el("p", "Done.", "card"));
      if (pick.value === "set_key") {
        result.append(el("p", out.new_account
          ? "A new account. No paid call is made until you type its figure under Weekly comparison; it is compared from nothing. Under the same heading, type the OLD account's last figure once. If the old key may have leaked, cancel it at the provider."
          : "No paid call is made at this provider until you type its figure under Weekly comparison."));
      }
      if (out.pairing_code) {
        result.append(el("p", "Pairing code, works once, for ten minutes. Type it into the laptop command in the app's folder:"));
        result.append(el("p", out.pairing_code, "mono big"));
      }
      if (out.recovery_codes) { showCodes(result, out.recovery_codes); }
      if (out.standing_id) { result.append(el("p", "Standing approval id: " + out.standing_id + (out.replaced && out.replaced.length ? ". It took the place of the one before; what the app sent today stays counted." : ""))); }
      if (out.counted_micro !== undefined) { result.append(el("p", "Counted against the total cap: " + dollars(out.counted_micro))); }
      if (out.removed_through !== undefined) {
        // seen done on this phone, here and now
        localStorage.setItem("gate-removed", String(out.removed_through));
      }
      if (out.removed_through !== undefined) { result.append(el("p", "Removed: the parts up to " + out.removed_through + " (" + out.removed_lines + " lines). Freed on the disk: " + megabytes(out.freed_bytes) + "." + (out.results_kept ? " Kept: " + out.results_kept + " stored result(s) the laptop has not collected yet." : ""))); }
      const fresh = await must("view_status");
      setApprovers(fresh.approvers);
    }, "yes"));
  });
}

function drawUpdate(s) {
  const box = clear($("update"));
  fact(box, "Installed release", s.release.installed, "mono");
  if (s.release.stepped_back) {
    fact(box, "Last update that did not start (" + when(s.release.stepped_back.at) + ")", s.release.stepped_back.from, "mono");
  }
  const fp = input("Paste the whole fingerprint from the project chat", "text", box);
  const found = el("div");
  box.append(button("Fetch and check", async () => {
    clear(found);
    const out = await must("fetch_release", { fingerprint: fp.value.trim() });
    found.append(el("p", "Fetched. The gate computed the same fingerprint. " + out.files + " files; changed: " +
      (out.changed.join(", ") || "none") + "; added: " + (out.added.join(", ") || "none") + "; removed: " + (out.removed.join(", ") || "none") + "."));
    found.append(button("Install this release (approver)", async () => {
      await change("install_release", { fingerprint: out.fingerprint });
      updateExpected = true;
      say("Approved. The gate restarts with the new release in about a minute. This page then loads itself again.");
    }, "yes"));
  }));
  box.append(found);
  if (s.release.problem && s.release.approved && s.release.installed !== s.release.approved) {
    box.append(button("Go back to the release you approved (approver)", async () => {
      await change("go_back_release");
      updateExpected = true;
      say("Approved. The gate restarts with the approved release in about a minute. This page then loads itself again.");
    }, "yes"));
  } else if (s.release.previous) {
    box.append(button("Go back to the release before (approver)", async () => {
      await change("go_back_release");
      updateExpected = true;
      say("Approved. The gate restarts with the release before in about a minute. This page then loads itself again.");
    }));
  }
}

const RING_WORDS = {
  accepted: () => "accepted by the notification service",
  refused: (d) => "REFUSED by the notification service (answer " + d.detail + ")",
  gone: () => "the phone's browser had dropped this doorbell, and the gate removed it",
  not_reached: (d) => "the notification service was NOT reached (" + d.detail + ")",
  not_sent: (d) => "NOT sent (" + d.detail + ")",
  sending: () => "being sent",
};
function ringWords(d) { return RING_WORDS[d.result] ? RING_WORDS[d.result](d) : String(d.result); }
function ringFailed(r) { return r.doorbells.some((d) => d.result !== "accepted" && d.result !== "sending"); }

// What this browser itself knows about its doorbell: whether it still has
// one, whether the gate knows it, and when it last got a ring (noted by
// bell.js). It is shown to the owner only; the gate never relies on it.
async function bellHere(s) {
  const here = { state: "none", id: null, last: null };
  try {
    if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) { return here; }
    here.state = "off";
    const reg = await navigator.serviceWorker.getRegistration();
    if (reg) { reg.update().catch(() => {}); }    // a new release may bring a new bell.js
    const sub = reg ? await reg.pushManager.getSubscription() : null;
    if (sub) {
      // the gate's name for a doorbell: the start of the SHA-256 of its address
      here.id = await doorbellId(sub.endpoint);
      here.state = s.doorbells.some((d) => d.id === here.id) ? "on" : "unknown_to_gate";
    }
    if (Notification.permission === "denied") { here.state = "blocked"; }
    if ("caches" in window) {
      const noted = await caches.match("/last-ring", { cacheName: "gate-bell" });
      const at = noted ? Number(await noted.text()) : 0;
      if (at > 0) { here.last = at / 1000; }
    }
  } catch (e) {
    here.state = "unclear";
  }
  return here;
}

// A doorbell is made for one gate's key. A browser that still holds one made
// for another key (the server was set up anew at the same address) refuses to
// make a new one, and the gate could never ring the old one. It is dropped
// first. One made for this gate's key is kept: the browser hands it out again.
async function doorbellId(endpoint) {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(endpoint));
  return Array.from(new Uint8Array(hash).slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
}
async function dropDoorbellOfAnotherGate(reg, gateKey) {
  const old = await reg.pushManager.getSubscription();
  if (!old) { return false; }
  const madeFor = old.options && old.options.applicationServerKey ? toB64u(old.options.applicationServerKey) : null;
  if (madeFor !== null) {
    if (madeFor === toB64u(fromB64u(gateKey))) { return false; }
  } else {
    // the browser does not say which key it was made for: the gate's list decides
    const s = await must("view_status");
    const id = await doorbellId(old.endpoint);
    if (s.doorbells.some((d) => d.id === id)) { return false; }
  }
  await old.unsubscribe();
  return true;
}

const BELL_HERE = {
  on: ["The doorbell is on in this browser.", "quiet"],
  off: ["The doorbell is OFF in this browser: nothing rings here. Turn it on with the button below.", "card alert"],
  unknown_to_gate: ["This browser has a doorbell that the gate does not know. Turn it on again with the button below.", "card alert"],
  blocked: ["Notifications are blocked for this page in this browser. Allow them in the browser's settings for this site, then use the button below.", "card alert"],
  none: ["This browser has no notifications for web pages.", "quiet"],
  unclear: ["This browser did not say whether its doorbell is on.", "quiet"],
};

function drawBell(s, here) {
  const box = clear($("bell"));
  box.append(el("p", "A notification with no details when something is waiting. It rings once when a request arrives and once more before the request ends.", "quiet"));
  fact(box, "Quiet hours", s.quiet_hours ? s.quiet_hours.start + " to " + s.quiet_hours.end + ", " + s.quiet_hours.zone + (s.quiet_now ? " (now)" : "") : "none: it rings at any hour");
  box.append(el("p", "In the quiet hours a request that can wait a day does not ring. It rings when they end. A request that cannot wait rings at any hour. Set them under Make a change.", "quiet"));
  for (const d of s.doorbells) {
    fact(box, "Doorbell " + d.id + (d.id === here.id ? " (this browser)" : ""), d.service + ", since " + when(d.added));
  }
  box.append(el("p", BELL_HERE[here.state][0], BELL_HERE[here.state][1]));
  fact(box, "This browser last got a ring", here.last ? when(here.last) : "none noted yet");
  if (!s.rings.length) { box.append(el("p", "The gate has sent no ring since it last started.", "quiet")); }
  for (const r of s.rings.slice().reverse()) {
    fact(box, "Ring sent " + when(r.at),
      r.doorbells.map((d) => (r.doorbells.length > 1 ? d.id + ": " : "") + ringWords(d)).join("; "));
  }
  box.append(button("Turn the doorbell on for this phone (approver)", async () => {
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) { throw new Error("this browser has no notifications for web pages"); }
    if (await Notification.requestPermission() !== "granted") { throw new Error("notifications were not allowed"); }
    const reg = await navigator.serviceWorker.register("/bell.js");
    await navigator.serviceWorker.ready;
    const key = await must("doorbell_key");
    await dropDoorbellOfAnotherGate(reg, key.key);
    let sub;
    try {
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64u(key.key) });
    } catch (e) {
      if (e && e.name === "InvalidStateError") { throw new Error("this browser still holds a doorbell made for another gate and did not let go of it. Clear this site's data in the browser's settings, open the page again and use this button once more"); }
      throw e;
    }
    await change("add_doorbell", { endpoint: sub.endpoint });
    say("The doorbell is on. It rings once now, so you can see that it arrives.");
    await draw();
  }));
  box.append(button("Ring once, as a test (approver)", async () => {
    await change("ring_once", {});
    say("A test ring was sent. It should arrive within a few seconds.");
    await draw();
  }));
}

function drawRecovery() {
  const box = clear($("recovery"));
  box.append(el("p", "With a paper recovery code this phone can make a new approver. It starts to work after 24 hours.", "quiet"));
  const code = input("Recovery code", "text", box);
  box.append(button("Make a new approver with this code", async () => {
    const reg = await newPasskey();
    const out = await must("recover", { code: code.value, ...reg });
    say("New approver registered. It works from " + when(out.works_from) + ".");
    await draw();
  }));
}

async function draw() {
  let verdict, s;
  try {
    verdict = await placeVerdict();
    s = await must("view_status");
  } catch (e) {
    if (pageRelease === null) { loadedBlind = true; }
    throw e;
  }
  if (pageIsOld(s)) { loadPageAgain(); return; }
  if (s.release.waiting_for_installer) { updateExpected = true; }
  setApprovers(s.approvers);
  const here = await bellHere(s);
  drawAlerts(s, here);
  drawSetup(s);
  drawHold(s);
  drawComparison(s);
  drawLists(s);
  drawChanges(s);
  drawUpdate(s);
  drawBell(s, here);
  drawRecovery();
  await drawWaiting();
  await drawMoney(s);
  showPlace(s, verdict);
}

$("refresh").addEventListener("click", () => { draw().catch((e) => say("Could not load: " + problem(e))); });
draw().catch((e) => say("Could not load: " + problem(e)));
const LOOK_EVERY_MS = 20000;
setInterval(() => {
  if (updateExpected) {
    // While the gate restarts it gives no answer: that is expected, and the
    // next look comes in a moment.
    ask("view_status").then((s) => {
      if (!s.ok) { return; }
      if (pageIsOld(s)) { loadPageAgain(); return; }
      if (!s.release.waiting_for_installer) {
        updateExpected = false;
        say("The gate still runs the same release. Press Refresh to see what happened.");
      }
    }).catch(() => {});
  }
  // not while the owner is reading a request's content: redrawing would close it
  if (document.querySelector("#waiting pre:not([hidden])")) { return; }
  drawWaiting().catch(() => {});
}, LOOK_EVERY_MS);
