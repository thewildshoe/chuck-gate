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
  b.addEventListener("click", async () => {
    b.disabled = true;
    try { await onClick(); } catch (e) { say("Not done: " + problem(e)); }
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
// Asked before anything is drawn, so a hold it causes is shown at once.
async function placeVerdict() {
  const saved = savedPlace();
  if (!saved) { return null; }
  let out;
  try {
    out = await ask("check_saved_place", saved);
  } catch (e) { return "not_compared"; }
  if (out.ok && out.verdict === "gate_in_setup") {
    // a rebuilt gate: the place is the old gate's, and means nothing here
    localStorage.removeItem("gate-place");
    return null;
  }
  // No answer is not "the same log": the saved place is kept as it is.
  return out.ok ? out.verdict : "not_compared";
}
function showPlace(status, verdict) {
  const box = clear($("log"));
  let saved = savedPlace();
  if (verdict === "log_is_behind" || verdict === "log_differs") {
    // the saved place is the evidence: it is kept until the gate has resumed
    box.append(el("p", verdict === "log_is_behind"
      ? "This phone has seen a later place in the log than the gate has now. The gate was probably restored from a backup. It is on hold."
      : "The gate's log is not the log this phone saw before. The gate is on hold.", "card alert"));
  } else if (verdict === "not_compared" && saved) {
    box.append(el("p", "The gate did not compare its log with the place saved in this phone. The saved place is kept. Press Refresh to try again.", "card alert"));
  } else {
    saved = { epoch: status.log_epoch, lines: status.log_lines, fingerprint: status.log_fingerprint };
    localStorage.setItem("gate-place", JSON.stringify(saved));
  }
  fact(box, "Lines in the log", status.log_lines);
  fact(box, "Place saved in this phone", saved.lines + " lines");
  fact(box, "Its fingerprint", saved.fingerprint, "mono");
}

// ---- drawing ---------------------------------------------------------------

function drawAlerts(s) {
  const box = clear($("alerts"));
  const alerts = [];
  if (s.test_mode_made_up_provider) { alerts.push("TEST MODE: this gate talks to a made-up provider, not a real one."); }
  if (s.on_hold) { alerts.push("ON HOLD since " + when(s.on_hold.since) + ": " + s.on_hold.why); }
  if (s.release.problem) { alerts.push("No paid calls: " + s.release.problem + "."); }
  if (s.log_broken) { alerts.push("No paid calls: the log cannot be written or does not verify (" + s.log_broken + ")."); }
  if (s.disk_low) { alerts.push("The disk is nearly full: paid calls are stopped."); }
  if (s.clock_behind_log) { alerts.push("The server's clock is behind its own log until " + when(s.clock_behind_log_until) + "."); }
  if (s.log_lines_owed) { alerts.push(s.log_lines_owed + " log lines are still owed and will be written late."); }
  if (s.certificate_problem) { alerts.push("The page's certificate could not be checked."); }
  if (s.certificate_days_left !== null && s.certificate_days_left < 14) {
    alerts.push("The page's certificate ends in " + s.certificate_days_left + " days.");
  }
  for (const o of s.stopped_operations) { alerts.push("Stopped operation " + o.operation + ": " + o.why + "."); }
  for (const p of s.stopped_providers) {
    alerts.push("Stopped provider " + p.provider + ": " + p.why + " (by " + dollars(p.difference_micro) + ").");
  }
  if (s.requests_ended_unclear.length) { alerts.push(s.requests_ended_unclear.length + " approved requests ended unclear. See the review pile."); }
  if (s.release.installed_needs_restart) {
    alerts.push("An update is installed but the gate has not restarted with it. Restart the server from your cloud account's page.");
  } else if (s.release.waiting_for_installer) {
    alerts.push("An update is being installed. If nothing happens within 10 minutes it is withdrawn and you can try again.");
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
  box.append(el("p", s.on_hold.why + ". No paid call is made until you resume. Do these in order:"));
  box.append(el("p", "1. In the weekly comparison below, type in each provider's own figure for this month."));
  box.append(el("p", "2. Go through the apps, approvers, standing approvals and budgets below. Correct anything you changed since the backup: cancel tokens and remove approvers again."));
  box.append(el("p", "3. If you used a recovery code since the backup, make two new recovery papers under Make a change, and destroy the old ones."));
  const checked = input("I went through the lists and corrected them", "checkbox", box);
  const used = input("I used a recovery code since the backup", "checkbox", box);
  box.append(button("4. Resume (approver)", async () => {
    await change("resume_gate", { lists_checked: checked.checked, used_recovery_code: used.checked });
    localStorage.removeItem("gate-place");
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
    fact(card, "Worst-case cost", dollars(w.worst_case_micro));
    fact(card, "Budget left", dollars(w.budget_left_micro));
    fact(card, "Expires", when(w.expires));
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
  }
}

function drawLists(s) {
  const box = clear($("lists"));
  box.append(el("h3", "Apps"));
  for (const a of s.apps) {
    fact(box, a.app + (a.private ? " (private)" : ""), (a.has_token ? "has a token" : "no token") + "; " + (a.operations.join(", ") || "no operations"));
  }
  box.append(el("h3", "Approvers"));
  for (const a of s.approvers) {
    let text = a.source + (a.works ? "" : ", works from " + when(a.works_from));
    if (a.can_be_copied_to_other_devices) { text += ", can be copied to other devices"; }
    if (a.cannot_remove_older_approvers_until) { text += ", cannot remove older approvers until " + when(a.cannot_remove_older_approvers_until); }
    fact(box, a.id.slice(0, 12) + "...", text);
  }
  box.append(el("h3", "Standing approvals"));
  for (const a of s.standing_approvals) { fact(box, a.app + " to " + a.operation, "up to " + a.max_bytes + " bytes (id " + a.id + ")"); }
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
  set_key: ["Enter a provider key", [["provider", "provider", "Provider"], ["key", "secret", "Key"]]],
  add_standing_approval: ["Standing approval for private data", [["app", "text", "App name"], ["operation", "text", "Operation"], ["max_bytes", "int", "Largest size in bytes"]]],
  cancel_standing_approval: ["Cancel a standing approval", [["standing_id", "text", "Its id"]]],
  resume_operation: ["Resume a stopped operation", [["operation", "text", "Operation"]]],
  resume_provider: ["Resume a stopped provider (counts the difference)", [["provider", "provider", "Provider"]]],
  set_comparison_tolerance: ["Set the tolerance of the weekly comparison", [["micro", "money", "Tolerance"]]],
  add_approver: ["Add another approver (a new passkey)", []],
  remove_approver: ["Remove an approver", [["credential_id", "approver", "Approver"]]],
  cancel_recovery: ["Cancel a recovery that is waiting", [["credential_id", "approver", "Approver"]]],
  new_recovery_codes: ["Make two new recovery papers", []],
  remove_doorbell: ["Remove a doorbell", [["doorbell_id", "text", "Its id"]]],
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
      } else if (type === "yesno" || type === "choice" || type === "approver") {
        const l = el("label", labelText);
        const sel = el("select");
        const options = type === "approver" ? s.approvers.map((a) => [a.id, a.id.slice(0, 12) + "... (" + a.source + ")"])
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
      if (out.pairing_code) {
        result.append(el("p", "Pairing code, works once, for ten minutes. Type it into the laptop command in the app's folder:"));
        result.append(el("p", out.pairing_code, "mono big"));
      }
      if (out.recovery_codes) { showCodes(result, out.recovery_codes); }
      if (out.standing_id) { result.append(el("p", "Standing approval id: " + out.standing_id)); }
      if (out.counted_micro !== undefined) { result.append(el("p", "Counted against the total cap: " + dollars(out.counted_micro))); }
      const fresh = await must("view_status");
      setApprovers(fresh.approvers);
    }, "yes"));
  });
}

function drawUpdate(s) {
  const box = clear($("update"));
  fact(box, "Installed release", s.release.installed, "mono");
  const fp = input("Paste the whole fingerprint from the project chat", "text", box);
  const found = el("div");
  box.append(button("Fetch and check", async () => {
    clear(found);
    const out = await must("fetch_release", { fingerprint: fp.value.trim() });
    found.append(el("p", "Fetched. The gate computed the same fingerprint. " + out.files + " files; changed: " +
      (out.changed.join(", ") || "none") + "; added: " + (out.added.join(", ") || "none") + "; removed: " + (out.removed.join(", ") || "none") + "."));
    found.append(button("Install this release (approver)", async () => {
      await change("install_release", { fingerprint: out.fingerprint });
      say("Approved. The gate restarts with the new release in about a minute.");
    }, "yes"));
  }));
  box.append(found);
  if (s.release.problem && s.release.approved && s.release.installed !== s.release.approved) {
    box.append(button("Go back to the release you approved (approver)", async () => {
      await change("go_back_release");
      say("Approved. The gate restarts with the approved release in about a minute.");
    }, "yes"));
  } else if (s.release.previous) {
    box.append(button("Go back to the release before (approver)", async () => {
      await change("go_back_release");
      say("Approved. The gate restarts with the release before in about a minute.");
    }));
  }
}

function drawBell(s) {
  const box = clear($("bell"));
  box.append(el("p", "A notification with no details when something is waiting.", "quiet"));
  for (const d of s.doorbells) { fact(box, "Doorbell " + d.id, d.service + ", since " + when(d.added)); }
  box.append(button("Turn the doorbell on for this phone (approver)", async () => {
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) { throw new Error("this browser has no notifications for web pages"); }
    if (await Notification.requestPermission() !== "granted") { throw new Error("notifications were not allowed"); }
    const reg = await navigator.serviceWorker.register("/bell.js");
    await navigator.serviceWorker.ready;
    const key = await must("doorbell_key");
    const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64u(key.key) });
    await change("add_doorbell", { endpoint: sub.endpoint });
    say("The doorbell is on.");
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
  const verdict = await placeVerdict();
  const s = await must("view_status");
  setApprovers(s.approvers);
  drawAlerts(s);
  drawSetup(s);
  drawHold(s);
  drawComparison(s);
  drawLists(s);
  drawChanges(s);
  drawUpdate(s);
  drawBell(s);
  drawRecovery();
  await drawWaiting();
  await drawMoney(s);
  showPlace(s, verdict);
}

$("refresh").addEventListener("click", () => { draw().catch((e) => say("Could not load: " + problem(e))); });
draw().catch((e) => say("Could not load: " + problem(e)));
setInterval(() => {
  // not while the owner is reading a request's content: redrawing would close it
  if (document.querySelector("#waiting pre:not([hidden])")) { return; }
  drawWaiting().catch(() => {});
}, 20000);
