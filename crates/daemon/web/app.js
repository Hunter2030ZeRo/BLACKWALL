const byId = id => document.getElementById(id);
const setText = (id, value) => { byId(id).textContent = value; };
const numbers = new Intl.NumberFormat();
const views = {
  overview: ["Defense overview", "Service status and agent activity"],
  assets: ["Assets", "Service integrity and dependency relationships"],
  events: ["Events", "Observations, policy decisions, and execution results"],
};
const roles = {
  traffic_pressure: ["Traffic pressure", "pulse"],
  service_integrity: ["Service integrity", "shield"],
  dependency_impact: ["Dependency impact", "network"],
};
const pageSize = 25;
const access = byId("access");
const eventDialog = byId("event-dialog");
let snapshot;
let token;
let updating = false;
let selectedAsset;
let page = 0;
let view = "overview";

function element(tag, text, className) {
  const result = document.createElement(tag);
  if (text !== undefined) result.textContent = text;
  if (className) result.className = className;
  return result;
}
function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}
function tag(text, tone) { return element("span", text, "tag " + (tone || "")); }
function button(text, onClick, className = "link-button") {
  const result = element("button", text, className);
  result.type = "button";
  result.addEventListener("click", onClick);
  return result;
}
function humanize(value) {
  if (!value) return "Unknown";
  const text = String(value).replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}
function uptime(milliseconds, compact = false) {
  if (milliseconds == null) return "—";
  const seconds = Math.floor(milliseconds / 1000);
  const parts = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60];
  const visible = compact && !parts[0] ? parts.slice(1) : parts;
  return visible.map(part => String(part).padStart(2, "0")).join(":");
}
function assetName(id) { return snapshot?.asset_graph.assets[id]?.name ?? "Asset " + id; }
function assetState(id) { return snapshot?.states.find(state => state.asset === id); }
function tone(value) {
  if (["nominal", "allow", "applied", "guard_installed", "clear"].includes(value)) return "good";
  if (["limited", "deny", "damaged", "compromised", "policy_denied"].includes(value)) return "bad";
  if (["degraded", "suspicious", "contained", "under_attack", "inspect", "require_approval"].includes(value)) return "warn";
  return "";
}
function emptyRow(columns, message) {
  const row = element("tr");
  const cell = element("td", message, "empty");
  cell.colSpan = columns;
  row.append(cell);
  return row;
}
function replaceRows(id, content) {
  const parent = byId(id);
  const key = parent.contains(document.activeElement) ? document.activeElement.dataset.key : undefined;
  parent.replaceChildren(...content);
  if (key) {
    const target = Array.from(parent.querySelectorAll("[data-key]")).find(node => node.dataset.key === key);
    target?.focus({ preventScroll: true });
  }
}
function setConnection(state, detail, modifier = "") {
  byId("connection-dot").className = "dot " + modifier;
  if (byId("connection-state").textContent !== state) setText("connection-state", state);
  if (byId("connection-detail").textContent !== detail) setText("connection-detail", detail);
}
function addDetail(list, label, value) {
  if (value == null) return;
  list.append(element("dt", label));
  const item = element("dd");
  item.append(value);
  list.append(item);
}

function findingText(finding) {
  switch (finding?.kind) {
    case "pressure": return numbers.format(finding.samples) + " pressure samples for the same peer in 10 s.";
    case "shared_overflow": return "Pressure detected in the shared overflow budget.";
    case "recently_reviewed": return "Pressure was already reviewed in this window.";
    case "service": return "Upstream integrity is " + humanize(finding.integrity).toLowerCase() + ".";
    case "impaired_dependency": return assetName(finding.asset) + " reported impaired integrity.";
    case "no_known_dependency_issue": return "No known dependency issues.";
    case "error": return "Analysis did not complete.";
    default: return "Waiting for relevant telemetry.";
  }
}
function isRecent(worker) {
  return worker.finding?.kind !== "error" && worker.last_checked_ms !== null
    && snapshot.uptime_ms - worker.last_checked_ms < 30_000;
}
function renderAgentList() {
  const rows = (snapshot?.agents ?? []).map(worker => {
    const [name, symbol] = roles[worker.role] ?? [humanize(worker.role), "layers"];
    const row = element("li", undefined, "agent-row");
    const label = element("div");
    label.append(element("strong", name), element("p", findingText(worker.finding)));
    const failed = worker.finding?.kind === "error";
    const status = failed ? tag("Error", "bad") : isRecent(worker) ? tag("Active", "good") : tag("Ready");
    if (worker.last_checked_ms !== null) {
      status.title = numbers.format(worker.assessments) + " assessments · last at +" + uptime(worker.last_checked_ms);
    }
    row.append(icon(symbol), label, status);
    return row;
  });
  byId("agent-list").replaceChildren(...(rows.length ? rows : [element("li", "No worker status available.", "empty")]));
  for (const [index, route] of (snapshot?.route_security ?? []).entries()) {
    if (!route.report && !route.request_violations && !route.response_violations) continue;
    const active = route.until_ms > snapshot.uptime_ms;
    const row = element("li", undefined, "agent-row");
    const content = element("div");
    const label = route.report ? " · last report " + humanize(route.report.finding) : "";
    content.append(element("strong", "Route " + index + label),
      element("p", route.request_violations + " request violations · " + route.response_violations +
        " response violations · " + route.blocked_responses + " responses withheld · " +
        (route.initial_rejected + route.policy_rejected) + " requests held"));
    row.append(icon("shield"), content, tag(active ? "Held until +" + uptime(route.until_ms) : "Monitoring", active ? "warn" : ""));
    byId("agent-list").append(row);
  }
  const impact = snapshot?.service_impact;
  if (impact?.impaired_count || impact?.unverified_critical.length) {
    const row = element("li", undefined, "agent-row");
    const content = element("div");
    content.append(element("strong", "Dependency health"));
    for (const failure of impact.failures) {
      const path = failure.path.map(assetName);
      if (failure.hops >= path.length) path.push("…", assetName(failure.asset));
      content.append(element("p", path.join(" → ") + " · " + humanize(failure.integrity)));
    }
    if (impact.impaired_count) {
      content.append(element("p", "Potentially affected services · " + impact.affected_services +
        " · Critical assets in scope · " + impact.affected_critical));
    }
    if (impact.unverified_critical.length) {
      content.append(element("p", "Verify health of " + impact.unverified_critical.map(assetName).join(", ")));
    }
    row.append(icon("network"), content, tag(impact.impaired_count ? "Impaired" : "Unverified", "warn"));
    byId("agent-list").append(row);
  }
  for (const [index, s] of (snapshot?.sequences ?? []).entries()) {
    if (!s.denied_decisions) continue;
    const row = element("li", undefined, "agent-row");
    const text = element("div");
    text.append(element("strong", "Route " + index + " · JSON access decisions"),
      element("p", s.denied_decisions + " denials · " + s.episodes + " sequences · " +
        s.initial_rejected + " initial blocks · " + (s.review_rejected ?? 0) + " during review · " +
        s.policy_rejected + " policy blocks · " + ((s.prior_grant_rechecks ?? 0) +
          (s.distinct_shape_rechecks ?? 0) + (s.scope_rechecks ?? 0)) + " rechecks · " +
        (s.mixed_episodes ?? 0) + " mixed · " + (s.scoped_episodes ?? 0) + " initially scoped · " +
        (s.narrowed ?? 0) + " narrowed after review · " + (s.scope_granted ?? 0) + " scoped rechecks granted · " +
        (s.scope_denied ?? 0) + " denied · " +
        s.recovered + " recovered · " + s.untracked + " untracked"));
    if (s.follow_ups || s.shared_group_releases) {
      text.append(element("p", "Follow-ups · " + s.follow_ups + " · Follow-up blocks · " +
        s.follow_up_rejected + " · Releases after shared use · " + s.shared_group_releases));
    }
    row.append(icon("shield"), text, tag(s.extensions + " extensions", s.untracked ? "warn" : ""));
    byId("agent-list").append(row);
  }
  for (const [index, s] of (snapshot?.workflows ?? []).entries()) {
    const row = element("li", undefined, "agent-row");
    const text = element("div");
    text.append(element("strong", "Workflow " + index + " · " + s.completed + " confirmed steps"),
      element("p", s.retries + " retries · " + s.duplicates + " duplicates · " +
        s.conflicts + " key conflicts · " + s.out_of_order + " out of order · " +
        s.unconfirmed + " unconfirmed · " + s.untracked + " untracked"));
    row.append(icon("layers"), text, tag(s.rejected + " blocked", s.untracked || s.unconfirmed ? "warn" : ""));
    byId("agent-list").append(row);
  }
  renderModel(snapshot?.cerebral);
}
function renderModel(state) {
  byId("model-pane").hidden = !state;
  const findings = byId("model-findings");
  findings.replaceChildren();
  if (!state) {
    for (const id of ["model-info", "model-result", "model-state"]) setText(id, "");
    return;
  }
  const result = state.review;
  const label = state.running ? "Analyzing" : state.error ? "Failed" : result ? "Reviewed" : "Ready";
  byId("model-state").replaceChildren(tag(label, state.error ? "bad" : result ? "good" : ""));
  setText("model-info", [state.model, "Generation " + state.generation,
    numbers.format(state.started) + " started", numbers.format(state.skipped) + " skipped",
    numbers.format(state.failed) + " failed", (state.pending ?? 0) + " queued",
    numbers.format(state.coalesced ?? 0) + " merged", (state.allow_rate_limit || state.allow_containment || state.allow_session_guard) ? "Policy gated" : "Advisory only"
  ].join(" · "));
  const summary = result ? "Proposed " + humanize(result.action) + " · " + result.summary
    : state.error ? humanize(state.error) + " · Reflex continues independently."
    : state.running ? "Review in progress" : "Waiting for a security or service event.";
  setText("model-result", (state.trigger ? "Event #" + state.trigger + " · " : "") + summary);
  for (const [index, guard] of (snapshot.access_guards ?? []).entries()) {
    if (!guard.upstream_denied) continue;
    const active = guard.until_ms > snapshot.uptime_ms;
    const row = element("li", undefined, "agent-row");
    const content = element("div");
    content.append(element("strong", "Route " + index),
      element("p", guard.upstream_denied + " upstream denials · " + guard.reflex_rejected +
        " initial limits · " + guard.policy_rejected + " policy limits · " + guard.recovered + " recovered"));
    row.append(icon("shield"), content, tag(active ? "Guard active" : "Monitoring", active ? "warn" : ""));
    findings.append(row);
  }
  for (const attempt of (state.attempts ?? []).slice(-3).reverse()) {
    const row = element("li", undefined, "agent-row");
    const details = element("div");
    const [phase, error] = attempt.failure ?? [];
    const label = phase?.worker ?? phase ?? attempt.basis ?? attempt.action;
    const outcome = error ?? attempt.outcome?.result ?? attempt.action;
    details.append(button("Event #" + attempt.trigger, () => showEvent(attempt.trigger)),
      element("p", humanize(label) + " · " + attempt.elapsed_ms + " ms"));
    if (attempt.forecast) {
      details.append(element("p", "Route " + attempt.route + " · Episode " + attempt.episode +
        " · Review " + (attempt.read_round + 1) + " · Forecast · " + humanize(attempt.forecast)));
    }
    row.append(icon("layers"), details, tag(humanize(outcome), error ? "bad" : tone(outcome)));
    findings.append(row);
  }
  for (const item of result?.findings ?? []) {
    const row = element("li", undefined, "agent-row");
    const content = element("div");
    content.append(element("strong", humanize(item.role) + " · " + item.model),
      element("p", item.question), element("p", item.summary));
    row.append(icon("layers"), content, tag(humanize(item.risk), item.risk === "elevated" ? "warn" : ""));
    findings.append(row);
  }
}
function eventType(record) { return record.signal?.kind ?? record.type; }
function eventInfo(record) {
  const kind = eventType(record);
  if (kind === "workflow") {
    const s = record.signal;
    return ["Workflow " + s.flow + " · episode " + s.episode + " · " +
      s.duplicates + " duplicates · " + s.conflicts + " key conflicts · " +
      s.out_of_order + " out of order", s.enforcing ? "blocked" : "observed"];
  }
  if (kind === "sequence") {
    const s = record.signal;
    if (s.watch?.round) {
      return ["Route " + s.route + " · session episode " + s.episode + " · follow-up " + s.watch.round +
        " · " + s.watch.new_denials + " new denials · " + s.watch.intervening_grants + " grants", "suspicious"];
    }
    return ["Route " + s.route + " · session episode " + s.episode + " · " +
      s.distinct_denied_objects + " denied objects over " + s.span_ms + " ms", "suspicious"];
  }
  if (kind === "execution" && record.outcome.result === "session_guarded") {
    return ["Route " + record.outcome.route + " · session episode " + record.outcome.episode, "session_guarded"];
  }
  if (kind === "security") {
    const s = record.signal;
    return ["Route " + s.route + " · local report #" + s.revision, s.finding];
  }
  if (kind === "contract") {
    const s = record.signal;
    return ["Route " + s.route + (s.response ? " · response " : " · request ") + humanize(s.violation), s.blocked ? "blocked" : "observed"];
  }
  if (kind === "execution" && record.outcome.result === "route_held") {
    return ["Route " + record.outcome.route + " · report #" + record.outcome.revision, "route_held"];
  }
  if (kind === "access") {
    const s = record.signal;
    return ["Route " + s.route + " · episode " + s.episode + " · " + s.repeat_peers + " repeat sources", "suspicious"];
  }
  if (kind === "pressure") {
    return [record.signal.peer ? "Request pressure from " + record.signal.peer : "Shared overflow budget",
      record.signal.rejected ? "limited" : "observed"];
  }
  if (kind === "integrity") {
    const subject = record.signal.source === "operator" ? "Operator integrity report" : "Upstream integrity update";
    return [subject, record.signal.integrity];
  }
  if (kind === "recommendation") {
    return [humanize(record.recommendation.action) + " recommendation", record.decision];
  }
  if (kind === "execution") return [record.outcome.result === "guard_installed" ? "Route " + record.outcome.route + " guard" : "Temporary rate limit", record.outcome.result];
  return [humanize(kind), ""];
}
function renderEventRows(records, bodyId, emptyMessage) {
  const rows = records.map(record => {
    const [title, result] = eventInfo(record);
    const row = element("tr");
    const name = element("td", assetName(record.asset));
    const entry = element("td");
    const link = button(title, () => showEvent(record.id));
    link.dataset.key = String(record.id);
    entry.append(link);
    const outcome = element("td");
    outcome.append(tag(humanize(result), tone(result)));
    row.append(element("td", "+" + uptime(record.at_ms)), name, entry, outcome);
    return row;
  });
  replaceRows(bodyId, rows.length ? rows : [emptyRow(4, emptyMessage)]);
}
function showEvent(id) {
  const record = snapshot?.event_graph.find(record => record.id === id);
  const body = byId("event-details");
  body.replaceChildren();
  setText("detail-title", "Event #" + id);
  if (!record) {
    body.append(element("p", "This event has aged out of the retained history.", "empty"));
  } else {
    const [title, outcome] = eventInfo(record);
    const list = element("dl", undefined, "detail-list");
    addDetail(list, "Event", title);
    addDetail(list, "Asset", assetName(record.asset));
    addDetail(list, "Uptime", "+" + uptime(record.at_ms));
    addDetail(list, "Outcome", tag(humanize(outcome), tone(outcome)));
    addDetail(list, "Peer IP", record.signal?.peer ?? record.recommendation?.peer);
    if (record.signal?.kind === "access") {
      const s = record.signal;
      addDetail(list, "Upstream 401 / 403", s.unauthorized + " / " + s.forbidden);
      addDetail(list, "Persistent sources", String(s.persistent_peers));
      addDetail(list, "Confirmed agents", String(s.confirmed_peers));
      addDetail(list, "Recovered", String(s.recovered));
    }
    const rec = record.recommendation;
    if (rec) {
      const reason = rec.reason === "impaired_asset"
        ? "Impaired asset · " + assetName(rec.asset)
        : humanize(rec.reason);
      addDetail(list, "Reason", reason);
    }
    if (record.outcome?.until_ms != null) {
      addDetail(list, "Expires at", "+" + uptime(record.outcome.until_ms));
    }
    if (record.outcome?.revalidated_ms != null) {
      addDetail(list, "Reflex evidence age", (record.at_ms - record.outcome.revalidated_ms) + " ms");
    }
    body.append(list);
    const links = element("div", undefined, "links");
    for (const [label, related] of [["Trigger", record.caused_by], ["Previous on asset", record.previous_on_asset]]) {
      if (related != null) links.append(button(label + " #" + related, () => showEvent(related), ""));
    }
    const effects = snapshot.event_graph.filter(event => event.caused_by === id);
    for (const effect of effects) links.append(button("Follow-up #" + effect.id, () => showEvent(effect.id), ""));
    if (links.childElementCount) body.append(links);
  }
  if (!eventDialog.open) eventDialog.showModal();
}

function selectAsset(id) {
  selectedAsset = id;
  if (view === "assets") renderAssets();
  else location.hash = "assets";
}
function assetNode(id, connector = false) {
  const node = button(undefined, () => selectAsset(id), "asset-node");
  const label = element("span");
  const status = assetState(id)?.status.integrity;
  label.append(element("strong", assetName(id)), element("small", humanize(status), tone(status)));
  if (connector) node.append(element("i", undefined, "connector"));
  node.append(icon("server"), label);
  return node;
}
function renderDependencies() {
  const graph = byId("dependencies");
  const id = snapshot?.protected_asset;
  if (id === undefined) {
    graph.replaceChildren(element("p", "Asset relationships will appear here.", "empty"));
    return;
  }
  const targets = snapshot.asset_graph.dependencies.filter(edge => edge.source === id);
  if (!targets.length) {
    graph.replaceChildren(assetNode(id), element("p", "No direct dependencies configured.", "empty"));
    return;
  }
  const children = element("div", undefined, "child-assets");
  for (const [index, edge] of targets.slice(0, 3).entries()) children.append(assetNode(edge.target, index > 0));
  graph.replaceChildren(assetNode(id), element("div", undefined, "join-line"), children);
}
function renderAssets() {
  const assets = Object.values(snapshot?.asset_graph.assets ?? {});
  if (selectedAsset == null) selectedAsset = snapshot?.protected_asset;
  const rows = assets.map(asset => {
    const row = element("tr", undefined, asset.id === selectedAsset ? "selected" : "");
    const name = element("td");
    const link = button(asset.name, () => selectAsset(asset.id));
    link.dataset.key = String(asset.id);
    if (asset.id === selectedAsset) link.setAttribute("aria-current", "true");
    name.append(link);
    const state = assetState(asset.id)?.status;
    const health = element("td");
    health.append(tag(humanize(state?.integrity), tone(state?.integrity)));
    row.append(name, element("td", humanize(asset.kind)), health, element("td", humanize(state?.threat)));
    return row;
  });
  replaceRows("asset-list", rows.length ? rows : [emptyRow(4, "No assets loaded.")]);

  const pane = byId("asset-details");
  const asset = snapshot?.asset_graph.assets[selectedAsset];
  if (!asset) {
    pane.replaceChildren(element("p", "Select an asset to view its state and dependencies.", "empty"));
    return;
  }
  const state = assetState(asset.id);
  const list = element("dl", undefined, "detail-list");
  addDetail(list, "Asset", asset.name);
  addDetail(list, "ID", String(asset.id));
  addDetail(list, "Critical service", asset.critical ? "Yes" : "No");
  addDetail(list, "Integrity", tag(humanize(state?.status.integrity), tone(state?.status.integrity)));
  addDetail(list, "Request pressure", humanize(state?.status.threat));
  if (state?.integrity_event) addDetail(list, "Integrity evidence", button("#" + state.integrity_event, () => showEvent(state.integrity_event)));
  const edges = snapshot.asset_graph.dependencies;
  pane.replaceChildren(list);
  for (const [label, links] of [
    ["Depends on", edges.filter(edge => edge.source === asset.id).map(edge => edge.target)],
    ["Required by", edges.filter(edge => edge.target === asset.id).map(edge => edge.source)],
  ]) {
    pane.append(element("h3", label));
    if (!links.length) {
      pane.append(element("p", "None configured.", "empty"));
      continue;
    }
    const group = element("ul");
    for (const id of links) {
      const line = element("li");
      line.append(button(assetName(id), () => selectAsset(id)));
      group.append(line);
    }
    pane.append(group);
  }
  pane.append(button("View events for this asset", () => {
    byId("event-asset").value = String(asset.id);
    byId("event-type").value = "";
    byId("event-search").value = "";
    page = 0;
    location.hash = "events";
  }, ""));
}

function updateAssetOptions() {
  const select = byId("event-asset");
  const assets = Object.values(snapshot?.asset_graph.assets ?? {});
  const key = JSON.stringify(assets.map(asset => [asset.id, asset.name]));
  if (select.dataset.options === key) return;
  select.dataset.options = key;
  const value = select.value;
  const option = (label, value) => {
    const result = element("option", label);
    result.value = value;
    return result;
  };
  select.replaceChildren(option("All assets", ""), ...assets.map(asset => option(asset.name, String(asset.id))));
  if (assets.some(asset => String(asset.id) === value)) select.value = value;
}
function renderEvents() {
  const search = byId("event-search").value.trim().toLowerCase();
  const type = byId("event-type").value;
  const asset = byId("event-asset").value;
  const rows = (snapshot?.event_graph ?? []).filter(record => {
    if (asset && String(record.asset) !== asset) return false;
    if (type && eventType(record) !== type) return false;
    return !search || [assetName(record.asset), "#" + record.id, ...eventInfo(record),
      record.recommendation?.peer, record.recommendation?.reason].join(" ").toLowerCase().includes(search);
  }).reverse();
  page = Math.min(page, Math.max(0, Math.ceil(rows.length / pageSize) - 1));
  const start = page * pageSize;
  const end = Math.min(rows.length, start + pageSize);
  renderEventRows(rows.slice(start, end), "all-events", snapshot ? "No events match these filters." : "No events loaded.");
  setText("event-count", rows.length ? (start + 1) + "–" + end + " of " + numbers.format(rows.length) : "0 events");
  byId("event-previous").disabled = page === 0;
  byId("event-next").disabled = end >= rows.length;
}

const canvas = byId("activity-chart");
function drawActivity() {
  const rect = canvas.getBoundingClientRect();
  if (rect.width < 1 || rect.height < 1) return;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.round(rect.width * dpr);
  canvas.height = Math.round(rect.height * dpr);
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  const css = getComputedStyle(canvas);
  const color = name => css.getPropertyValue(name).trim();
  const compact = rect.width < 440;
  const x = compact ? 40 : 76;
  const right = rect.width - 15;
  const top = 15;
  const bottom = rect.height - 47;
  const rows = (snapshot?.activity ?? []).filter(sample => sample.window_ms > 0);
  byId("chart-empty").hidden = rows.length > 0;
  // Values are normalized by each sample's actual elapsed interval.
  const rates = rows.map(point => ({
    at_ms: point.at_ms,
    forwarded: point.forwarded * 60_000 / point.window_ms,
    rejected: point.rejected * 60_000 / point.window_ms,
  }));
  const maximum = Math.max(5, ...rates.flatMap(point => [point.forwarded, point.rejected]));
  const magnitude = 10 ** Math.floor(Math.log10(maximum / 5));
  const step = Math.ceil(maximum / magnitude / 5) * magnitude;
  const y = value => bottom - value / (step * 5) * (bottom - top);
  const minTime = rows.length ? rows[0].at_ms - rows[0].window_ms : 0;
  const maxTime = rates.at(-1)?.at_ms ?? 60_000;
  const plotX = time => x + (time - minTime) / Math.max(1, maxTime - minTime) * (right - x);
  ctx.font = (compact ? "11" : "13") + "px system-ui, sans-serif";
  ctx.textAlign = "right";
  ctx.textBaseline = "middle";
  for (let index = 0; index <= 5; index += 1) {
    const height = y(index * step);
    line(ctx, x, height, right, height, color("--line-soft"));
    ctx.fillStyle = color("--subtle");
    ctx.fillText(new Intl.NumberFormat(undefined, { notation: compact ? "compact" : "standard" }).format(index * step), x - 9, height);
  }
  const columns = compact ? 4 : 6;
  ctx.textAlign = "center";
  for (let tick = 0; tick <= columns; tick += 1) {
    const at = minTime + (maxTime - minTime) * tick / columns;
    const position = plotX(at);
    line(ctx, position, top, position, bottom, color("--line-soft"));
    if (rates.length) ctx.fillText(uptime(at, true), position, bottom + 17);
  }
  ctx.fillText("Uptime", (right + x) / 2, bottom + 35);
  if (!compact) {
    ctx.save();
    ctx.translate(9, (bottom + top) / 2);
    ctx.rotate(-Math.PI / 2);
    ctx.fillText("Requests per minute", 0, 0);
    ctx.restore();
  }
  for (const [series, stroke] of [["forwarded", "--blue"], ["rejected", "--teal"]]) {
    if (!rates.length) continue;
    ctx.strokeStyle = color(stroke);
    ctx.lineWidth = 2.5;
    ctx.beginPath();
    for (const [index, point] of rates.entries()) {
      const position = plotX(point.at_ms);
      if (index === 0) ctx.moveTo(rates.length === 1 ? x : position, y(point[series]));
      ctx.lineTo(position, y(point[series]));
    }
    ctx.stroke();
  }
}
function line(ctx, x, y, right, bottom, stroke) {
  ctx.strokeStyle = stroke;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(x, y);
  ctx.lineTo(right, bottom);
  ctx.stroke();
}

function renderOverview() {
  const state = snapshot?.states ?? [];
  const reviews = state.filter(asset => ["degraded", "damaged", "compromised"].includes(asset.status.integrity)
    || ["suspicious", "under_attack", "contained"].includes(asset.status.threat)).length;
  const agents = snapshot?.agents ?? [];
  const available = agents.filter(agent => agent.finding?.kind !== "error").length;
  const active = agents.filter(isRecent).length;
  const recentActivity = snapshot?.activity.at(-1);
  setText("metric-forwarded", snapshot ? numbers.format(snapshot.metrics.forwarded_requests) : "—");
  setText("metric-limited", snapshot ? numbers.format(snapshot.metrics.rejected_requests) : "—");
  setText("metric-agents", snapshot ? numbers.format(active) : "—");
  setText("metric-assets", snapshot ? numbers.format(reviews) : "—");
  setText("recent-forwarded", recentActivity
    ? "+" + numbers.format(recentActivity.forwarded) + " (last interval)" : "Since startup");
  setText("recent-limited", recentActivity
    ? "+" + numbers.format(recentActivity.rejected) + " (last interval)" : "Since startup");
  setText("recent-agents", snapshot ? available + " of " + agents.length + " available" : "Defense analysis");
  setText("recent-assets", snapshot ? "Of " + state.length + " tracked" : "Health and pressure");
  renderAgentList();
  renderDependencies();
  renderEventRows(snapshot?.event_graph.slice(-5).reverse() ?? [], "recent-events", "No events yet.");
  drawActivity();
}

function render() {
  const mode = snapshot?.policy.mode;
  setText("policy-mode", mode ? humanize(mode) + " mode" : "—");
  if (snapshot) {
    setText("snapshot-time", "Uptime +" + uptime(snapshot.uptime_ms) + " · Snapshot " + new Date().toLocaleTimeString());
    setText("retention", numbers.format(snapshot.events_evicted) + " events evicted · "
      + numbers.format(snapshot.metrics.dropped_messages) + " messages dropped");
  }
  updateAssetOptions();
  if (view === "assets") renderAssets();
  else if (view === "events") renderEvents();
  else renderOverview();
}

function route() {
  const name = location.hash.slice(1);
  if (name === "main") return;
  view = Object.hasOwn(views, name) ? name : "overview";
  const [title, description] = views[view];
  document.title = "BLACKWALL · " + title;
  setText("page-title", title);
  setText("page-description", description);
  for (const name of Object.keys(views)) byId("view-" + name).hidden = name !== view;
  for (const link of document.querySelectorAll(".nav a")) {
    if (link.hash === "#" + view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  render();
}

function setAccessError(message) {
  setText("access-error", message);
  byId("access-error").hidden = !message;
}
async function refresh() {
  if (!token || updating) return;
  updating = true;
  byId("refresh").disabled = true;
  byId("connect").disabled = true;
  try {
    const response = await fetch("/api/status", {
      headers: { Authorization: "Bearer " + token },
      cache: "no-store",
      signal: AbortSignal.timeout(4000),
    });
    if (response.status === 401) {
      snapshot = undefined;
      token = undefined;
      if (eventDialog.open) eventDialog.close();
      byId("event-details").replaceChildren();
      byId("event-search").value = "";
      selectedAsset = undefined;
      page = 0;
      if (!access.open) access.showModal();
      setConnection("Locked", "Operator access");
      setText("snapshot-time", "");
      setText("retention", "");
      render();
      renderOverview();
      renderAssets();
      renderEvents();
      setAccessError("The dashboard token was rejected.");
      return;
    }
    if (!response.ok) throw new Error("Status unavailable");
    const present = await response.json();
    if (present.error) throw new Error("Status unavailable");
    if (snapshot && present.uptime_ms < snapshot.uptime_ms) page = 0;
    snapshot = present;
    byId("token").value = "";
    setAccessError("");
    if (access.open) access.close();
    setConnection("Live", assetName(snapshot.protected_asset), "live");
    render();
  } catch {
    setConnection(snapshot ? "Stale" : "Offline", "Status unavailable", "stale");
    if (access.open) setAccessError("Unable to reach the dashboard. Try again.");
  } finally {
    updating = false;
    byId("connect").disabled = false;
    byId("refresh").disabled = !token || access.open;
  }
}

access.addEventListener("cancel", event => event.preventDefault());
byId("access-form").addEventListener("submit", event => {
  event.preventDefault();
  const input = byId("token").value;
  if (!/^[0-9a-f]{64}$/i.test(input)) {
    setAccessError("Enter a 64-character hexadecimal token.");
    return;
  }
  token = input;
  void refresh();
});
byId("refresh").addEventListener("click", refresh);
window.addEventListener("hashchange", route);
document.addEventListener("visibilitychange", () => { if (!document.hidden && !access.open) void refresh(); });
for (const id of ["event-asset", "event-type", "event-search"]) {
  byId(id).addEventListener(id === "event-search" ? "input" : "change", () => {
    page = 0;
    renderEvents();
  });
}
byId("event-previous").addEventListener("click", () => { page -= 1; renderEvents(); });
byId("event-next").addEventListener("click", () => { page += 1; renderEvents(); });
new ResizeObserver(drawActivity).observe(canvas);
window.setInterval(() => { if (!document.hidden && !access.open) void refresh(); }, 5000);
route();
access.showModal();
