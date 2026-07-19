const dashboardStateEl = document.getElementById("dashboard-state");
const runtimeRootEl = document.getElementById("runtime-root");
const demoBinaryEl = document.getElementById("demo-binary");
const simStateEl = document.getElementById("sim-state");
const liveCountEl = document.getElementById("live-count");
const offlineCountEl = document.getElementById("offline-count");
const selectedNodeLabelEl = document.getElementById("selected-node-label");
const refreshStateLabelEl = document.getElementById("refresh-state");

const startNodeNameEl = document.getElementById("start-node-name");
const overlayCountEl = document.getElementById("overlay-count");
const bypassTimersToggleEl = document.getElementById("bypass-timers-toggle");
const offlineDhtToggleEl = document.getElementById("offline-dht-toggle");
const encryptDemoTrafficToggleEl = document.getElementById("encrypt-demo-traffic-toggle");

const nodeSearchEl = document.getElementById("node-search");
const nodeListEl = document.getElementById("node-list");
const topologyEl = document.getElementById("topology");
const scenarioSummaryEl = document.getElementById("scenario-summary");
const trafficFeedEl = document.getElementById("traffic-feed");
const trafficLabSourceEl = document.getElementById("traffic-lab-source");
const trafficLabTargetEl = document.getElementById("traffic-lab-target");
const trafficLabQueryEl = document.getElementById("traffic-lab-query");
const trafficLabCountEl = document.getElementById("traffic-lab-count");
const trafficLabResponsesEl = document.getElementById("traffic-lab-responses");
const activityEl = document.getElementById("activity-log");
const rawStateJsonEl = document.getElementById("raw-state-json");

const inspectorTitleEl = document.getElementById("inspector-title");
const nodeSummaryEl = document.getElementById("node-summary");
const overviewGridEl = document.getElementById("overview-grid");
const membersListEl = document.getElementById("members-list");
const messagesListEl = document.getElementById("messages-list");
const eventsListEl = document.getElementById("events-list");
const nodeLogEl = document.getElementById("node-log");
const rawNodeJsonEl = document.getElementById("raw-node-json");

const inspectStopEl = document.getElementById("inspect-stop");
const inspectRestartEl = document.getElementById("inspect-restart");
const inspectOpenLogEl = document.getElementById("inspect-open-log");
const inspectSnapshotEl = document.getElementById("inspect-snapshot");
const inspectHiddenEl = document.getElementById("inspect-hidden");
const inspectAdsReadEl = document.getElementById("inspect-ads-read");
const inspectAdsRecoverEl = document.getElementById("inspect-ads-recover");
const inspectSendEl = document.getElementById("inspect-send");
const inspectWriteAdsEl = document.getElementById("inspect-write-ads");
const inspectDescriptorEl = document.getElementById("inspect-descriptor");
const inspectCircuitEl = document.getElementById("inspect-circuit");

const REFRESH_MS = 3000;
const CLIENT_HEARTBEAT_MS = 15000;
const ACTIVITY_LIMIT = 80;
const MAX_INLINE_TEXT = 220;
const MAX_CARD_TEXT = 600;
const MAX_ACTIVITY_TEXT = 1200;
const MAX_LOG_TEXT = 12000;
const MAX_JSON_TEXT = 16000;

let latestState = null;
let selectedNodeName = "";
let selectedNodeLog = "";
let nodeFilterMode = "all";
let nodeSearchTerm = "";
let activityEntries = [];
let refreshTimer = null;
let heartbeatTimer = null;
let isRefreshing = false;
let actionInFlight = false;
let simOptionsInFlight = false;
let pendingSimOptions = {};
let activeInspectorTab = "overview";
let activeConsoleTab = "scenario";
const dashboardClientId = createDashboardClientId();
let dashboardClientRegistered = false;
let dashboardClientClosed = false;

function createDashboardClientId() {
  if (window.crypto?.randomUUID) {
    return window.crypto.randomUUID();
  }
  return `dashboard-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function shortId(value, keep = 12) {
  if (!value) return "-";
  return value.length <= keep ? value : `${value.slice(0, keep)}...`;
}

function clampText(value, limit = MAX_INLINE_TEXT) {
  const text = String(value ?? "");
  if (text.length <= limit) {
    return text;
  }
  return `${text.slice(0, Math.max(0, limit - 16))}\n\n...[trimmed ${text.length - Math.max(0, limit - 16)} chars]`;
}

function pretty(value) {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (Array.isArray(value)) return value.length ? clampText(JSON.stringify(value), MAX_CARD_TEXT) : "[]";
  if (typeof value === "object") return clampText(JSON.stringify(value, null, 2), MAX_CARD_TEXT);
  return clampText(String(value), MAX_CARD_TEXT);
}

function formatJson(value) {
  return clampText(JSON.stringify(value ?? {}, null, 2), MAX_JSON_TEXT);
}

function setActivity() {
  activityEl.textContent = activityEntries.join("\n\n") || "Waiting for dashboard activity...";
}

function summarizePayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return payload;
  }
  const nodes = Array.isArray(payload.nodes) ? payload.nodes.length : undefined;
  const groups = Array.isArray(payload.topology) ? payload.topology.length : undefined;
  if (nodes !== undefined || groups !== undefined) {
    return {
      nodes,
      live_nodes: payload.live_nodes?.length,
      offline_nodes: payload.offline_nodes?.length,
      topology_groups: groups,
      scenario: payload.scenario?.name,
      traffic: payload.traffic?.length,
    };
  }
  return payload;
}

function logActivity(message, payload) {
  const timestamp = new Date().toLocaleTimeString();
  const lines = [`[${timestamp}] ${clampText(message, 180)}`];
  if (payload !== undefined) {
    const summarized = summarizePayload(payload);
    const rendered = typeof summarized === "string"
      ? summarized
      : JSON.stringify(summarized, null, 2);
    lines.push(clampText(rendered, MAX_ACTIVITY_TEXT));
  }
  activityEntries.unshift(lines.join("\n"));
  activityEntries = activityEntries.slice(0, ACTIVITY_LIMIT);
  setActivity();
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const contentType = response.headers.get("Content-Type") || "";
  const body = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    if (typeof body === "string") {
      throw new Error(body || `Request failed: ${response.status}`);
    }
    throw new Error(body.error || `Request failed: ${response.status}`);
  }
  return body;
}

async function registerDashboardClient() {
  if (dashboardClientClosed) {
    return;
  }
  await api("/api/client/open", {
    method: "POST",
    body: JSON.stringify({ client_id: dashboardClientId }),
  });
  dashboardClientRegistered = true;
}

async function heartbeatDashboardClient() {
  if (!dashboardClientRegistered || dashboardClientClosed) {
    return;
  }
  await api("/api/client/heartbeat", {
    method: "POST",
    body: JSON.stringify({ client_id: dashboardClientId }),
  });
}

function notifyDashboardClientClosed() {
  if (!dashboardClientRegistered || dashboardClientClosed) {
    return;
  }
  dashboardClientClosed = true;
  clearInterval(heartbeatTimer);
  const payload = JSON.stringify({ client_id: dashboardClientId });
  if (navigator.sendBeacon) {
    const blob = new Blob([payload], { type: "application/json" });
    navigator.sendBeacon("/api/client/close", blob);
    return;
  }
  fetch("/api/client/close", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: payload,
    keepalive: true,
  }).catch(() => {});
}

function selectedNode() {
  return latestState?.nodes?.find((node) => node.name === selectedNodeName) || null;
}

function stateNodes() {
  return Array.isArray(latestState?.nodes) ? latestState.nodes : [];
}

function isLiveNode(node) {
  return node?.snapshot?.state !== "stopped";
}

function nodeMatchesFilter(node) {
  if (nodeFilterMode === "live" && !isLiveNode(node)) return false;
  if (nodeFilterMode === "offline" && isLiveNode(node)) return false;
  if (!nodeSearchTerm) return true;
  const haystack = [
    node.name,
    node.snapshot?.state,
    node.snapshot?.logical_group_name,
    node.snapshot?.group_label,
    node.snapshot?.node_id,
    node.snapshot?.mode,
  ].join(" ").toLowerCase();
  return haystack.includes(nodeSearchTerm);
}

function badgeClass(value) {
  const normalized = String(value || "unknown").toLowerCase();
  if (["running", "initialized", "live"].includes(normalized)) return `${normalized}`;
  if (["stopped", "failed", "offline", "uninitialized"].includes(normalized)) return `${normalized}`;
  if (normalized === "standby") return "standby";
  return "";
}

function renderNodeList() {
  const nodes = stateNodes().filter(nodeMatchesFilter).sort((a, b) => a.name.localeCompare(b.name));
  if (!nodes.length) {
    nodeListEl.innerHTML = '<div class="stack-card"><div class="stack-card-sub">No nodes match the current filter.</div></div>';
    return;
  }
  nodeListEl.innerHTML = nodes.map((node) => {
    const snapshot = node.snapshot || {};
    const state = snapshot.state || "unknown";
    const selected = node.name === selectedNodeName ? "selected" : "";
    return `
      <button class="node-item ${selected}" data-select-node="${escapeHtml(node.name)}">
        <div class="node-item-head">
          <div>
            <p class="node-item-name">${escapeHtml(node.name)}</p>
            <div class="stack-card-sub">${escapeHtml(clampText(snapshot.logical_group_name || snapshot.group_label || "unplaced", 80))}</div>
          </div>
          <span class="badge ${badgeClass(state)}">${escapeHtml(state)}</span>
        </div>
        <div class="inline-facts">
          <span>${escapeHtml(snapshot.mode || "-")}</span>
          <span>port <code>${escapeHtml(snapshot.local_udp_port || "-")}</code></span>
          <span>id <code>${escapeHtml(shortId(snapshot.node_id || ""))}</code></span>
        </div>
      </button>
    `;
  }).join("");
}

function renderMetadataCards(snapshot) {
  const entries = Object.entries(snapshot || {});
  if (!entries.length) {
    return '<div class="empty-state">No metadata available.</div>';
  }
  return entries.map(([key, value]) => `
    <article class="meta-card">
      <div class="metadata-key">${escapeHtml(key)}</div>
      <div class="metadata-value">${escapeHtml(pretty(value))}</div>
    </article>
  `).join("");
}

function renderStackCards(items, mapper, emptyMessage) {
  if (!Array.isArray(items) || !items.length) {
    return `<div class="stack-card"><div class="stack-card-sub">${escapeHtml(emptyMessage)}</div></div>`;
  }
  return items.map(mapper).join("");
}

function renderSelectedNode() {
  const node = selectedNode();
  if (!node) {
    selectedNodeLabelEl.textContent = "None";
    inspectorTitleEl.textContent = "Select a node";
    nodeSummaryEl.innerHTML = "Choose a node from the directory to inspect all metadata.";
    overviewGridEl.innerHTML = '<div class="empty-state">No node selected.</div>';
    membersListEl.innerHTML = '<div class="stack-card"><div class="stack-card-sub">No node selected.</div></div>';
    messagesListEl.innerHTML = '<div class="stack-card"><div class="stack-card-sub">No node selected.</div></div>';
    eventsListEl.innerHTML = '<div class="stack-card"><div class="stack-card-sub">No node selected.</div></div>';
    nodeLogEl.textContent = "No node selected.";
    rawNodeJsonEl.textContent = "No node selected.";
    setInspectorButtons(false, false);
    return;
  }

  const snapshot = node.snapshot || {};
  const live = isLiveNode(node);
  selectedNodeLabelEl.textContent = node.name;
  inspectorTitleEl.textContent = node.name;
  nodeSummaryEl.innerHTML = `
    <article class="meta-card">
      <div class="metadata-key">State</div>
      <div class="metadata-value"><span class="badge ${badgeClass(snapshot.state)}">${escapeHtml(snapshot.state || "unknown")}</span></div>
    </article>
    <article class="meta-card">
      <div class="metadata-key">Logical group</div>
      <div class="metadata-value">${escapeHtml(clampText(snapshot.logical_group_name || snapshot.group_label || "unplaced", 120))}</div>
    </article>
    <article class="meta-card">
      <div class="metadata-key">Node ID</div>
      <div class="metadata-value">${escapeHtml(snapshot.node_id || "-")}</div>
    </article>
  `;
  overviewGridEl.innerHTML = renderMetadataCards(snapshot);
  membersListEl.innerHTML = renderStackCards(snapshot.members, (member) => `
    <article class="stack-card">
      <p class="stack-card-title">${escapeHtml(member.name || member.display_name || shortId(member.node_id || ""))}</p>
      <div class="stack-card-sub">node_id: ${escapeHtml(member.node_id || "-")}</div>
      <div class="stack-card-sub">state: ${escapeHtml(clampText(member.state || member.status || "unknown", 80))}</div>
    </article>
  `, "No member list reported.");
  messagesListEl.innerHTML = renderStackCards(snapshot.recent_messages, (message) => `
    <article class="stack-card">
      <p class="stack-card-title">from ${escapeHtml(shortId(message.from_id || ""))}</p>
      <div class="stack-card-sub">${escapeHtml(clampText(message.payload || "", MAX_CARD_TEXT))}</div>
      <div class="stack-card-sub">${escapeHtml(formatJson(message))}</div>
    </article>
  `, "No application messages reported.");
  eventsListEl.innerHTML = renderStackCards(snapshot.recent_events, (event) => `
    <article class="stack-card">
      <div class="stack-card-sub">${escapeHtml(typeof event === "string" ? clampText(event, MAX_CARD_TEXT) : formatJson(event))}</div>
    </article>
  `, "No protocol events reported.");
  nodeLogEl.textContent = selectedNodeLog || "Loading log...";
  rawNodeJsonEl.textContent = formatJson(node);
  setInspectorButtons(true, live);
}

function renderTopology() {
  const groups = Array.isArray(latestState?.topology) ? latestState.topology : [];
  if (!groups.length) {
    topologyEl.innerHTML = '<div class="stack-card"><div class="stack-card-sub">No topology has been built yet.</div></div>';
    return;
  }
  topologyEl.innerHTML = groups.map((group) => {
    const members = Array.isArray(group.members) ? group.members : [];
    const children = Array.isArray(group.child_groups) ? group.child_groups : [];
    return `
      <article class="topology-card">
        <div class="topology-card-head">
          <div>
            <p class="topology-title">${escapeHtml(group.label || "Group")}</p>
            <div class="stack-card-sub">relation ${escapeHtml(clampText(group.relation || "actual", 80))} | level ${escapeHtml(group.level ?? "-")}</div>
          </div>
          <span class="badge ${group.full ? "failed" : "running"}">${group.full ? "full" : "open"}</span>
        </div>
        <div class="topology-meta">
          <div><span class="metadata-key">Head</span><code class="group-code">${escapeHtml(group.head_name || "-")}</code></div>
          <div><span class="metadata-key">Parent</span><code class="group-code">${escapeHtml(clampText(group.parent_label || "-", 120))}</code></div>
          <div><span class="metadata-key">Members</span><code class="group-code">${escapeHtml(group.member_count || members.length)}/${escapeHtml(group.capacity || 0)}</code></div>
          <div><span class="metadata-key">Children</span><code class="group-code">${escapeHtml(group.child_group_count || children.length)}/${escapeHtml(group.child_group_limit || 0)}</code></div>
          <div><span class="metadata-key">Group ID</span><code class="group-code">${escapeHtml(group.group_id || "-")}</code></div>
          <div><span class="metadata-key">Manager</span><code class="group-code">${escapeHtml(clampText(group.parent_manager_name || "-", 120))}</code></div>
        </div>
        <div class="topology-members">
          ${members.map((member) => `
            <div class="stack-card">
              <div class="member-row">
                <span class="stack-card-title">${escapeHtml(clampText(member.name || "member", 80))}</span>
                <span class="badge ${badgeClass(member.state)}">${escapeHtml(member.state || "unknown")}</span>
              </div>
              <div class="stack-card-sub">node_id ${escapeHtml(member.node_id || "-")}</div>
            </div>
          `).join("") || '<div class="stack-card"><div class="stack-card-sub">No members.</div></div>'}
        </div>
      </article>
    `;
  }).join("");
}

function renderScenario() {
  const scenario = latestState?.scenario || {};
  const focus = scenario.focus && typeof scenario.focus === "object" ? Object.entries(scenario.focus) : [];
  const notes = Array.isArray(scenario.notes) ? scenario.notes : [];
  const blocks = [
    `
      <article class="stack-card">
        <p class="stack-card-title">Current scenario</p>
        <div class="stack-card-sub">${escapeHtml(clampText(scenario.name || "idle", 120))}</div>
      </article>
    `,
    ...focus.map(([key, value]) => `
      <article class="stack-card">
        <p class="stack-card-title">${escapeHtml(key)}</p>
        <div class="stack-card-sub">${escapeHtml(pretty(value))}</div>
      </article>
    `),
    ...notes.map((note) => `
      <article class="stack-card">
        <div class="stack-card-sub">${escapeHtml(clampText(note, MAX_CARD_TEXT))}</div>
      </article>
    `),
  ];
  scenarioSummaryEl.innerHTML = blocks.join("");
}

function renderTraffic() {
  const traffic = Array.isArray(latestState?.traffic) ? latestState.traffic : [];
  trafficFeedEl.innerHTML = renderStackCards(traffic, (item) => `
    <article class="stack-card">
      <p class="stack-card-title">${escapeHtml(item.time || "--:--:--")} | ${escapeHtml(item.kind || "data")}</p>
      <div class="stack-card-sub">${escapeHtml(item.from || "?")} -> ${escapeHtml(item.to || "?")}</div>
      <div class="stack-card-sub">${escapeHtml(clampText(item.group || "", 160))}</div>
      <div class="stack-card-sub">${escapeHtml(clampText(item.payload || "", MAX_CARD_TEXT))}</div>
    </article>
  `, "No traffic has been captured yet.");
}

function renderTrafficLab() {
  const nodes = stateNodes()
    .filter((node) => isLiveNode(node))
    .map((node) => node.name)
    .sort((a, b) => a.localeCompare(b));
  const selectedSource = trafficLabSourceEl.value;
  const selectedTarget = trafficLabTargetEl.value;
  const fallbackSource = nodes[0] || "";
  const fallbackTarget = nodes.find((name) => name !== fallbackSource) || nodes[0] || "";

  const optionsHtml = nodes.length
    ? nodes.map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`).join("")
    : '<option value="">No live nodes</option>';

  trafficLabSourceEl.innerHTML = optionsHtml;
  trafficLabTargetEl.innerHTML = optionsHtml;
  trafficLabSourceEl.value = nodes.includes(selectedSource) ? selectedSource : fallbackSource;
  trafficLabTargetEl.value = nodes.includes(selectedTarget) ? selectedTarget : fallbackTarget;

  if (!trafficLabQueryEl.value) {
    trafficLabQueryEl.value = "faculty overlay research";
  }
}

function renderStatus() {
  const state = latestState || {};
  const liveNodes = Array.isArray(state.live_nodes) ? state.live_nodes : [];
  const offlineNodes = Array.isArray(state.offline_nodes) ? state.offline_nodes : [];
  dashboardStateEl.textContent = `${liveNodes.length} live / ${offlineNodes.length} offline`;
  runtimeRootEl.textContent = state.runtime_root || "-";
  demoBinaryEl.textContent = state.demo_binary || "-";
  simStateEl.textContent = state.sim?.enabled
    ? `${state.sim.mode || "dll"} | offline dht ${state.sim.offline_dht ? "on" : "off"} | timers bypass ${state.sim.bypass_timers ? "on" : "off"} | demo wire enc ${state.sim.encrypt_demo_traffic ? "on" : "off"}`
    : "disabled";
  liveCountEl.textContent = String(liveNodes.length);
  offlineCountEl.textContent = String(offlineNodes.length);
  refreshStateLabelEl.textContent = `Every ${Math.floor(REFRESH_MS / 1000)}s`;
  startNodeNameEl.placeholder = state.next_suggested_name || "node-01";
  if (!overlayCountEl.value && state.default_overlay_count) {
    overlayCountEl.value = String(state.default_overlay_count);
  }
  if (!simOptionsInFlight) {
    bypassTimersToggleEl.checked = Boolean(state.sim?.bypass_timers);
    offlineDhtToggleEl.checked = Boolean(state.sim?.offline_dht);
    encryptDemoTrafficToggleEl.checked = Boolean(state.sim?.encrypt_demo_traffic);
  }
}

function renderRawState() {
  rawStateJsonEl.textContent = formatJson(latestState || {});
}

function renderAll() {
  renderStatus();
  renderNodeList();
  renderSelectedNode();
  renderTopology();
  renderScenario();
  renderTraffic();
  renderTrafficLab();
  renderRawState();
}

async function fetchSelectedNodeLog() {
  const node = selectedNode();
  if (!node) {
    selectedNodeLog = "";
    renderSelectedNode();
    return;
  }
  try {
    const logText = await api(`/api/node/${encodeURIComponent(node.name)}/log`);
    if (selectedNodeName === node.name) {
      selectedNodeLog = typeof logText === "string"
        ? clampText(logText, MAX_LOG_TEXT)
        : formatJson(logText);
      renderSelectedNode();
    }
  } catch (error) {
    if (selectedNodeName === node.name) {
      selectedNodeLog = clampText(`Failed to load log: ${error.message || String(error)}`, MAX_LOG_TEXT);
      renderSelectedNode();
    }
  }
}

function ensureSelectedNodeExists() {
  const nodes = stateNodes();
  if (!nodes.length) {
    selectedNodeName = "";
    selectedNodeLog = "";
    return;
  }
  if (selectedNodeName && nodes.some((node) => node.name === selectedNodeName)) {
    return;
  }
  selectedNodeName = nodes[0].name;
  selectedNodeLog = "";
}

function setInspectorButtons(hasNode, live) {
  const disabledAll = !hasNode;
  inspectStopEl.disabled = disabledAll || !live;
  inspectRestartEl.disabled = disabledAll || live;
  inspectOpenLogEl.disabled = disabledAll;
  inspectSnapshotEl.disabled = disabledAll || !live;
  inspectHiddenEl.disabled = disabledAll || !live;
  inspectAdsReadEl.disabled = disabledAll || !live;
  inspectAdsRecoverEl.disabled = disabledAll || !live;
  inspectSendEl.disabled = disabledAll || !live;
  inspectWriteAdsEl.disabled = disabledAll || !live;
  inspectDescriptorEl.disabled = disabledAll || !live;
  inspectCircuitEl.disabled = disabledAll || !live;
}

function setBusyControls() {
  document.querySelectorAll("button").forEach((button) => {
    if (button.classList.contains("tab-button") || button.classList.contains("segmented-button")) {
      return;
    }
    if (button.dataset.selectNode) {
      return;
    }
    if (button.dataset.inspectorTab || button.dataset.consoleTab || button.dataset.nodeFilter) {
      return;
    }
    button.disabled = actionInFlight || button.disabled;
  });
  bypassTimersToggleEl.disabled = simOptionsInFlight;
  offlineDhtToggleEl.disabled = simOptionsInFlight;
  encryptDemoTrafficToggleEl.disabled = simOptionsInFlight;
}

function setNodeFilter(mode) {
  nodeFilterMode = mode;
  document.querySelectorAll("[data-node-filter]").forEach((button) => {
    const active = button.dataset.nodeFilter === mode;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });
  renderNodeList();
}

function setInspectorTab(mode) {
  activeInspectorTab = mode;
  document.querySelectorAll("[data-inspector-tab]").forEach((button) => {
    const active = button.dataset.inspectorTab === mode;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });
  ["overview", "members", "messages", "events", "log", "raw"].forEach((name) => {
    document.getElementById(`inspector-${name}`).classList.toggle("is-active", name === mode);
  });
}

function setConsoleTab(mode) {
  activeConsoleTab = mode;
  document.querySelectorAll("[data-console-tab]").forEach((button) => {
    const active = button.dataset.consoleTab === mode;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });
  ["scenario", "traffic", "lab", "activity", "state"].forEach((name) => {
    document.getElementById(`console-${name}`).classList.toggle("is-active", name === mode);
  });
}

function scenarioBody() {
  const fallbackCount = latestState?.default_overlay_count || 3;
  const rawCount = Number.parseInt(overlayCountEl.value || `${fallbackCount}`, 10);
  return {
    node_count: Number.isFinite(rawCount) && rawCount > 0 ? rawCount : fallbackCount,
  };
}

async function refreshState() {
  if (isRefreshing || actionInFlight) {
    return;
  }
  isRefreshing = true;
  try {
    latestState = await api("/api/state");
    ensureSelectedNodeExists();
    renderAll();
    if (selectedNodeName && !selectedNodeLog) {
      fetchSelectedNodeLog().catch((error) => logActivity("Node log fetch failed", error.message || String(error)));
    }
  } catch (error) {
    dashboardStateEl.textContent = "Error fetching state";
    logActivity("Refresh failed", error.message || String(error));
  } finally {
    isRefreshing = false;
  }
}

async function runExclusiveAction(callback) {
  if (actionInFlight) {
    logActivity("Ignored request", "Another dashboard action is still running.");
    return;
  }
  actionInFlight = true;
  try {
    await callback();
  } finally {
    actionInFlight = false;
  }
  await refreshState();
}

async function runScenario(name) {
  await runExclusiveAction(async () => {
    logActivity(`Running scenario: ${name}`);
    const response = await api(`/api/scenario/${name}`, {
      method: "POST",
      body: JSON.stringify(scenarioBody()),
    });
    latestState = response;
    ensureSelectedNodeExists();
    renderAll();
    logActivity(`Scenario completed: ${name}`, response);
    selectedNodeLog = "";
  });
}

async function startNode(name) {
  await runExclusiveAction(async () => {
    const response = await api("/api/node/start", {
      method: "POST",
      body: JSON.stringify({ name }),
    });
    latestState = response;
    ensureSelectedNodeExists();
    if (!selectedNodeName && response.nodes?.length) {
      selectedNodeName = response.nodes[0].name;
    }
    renderAll();
    logActivity(`Started node ${name || "(next available)"}`, response);
    selectedNodeLog = "";
  });
}

async function stopNode(name) {
  await runExclusiveAction(async () => {
    const response = await api(`/api/node/${name}/stop`, { method: "POST", body: "{}" });
    latestState = response;
    renderAll();
    logActivity(`Stopped node ${name}`, response);
    selectedNodeLog = "";
  });
}

async function restartNode(name) {
  await runExclusiveAction(async () => {
    const response = await api(`/api/node/${name}/restart`, { method: "POST", body: "{}" });
    latestState = response;
    renderAll();
    logActivity(`Restarted node ${name}`, response);
    selectedNodeLog = "";
  });
}

async function nodeCommand(name, cmd, args = {}) {
  await runExclusiveAction(async () => {
    const response = await api(`/api/node/${name}/command`, {
      method: "POST",
      body: JSON.stringify({ cmd, args }),
    });
    logActivity(`${name}: ${cmd}`, response);
    selectedNodeLog = "";
  });
}

async function resetAll() {
  await runExclusiveAction(async () => {
    const response = await api("/api/reset", { method: "POST", body: "{}" });
    latestState = response;
    selectedNodeName = "";
    selectedNodeLog = "";
    renderAll();
    logActivity("Reset runtime", response);
  });
}

async function shutdownAll() {
  await runExclusiveAction(async () => {
    const response = await api("/api/shutdown", { method: "POST", body: "{}" });
    latestState = response;
    selectedNodeLog = "";
    renderAll();
    logActivity("Shutdown all nodes", response);
  });
}

async function setSimulatorOptions(options) {
  if (simOptionsInFlight) {
    return;
  }
  simOptionsInFlight = true;
  pendingSimOptions = { ...pendingSimOptions, ...options };
  try {
    const response = await api("/api/sim/options", {
      method: "POST",
      body: JSON.stringify(options),
    });
    logActivity("Updated simulator options", response);
  } finally {
    simOptionsInFlight = false;
    pendingSimOptions = {};
  }
  await refreshState();
}

async function runTrafficLab() {
  await runExclusiveAction(async () => {
    const source = trafficLabSourceEl.value;
    const target = trafficLabTargetEl.value;
    const query = trafficLabQueryEl.value.trim();
    const burstCount = Number.parseInt(trafficLabCountEl.value || "3", 10);

    if (!source || !target) {
      throw new Error("Traffic lab requires a source and target node");
    }
    if (source === target) {
      throw new Error("Traffic lab requires distinct source and target nodes");
    }

    const response = await api("/api/traffic/lab", {
      method: "POST",
      body: JSON.stringify({
        source,
        target,
        query,
        burst_count: Number.isFinite(burstCount) ? burstCount : 3,
        include_responses: Boolean(trafficLabResponsesEl.checked),
      }),
    });
    latestState = response;
    ensureSelectedNodeExists();
    renderAll();
    logActivity("Traffic lab generated synthetic overlay load", {
      source,
      target,
      query,
      burst_count: Number.isFinite(burstCount) ? burstCount : 3,
      include_responses: Boolean(trafficLabResponsesEl.checked),
    });
    selectedNodeLog = "";
  });
}

function openFullLog(name) {
  window.open(`/api/node/${encodeURIComponent(name)}/log`, "_blank", "noopener,noreferrer");
}

function currentNodeNameOrThrow() {
  const node = selectedNode();
  if (!node) {
    throw new Error("No node selected");
  }
  return node.name;
}

document.addEventListener("click", async (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  const button = target.closest("button");
  if (!(button instanceof HTMLElement)) return;

  try {
    if (button.dataset.selectNode) {
      selectedNodeName = button.dataset.selectNode;
      selectedNodeLog = "";
      renderNodeList();
      renderSelectedNode();
      fetchSelectedNodeLog().catch((error) => logActivity("Node log fetch failed", error.message || String(error)));
      return;
    }
    if (button.dataset.nodeFilter) {
      setNodeFilter(button.dataset.nodeFilter);
      return;
    }
    if (button.dataset.inspectorTab) {
      setInspectorTab(button.dataset.inspectorTab);
      return;
    }
    if (button.dataset.consoleTab) {
      setConsoleTab(button.dataset.consoleTab);
      return;
    }
    if (button.dataset.scenario) {
      await runScenario(button.dataset.scenario);
      return;
    }
    if (button.id === "build-overlay") {
      await runScenario("overlay");
      return;
    }
    if (button.id === "refresh") {
      await refreshState();
      return;
    }
    if (button.id === "start-node") {
      await startNode(startNodeNameEl.value || "");
      startNodeNameEl.value = "";
      return;
    }
    if (button.id === "start-next-node") {
      await startNode("");
      return;
    }
    if (button.id === "reset-all") {
      await resetAll();
      return;
    }
    if (button.id === "shutdown-all") {
      await shutdownAll();
      return;
    }
    if (button.id === "inspect-stop") {
      await stopNode(currentNodeNameOrThrow());
      return;
    }
    if (button.id === "inspect-restart") {
      await restartNode(currentNodeNameOrThrow());
      return;
    }
    if (button.id === "inspect-open-log") {
      openFullLog(currentNodeNameOrThrow());
      return;
    }
    if (button.id === "inspect-snapshot") {
      await nodeCommand(currentNodeNameOrThrow(), "snapshot");
      return;
    }
    if (button.id === "inspect-hidden") {
      await nodeCommand(currentNodeNameOrThrow(), "enable_hidden_mode");
      return;
    }
    if (button.id === "inspect-ads-read") {
      await nodeCommand(currentNodeNameOrThrow(), "ads_read");
      return;
    }
    if (button.id === "inspect-ads-recover") {
      await nodeCommand(currentNodeNameOrThrow(), "ads_recover");
      return;
    }
    if (button.id === "inspect-descriptor") {
      await nodeCommand(currentNodeNameOrThrow(), "hidden_descriptor");
      return;
    }
    if (button.id === "inspect-circuit") {
      await nodeCommand(currentNodeNameOrThrow(), "hidden_circuit_trace");
      return;
    }
    if (button.id === "inspect-send") {
      const name = currentNodeNameOrThrow();
      const receiverName = window.prompt(`Send from ${name} to node name:`, "beta");
      if (!receiverName) return;
      const peer = stateNodes().find((node) => node.name === receiverName.trim());
      const peerId = peer?.snapshot?.node_id || "";
      if (!peerId) {
        throw new Error(`Unknown receiver ${receiverName}`);
      }
      const message = window.prompt("Message payload:", "Faculty demo ping");
      if (message === null) return;
      await nodeCommand(name, "send_message", { peer_id: peerId, message });
      return;
    }
    if (button.id === "inspect-write-ads") {
      const name = currentNodeNameOrThrow();
      const data = window.prompt("ADS payload:", `ADS dashboard write @ ${new Date().toLocaleTimeString()}`);
      if (data === null) return;
      await nodeCommand(name, "ads_write", { data });
      return;
    }
    if (button.id === "traffic-lab-run") {
      await runTrafficLab();
      return;
    }
  } catch (error) {
    logActivity("Request failed", error.message || String(error));
  }
});

document.addEventListener("change", async (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  try {
    if (target === bypassTimersToggleEl) {
      await setSimulatorOptions({ bypass_timers: Boolean(bypassTimersToggleEl.checked) });
      return;
    }
    if (target === offlineDhtToggleEl) {
      await setSimulatorOptions({ offline_dht: Boolean(offlineDhtToggleEl.checked) });
      return;
    }
    if (target === encryptDemoTrafficToggleEl) {
      await setSimulatorOptions({ encrypt_demo_traffic: Boolean(encryptDemoTrafficToggleEl.checked) });
    }
  } catch (error) {
    logActivity("Request failed", error.message || String(error));
    await refreshState();
  }
});

nodeSearchEl.addEventListener("input", () => {
  nodeSearchTerm = nodeSearchEl.value.trim().toLowerCase();
  renderNodeList();
});

async function bootstrap() {
  setActivity();
  setNodeFilter("all");
  setInspectorTab(activeInspectorTab);
  setConsoleTab(activeConsoleTab);
  await registerDashboardClient();
  await refreshState();
  clearInterval(refreshTimer);
  refreshTimer = setInterval(() => {
    refreshState().catch((error) => logActivity("Auto-refresh failed", error.message || String(error)));
  }, REFRESH_MS);
  clearInterval(heartbeatTimer);
  heartbeatTimer = setInterval(() => {
    heartbeatDashboardClient().catch((error) => logActivity("Client heartbeat failed", error.message || String(error)));
  }, CLIENT_HEARTBEAT_MS);
}

window.addEventListener("pagehide", notifyDashboardClientClosed, { capture: true });
window.addEventListener("beforeunload", notifyDashboardClientClosed, { capture: true });

bootstrap().catch((error) => {
  logActivity("Initial refresh failed", error.message || String(error));
});
