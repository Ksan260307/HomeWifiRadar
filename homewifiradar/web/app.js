"use strict";

// 機器の名前などはネットワークから届いた文字なので、必ず textContent で入れる（innerHTML は使わない）。

const $ = (selector) => document.querySelector(selector);
const SETTINGS_KEY = "homewifiradar.settings";
const CONFIDENCE = { high: "高い", medium: "ふつう", low: "低い" };
const SIGNAL_LABEL = { 4: "強い", 3: "やや強い", 2: "やや弱い", 1: "弱い" };

const state = {
  result: null,
  sortKey: "ip",
  sortDir: 1,
  selected: null,
  filter: "",
  autoTimer: null,
  polling: false,
};

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function api(path, body) {
  const options = body === undefined
    ? {}
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const response = await fetch(path, options);
  let data = null;
  try { data = await response.json(); } catch { data = null; }
  if (!response.ok && response.status !== 409) {
    throw new Error((data && (data.error || data.message)) || `HTTP ${response.status}`);
  }
  return data;
}

// ------------------------------------------------------------ 設定（パスワードは保存しない）

function loadSettings() {
  try { return JSON.parse(localStorage.getItem(SETTINGS_KEY)) || {}; } catch { return {}; }
}

function saveSettings() {
  const settings = {
    routerType: $("#routerType").value,
    routerHost: $("#routerHost").value.trim(),
    remember: $("#routerRemember").checked,
    auto: $("#autoChk").checked,
    interval: $("#autoInterval").value,
    sortKey: state.sortKey,
    sortDir: state.sortDir,
  };
  try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings)); } catch { /* 保存できなくても動く */ }
}

// ------------------------------------------------------------ 表示の小物

function setStatus(text, kind = "") {
  const box = $("#status");
  box.textContent = text;
  box.className = `status ${kind}`.trim();
}

function signalLevel(rssi) {
  if (rssi >= -50) return 4;
  if (rssi >= -60) return 3;
  if (rssi >= -70) return 2;
  return 1;
}

function signalPercent(rssi) {
  return Math.max(4, Math.min(100, Math.round(((rssi + 90) / 60) * 100)));
}

function fmtTime(epochSeconds) {
  if (!epochSeconds) return "";
  return new Date(epochSeconds * 1000).toLocaleTimeString("ja-JP", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function ipNumber(ip) {
  if (!ip) return Number.MAX_SAFE_INTEGER;
  return ip.split(".").reduce((acc, part) => acc * 256 + Number(part), 0);
}

function devices() {
  return (state.result && state.result.devices) || [];
}

function findDevice(key) {
  return devices().find((d) => d.key === key) || null;
}

// ------------------------------------------------------------ スキャン

async function startScan() {
  if (state.polling) return;
  const type = $("#routerType").value;
  const password = $("#routerPass").value;
  const remember = $("#routerRemember").checked;
  const body = {
    router: type ? { type, host: $("#routerHost").value.trim(), password: password || null, remember } : null,
  };
  setStatus("スキャンを始めます…", "busy");
  $("#scanBtn").disabled = true;
  try {
    const response = await api("/api/scan", body);
    if (response && response.started === false && response.message && response.message !== "スキャン中です") {
      setStatus(response.message, "error");
      $("#scanBtn").disabled = false;
      return;
    }
    if (password && remember) $("#routerPass").value = ""; // アプリ側で覚えたので、入力欄からは消す
  } catch (error) {
    setStatus(error.message, "error");
    $("#scanBtn").disabled = false;
    return;
  }
  await pollState();
}

async function pollState() {
  if (state.polling) return;
  state.polling = true;
  try {
    for (;;) {
      const snapshot = await api("/api/state");
      renderRouterBadge(snapshot);
      renderOui(snapshot);
      if (snapshot.scanning) {
        $("#scanBtn").disabled = true;
        setStatus(snapshot.message || "スキャンしています…", "busy");
        await sleep(600);
        continue;
      }
      $("#scanBtn").disabled = false;
      if (snapshot.has_result) {
        state.result = await api("/api/result");
        render();
      }
      if (snapshot.error) setStatus(snapshot.error, "error");
      else if (state.result) setStatus(`${state.result.devices.length} 台見つかりました（${fmtTime(state.result.finished_at)}）`, "ok");
      break;
    }
  } catch (error) {
    setStatus(`アプリと通信できませんでした（${error.message}）。アプリの窓が開いたままか確かめてください。`, "error");
    $("#scanBtn").disabled = false;
  } finally {
    state.polling = false;
  }
}

function setupAuto() {
  clearInterval(state.autoTimer);
  state.autoTimer = null;
  if ($("#autoChk").checked) {
    const seconds = Number($("#autoInterval").value) || 60;
    state.autoTimer = setInterval(() => { if (!state.polling) startScan(); }, seconds * 1000);
  }
}

function renderOui(snapshot) {
  if (!snapshot) return;
  const box = $("#ouiBox");
  const missing = snapshot.oui_count === 0;
  if (!missing && !snapshot.oui_updating && !snapshot.oui_message) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  let text;
  if (snapshot.oui_updating) text = snapshot.oui_message || "メーカー一覧を取得しています…";
  else if (snapshot.oui_message) text = snapshot.oui_message; // 取り込めた知らせ、または失敗の理由
  else text = "メーカー一覧がまだ無いため、メーカー名は出ていません。";
  $("#ouiText").textContent = text;
  $("#ouiLine").className = missing ? "warn" : "info";
  $("#ouiBtn").hidden = !missing || snapshot.oui_updating;
}

async function updateOui() {
  $("#ouiBtn").hidden = true;
  try {
    await api("/api/update-oui", {});
    for (;;) {
      const snapshot = await api("/api/state");
      renderOui(snapshot);
      if (!snapshot.oui_updating) {
        if (snapshot.oui_count > 0) await startScan();
        break;
      }
      await sleep(1000);
    }
  } catch (error) {
    $("#ouiText").textContent = error.message;
    $("#ouiBtn").hidden = false;
  }
}

function renderRouterBadge(snapshot) {
  const badge = $("#routerBadge");
  if (snapshot && snapshot.router_password_saved) {
    badge.hidden = false;
    badge.className = "badge saved";
    badge.textContent = "パスワードを覚えています";
  } else {
    badge.hidden = true;
  }
}

// ------------------------------------------------------------ 描画

function render() {
  renderNetinfo();
  renderWarnings();
  renderTable();
  renderGone();
  renderDetail();
}

function renderNetinfo() {
  const box = $("#netinfo");
  box.replaceChildren();
  const r = state.result;
  if (!r) return;
  const items = [];
  if (r.wifi && r.wifi.ssid) items.push(["Wi-Fi", r.wifi.ssid]);
  items.push(["この PC", r.network.ip]);
  if (r.network.gateway) items.push(["ルーター", r.network.gateway]);
  items.push(["範囲", r.network.network]);
  if (r.wifi && (r.wifi.rssi != null || r.wifi.signal_percent != null)) {
    const parts = [
      r.wifi.rssi != null ? `${r.wifi.rssi} dBm` : null,
      r.wifi.signal_percent != null ? `${r.wifi.signal_percent}%` : null,
      r.wifi.band,
    ].filter(Boolean);
    items.push(["この PC の電波", parts.join(" / ")]);
  }
  items.push(["最終スキャン", `${fmtTime(r.finished_at)}（${r.duration} 秒）`]);
  for (const [label, value] of items) {
    box.append(el("div", {}, el("dt", { text: label }), el("dd", { text: value })));
  }
  if (!$("#routerHost").value && r.network.gateway) $("#routerHost").placeholder = `自動（${r.network.gateway}）`;
}

function renderWarnings() {
  const box = $("#warnings");
  box.replaceChildren();
  const r = state.result;
  if (!r) return;
  if (r.router) box.append(el("p", { class: r.router.ok ? "info" : "warn", text: r.router.message }));
  for (const warning of r.warnings || []) box.append(el("p", { class: "warn", text: warning }));
}

function matchesFilter(d) {
  if (!state.filter) return true;
  const needle = state.filter.toLowerCase();
  const haystack = [d.display_name, d.ip, d.mac, d.vendor, d.kind_label, ...d.names.map((n) => n.name)];
  return haystack.some((value) => value && String(value).toLowerCase().includes(needle));
}

const SORTERS = {
  kind: (d) => d.kind_label,
  name: (d) => d.display_name.toLowerCase(),
  rssi: (d) => (d.wireless && d.wireless.rssi != null ? -d.wireless.rssi : Number.MAX_SAFE_INTEGER),
  ip: (d) => ipNumber(d.ip),
  mac: (d) => d.mac || "~",
  vendor: (d) => (d.vendor || "~").toLowerCase(),
  state: (d) => d.state,
};

function sortedDevices() {
  const key = SORTERS[state.sortKey] || SORTERS.ip;
  return devices()
    .filter(matchesFilter)
    .slice()
    .sort((a, b) => {
      const x = key(a);
      const y = key(b);
      const order = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), "ja");
      return order * state.sortDir || ipNumber(a.ip) - ipNumber(b.ip);
    });
}

function signalCell(d) {
  const w = d.wireless;
  if (!w || w.rssi == null) return el("span", { class: "muted", text: "—" });
  const level = signalLevel(w.rssi);
  const fill = el("span", { class: "fill" });
  fill.style.width = `${signalPercent(w.rssi)}%`;
  return el(
    "div",
    { class: "sig", title: SIGNAL_LABEL[level] },
    el("span", { class: `bar lv${level}`, "aria-hidden": "true" }, fill),
    el("span", { class: "dbm", text: `${w.rssi} dBm` }),
    w.band ? el("span", { class: "band", text: w.band }) : null,
  );
}

function deviceRow(d) {
  const names = d.names.map((n) => n.name).filter((name) => name !== d.display_name);
  const classes = [d.key === state.selected ? "selected" : "", d.state === "ルーターの一覧だけ" ? "dim" : ""].join(" ").trim();
  return el(
    "tr",
    {
      class: classes || null,
      tabindex: 0,
      dataset: { key: d.key },
      onclick: () => select(d.key),
      onkeydown: (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          select(d.key);
        }
      },
    },
    el("td", { class: "kind" }, el("span", { class: "icon", "aria-hidden": "true", text: d.icon }), d.kind_label),
    el(
      "td",
      { class: "name" },
      el("span", { class: "primary", text: d.display_name }),
      d.new ? el("span", { class: "badge new", text: "NEW" }) : null,
      names.length ? el("div", { class: "secondary", text: names.join(" / ") }) : null,
    ),
    el("td", {}, signalCell(d)),
    el("td", { class: "mono", text: d.ip || "—" }),
    el(
      "td",
      { class: "mono" },
      d.mac || "—",
      d.randomized_mac ? el("span", { class: "badge rand", title: "ランダム化された MAC アドレス", text: "ランダム" }) : null,
    ),
    el("td", { text: d.vendor || "—" }),
    el("td", { text: d.state }),
  );
}

function renderTable() {
  const rows = sortedDevices().map(deviceRow);
  $("#devices tbody").replaceChildren(...rows);
  $("#empty").hidden = devices().length > 0;
  if (devices().length && !rows.length) {
    $("#devices tbody").append(el("tr", {}, el("td", { colspan: 7, class: "muted", text: "絞り込みに合う機器はありません" })));
  }
  for (const button of document.querySelectorAll("th button")) {
    const active = button.dataset.sort === state.sortKey;
    if (active) button.setAttribute("aria-sort", state.sortDir > 0 ? "ascending" : "descending");
    else button.removeAttribute("aria-sort");
  }
}

function renderGone() {
  const gone = (state.result && state.result.gone) || [];
  $("#goneBox").hidden = gone.length === 0;
  $("#goneList").replaceChildren(
    ...gone.map((g) => el("li", { text: `${g.icon || ""} ${g.name}（${g.ip || g.mac || ""}）最後に見えたのは ${fmtTime(g.last_seen)}` })),
  );
}

function section(title, ...content) {
  return el("section", {}, el("h3", { text: title }), ...content);
}

function keyValues(pairs) {
  return el("dl", {}, pairs.filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => [el("dt", { text: k }), el("dd", { text: String(v) })]));
}

function bulletList(items, className = null) {
  return el("ul", { class: className }, items.map((item) => el("li", { text: item })));
}

function yesNo(value) {
  if (value === true) return "対応";
  if (value === false) return "非対応";
  return null;
}

function similarSection(d) {
  if (!d.wireless || d.wireless.rssi == null) return null;
  const windowDb = state.result.near_window_db;
  const items = (d.similar || []).map((s) => ({ device: findDevice(s.key), diff: s.diff })).filter((x) => x.device);
  const content = [];
  if (!items.length) {
    content.push(el("p", { class: "muted", text: `同じ帯域（${d.wireless.band || "?"}）で ±${windowDb} dB 以内の機器はありません。` }));
  } else {
    content.push(el("ul", { class: "similar" }, items.map(({ device, diff }) => el(
      "li",
      {},
      el("button", { type: "button", class: "link", onclick: () => select(device.key) }, `${device.icon} ${device.display_name}`),
      el("span", { class: "mono", text: `  ${device.wireless.rssi} dBm（${diff > 0 ? "+" : ""}${diff}）` }),
    ))));
  }
  content.push(bulletList([
    "数値が近い機器は「ルーターからの距離が同じくらい」という目安です。同じ部屋とは限りません。",
    "カバンの中・クッションの下・車の中などでは、5〜10 dB ほど弱く出ます。",
    "2.4GHz と 5GHz の値はそのまま比べられないので、同じ帯域の機器だけを並べています。",
  ], "hints"));
  return section(`同じくらいの電波の機器（±${windowDb} dB）`, ...content);
}

function renderDetail() {
  const box = $("#detail");
  const layout = document.querySelector(".layout");
  const d = state.selected ? findDevice(state.selected) : null;
  if (!d) {
    box.hidden = true;
    box.replaceChildren();
    layout.classList.remove("has-detail");
    return;
  }
  box.hidden = false;
  layout.classList.add("has-detail");
  const w = d.wireless;
  const signal = w
    ? keyValues([
        ["電波の強さ", w.rssi != null ? `${w.rssi} dBm（${SIGNAL_LABEL[signalLevel(w.rssi)]}）` : null],
        ["帯域", w.band],
        ["SSID", w.ssid],
        ["通信方式", w.phy],
        ["帯域幅", w.bandwidth_mhz ? `${w.bandwidth_mhz} MHz` : null],
        ["ストリーム数", w.streams],
        ["ビームフォーミング", yesNo(w.beamforming)],
        ["MU-MIMO", yesNo(w.mu_mimo)],
        ["下り速度", w.down_mbps != null ? `${w.down_mbps} Mbps` : null],
        ["上り速度", w.up_mbps != null ? `${w.up_mbps} Mbps` : null],
      ])
    : el("p", { class: "muted", text: "ルーターから読んでいないため分かりません。上の「ルーターから電波の強さを読む」で設定できます。" });

  const parts = [
    el(
      "div",
      { class: "detail-head" },
      el("span", { class: "icon big", "aria-hidden": "true", text: d.icon }),
      el("div", {}, el("h2", { text: d.display_name }), el("p", { class: "muted", text: `${d.kind_label}（確からしさ: ${CONFIDENCE[d.confidence] || d.confidence}）` })),
      el("button", { type: "button", class: "close", "aria-label": "閉じる", text: "×", onclick: () => select(null) }),
    ),
    section("電波", signal),
    similarSection(d),
    section("基本", keyValues([
      ["IP", d.ip || "（この PC からは応答なし）"],
      ["MAC", d.mac ? `${d.mac}${d.randomized_mac ? "（ランダム化）" : ""}` : null],
      ["メーカー", d.vendor],
      ["状態", d.state],
      ["TTL", d.ttl],
      ["機種情報", d.model],
      ["初めて見えた", d.first_seen ? fmtTime(d.first_seen) : null],
    ])),
    d.names.length ? section("名前の出どころ", keyValues(d.names.map((n) => [n.label, n.name]))) : null,
    d.evidence.length ? section("判断の根拠", bulletList(d.evidence)) : null,
    d.notes.length ? section("メモ", bulletList(d.notes)) : null,
    d.ports.length ? section("開いているポート", bulletList(d.ports.map((p) => `${p.port}${p.label ? `（${p.label}）` : ""}`))) : null,
    d.mdns_services.length ? section("mDNS で公開しているサービス", bulletList(d.mdns_services)) : null,
  ];
  box.replaceChildren(...parts.filter(Boolean));
}

function select(key) {
  state.selected = key;
  renderTable();
  renderDetail();
  if (key && window.matchMedia("(max-width: 1099px)").matches) $("#detail").scrollIntoView({ behavior: "smooth", block: "start" });
}

// ------------------------------------------------------------ はじまり

async function init() {
  const settings = loadSettings();
  try {
    const { routers } = await api("/api/routers");
    for (const router of routers) $("#routerType").append(el("option", { value: router.id, text: router.label }));
  } catch { /* ルーター一覧が取れなくても、スキャンはできる */ }

  if (settings.routerType) $("#routerType").value = settings.routerType;
  if (settings.routerHost) $("#routerHost").value = settings.routerHost;
  if (settings.remember === false) $("#routerRemember").checked = false;
  if (settings.interval) $("#autoInterval").value = settings.interval;
  if (settings.sortKey) state.sortKey = settings.sortKey;
  if (settings.sortDir) state.sortDir = settings.sortDir;
  if (settings.routerType) $("#routerBox").open = true;

  $("#scanBtn").addEventListener("click", startScan);
  $("#filter").addEventListener("input", (event) => { state.filter = event.target.value.trim(); renderTable(); });
  $("#autoChk").addEventListener("change", () => { saveSettings(); setupAuto(); });
  $("#autoInterval").addEventListener("change", () => { saveSettings(); setupAuto(); });
  for (const id of ["#routerType", "#routerHost", "#routerRemember"]) $(id).addEventListener("change", saveSettings);
  $("#routerPass").addEventListener("keydown", (event) => { if (event.key === "Enter") startScan(); });
  $("#routerForget").addEventListener("click", async () => {
    await api("/api/forget-password", {});
    renderRouterBadge(await api("/api/state"));
    setStatus("覚えていたパスワードを消しました", "ok");
  });
  for (const button of document.querySelectorAll("th button")) {
    button.addEventListener("click", () => {
      const key = button.dataset.sort;
      if (state.sortKey === key) state.sortDir *= -1;
      else { state.sortKey = key; state.sortDir = 1; }
      saveSettings();
      renderTable();
    });
  }
  document.addEventListener("keydown", (event) => { if (event.key === "Escape" && state.selected) select(null); });

  if (settings.auto) { $("#autoChk").checked = true; setupAuto(); }

  $("#ouiBtn").addEventListener("click", updateOui);

  const snapshot = await api("/api/state").catch(() => null);
  renderRouterBadge(snapshot);
  renderOui(snapshot);
  if (snapshot && (snapshot.has_result || snapshot.scanning)) await pollState();
  else startScan();
}

init();
