const $ = (id) => document.getElementById(id);
let csrf = "";
let page = location.pathname.indexOf("/logs") >= 0 ? "logs"
  : location.pathname.indexOf("/settings") >= 0 ? "settings"
  : location.pathname.indexOf("/nodes") >= 0 ? "nodes" : "screen";
let range = "24h";
let logPage = 1;
let grouped = true;
let settings = null;
let nodes = [];

function show(id, on) { $(id).classList.toggle("hidden", !on); }

function fmtTime(ts) {
  const d = new Date(Number(ts));
  const p = (n) => String(n).padStart(2, "0");
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
}

function asnText(row) {
  if (!row || !row.asn) return "—";
  return "AS" + String(row.asn).replace(/^AS/i, "");
}

async function api(path, opt) {
  const res = await fetch(path, Object.assign({ credentials: "same-origin" }, opt || {}));
  const type = res.headers.get("Content-Type") || "";
  const data = type.indexOf("json") >= 0 ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.error) || "请求失败");
  return data;
}

function setNav() {
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("on", a.dataset.page === page));
  $("title").textContent = page === "logs" ? "访问日志" : page === "settings" ? "配置" : page === "nodes" ? "节点" : "监控大屏";
  show("page-screen", page === "screen");
  show("page-logs", page === "logs");
  show("page-settings", page === "settings");
  show("page-nodes", page === "nodes");
}

function fillList(id, rows, empty) {
  const box = $(id);
  box.textContent = "";
  if (!rows || !rows.length) {
    box.appendChild(Object.assign(document.createElement("div"), { textContent: empty || "暂无数据" }));
    return;
  }
  rows.forEach((row) => {
    const line = document.createElement("div");
    line.innerHTML = "<span></span><b></b>";
    line.firstChild.textContent = row.name || "—";
    line.lastChild.textContent = row.n;
    box.appendChild(line);
  });
}

function lamp(title, value, state) {
  const box = document.createElement("div");
  box.className = "lamp " + state;
  box.innerHTML = "<b></b><span></span>";
  box.firstChild.textContent = value;
  box.lastChild.textContent = title;
  return box;
}

function addDetail(label, value) {
  const wrap = document.createElement("div");
  const dt = document.createElement("dt");
  const dd = document.createElement("dd");
  dt.textContent = label;
  dd.textContent = value == null || value === "" ? "—" : String(value);
  wrap.appendChild(dt);
  wrap.appendChild(dd);
  $("detail-body").appendChild(wrap);
}

function openDetail(row, items) {
  $("detail-body").textContent = "";
  $("detail-items").textContent = "";
  addDetail("时间", fmtTime(row.ts1 || row.ts));
  addDetail("首次", row.ts0 ? fmtTime(row.ts0) : fmtTime(row.ts));
  addDetail("IP", row.ip);
  addDetail("ASN", asnText(row) + (row.as_org ? " · " + row.as_org : ""));
  addDetail("地区", row.cf_country);
  addDetail("节点", row.node);
  addDetail("命令", (row.commands && row.commands.join(", ")) || row.command || row.path);
  addDetail("目标", row.target);
  addDetail("解析", row.resolved);
  addDetail("地址族", row.family);
  addDetail("状态", row.status);
  addDetail("结果", row.result);
  addDetail("耗时", (row.dur_ms || 0) + " ms");
  addDetail("设备", [row.device, row.os, row.browser].filter(Boolean).join(" · "));
  addDetail("Cloudflare", row.via_cf ? ("是 · " + (row.cf_colo || "") + " · " + (row.cf_ray || "")) : "否");
  addDetail("边缘地址", row.edge_ip);
  addDetail("协议", (row.scheme || "") + " " + (row.method || ""));
  addDetail("主机", row.host);
  addDetail("路径", row.path);
  addDetail("来源页", row.referer);
  addDetail("UA", row.ua);
  addDetail("备注", row.detail);
  if (items && items.length > 1) {
    const title = document.createElement("h3");
    title.textContent = "这一组的每一次访问";
    $("detail-items").appendChild(title);
    items.forEach((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "detail-item";
      btn.textContent = fmtTime(item.ts) + " · " + (item.command || item.path || "—") + " · " + (item.resolved || item.target || "—") + " · " + item.status;
      btn.addEventListener("click", () => openDetail(item, []));
      $("detail-items").appendChild(btn);
    });
  }
  show("detail", true);
}

async function loadScreen() {
  $("screen-err").textContent = "";
  try {
    const data = await api("/admin/api/stats?range=" + range);
    const h = data.health || {};
    const mem = h.mem || {};
    const disk = h.disk || {};
    const routerOk = h.router && h.router.ok;
    const qosOn = h.qos && h.qos.enabled;
    const host = data.site_host || location.host;
    $("clock").textContent = host + " · " + fmtTime(data.now || Date.now());
    $("lamps").textContent = "";
    $("lamps").appendChild(lamp("Looking Glass", "运行中", "ok"));
    $("lamps").appendChild(lamp("BGP 路由器", routerOk ? "可达 " + h.router.ms + " ms" : "不可达", routerOk ? "ok" : "bad"));
    $("lamps").appendChild(lamp("QoS", qosOn ? "防护开启" : "防护关闭", qosOn ? "ok" : "warn"));
    $("lamps").appendChild(lamp("进行中查询", String(h.active || 0), (h.active || 0) > 0 ? "warn" : "ok"));
    $("kpis").innerHTML = "";
    [
      [data.queries, "查询"],
      [data.ok, "成功"],
      [data.limited, "限流"],
      [data.failed, "失败"],
      [data.unique_ip, "独立 IP"],
      [data.avg_ms + " ms", "平均耗时"],
    ].forEach((item) => {
      const cell = document.createElement("div");
      cell.innerHTML = "<b></b><span></span>";
      cell.firstChild.textContent = item[0];
      cell.lastChild.textContent = item[1];
      $("kpis").appendChild(cell);
    });
    $("recent").textContent = "";
    (data.recent || []).forEach((row) => {
      const tr = document.createElement("tr");
      tr.className = "clickable";
      [fmtTime(row.ts).slice(11), row.ip || "—", asnText(row), row.command || row.path || "—", row.resolved || row.target || "—", row.status, (row.dur_ms || 0) + " ms"].forEach((value) => {
        const td = document.createElement("td");
        td.textContent = value;
        tr.appendChild(td);
      });
      tr.addEventListener("click", () => openDetail(row, []));
      $("recent").appendChild(tr);
    });
    if (!(data.recent || []).length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.textContent = "暂无事件";
      tr.appendChild(td);
      $("recent").appendChild(tr);
    }
    const nodeLines = (h.nodes || []).map((node) => ({
      name: node.name + (node.enabled ? "" : "（停用）"),
      n: (node.commands || []).join(", ") || "无功能",
    }));
    fillList("health", [
      { name: "运行时间", n: Math.floor((h.uptime_sec || 0) / 60) + " 分钟" },
      { name: "负载", n: (h.load || []).join(" / ") },
      { name: "可用内存", n: Math.round((mem.avail_kb || 0) / 1024) + " MB" },
      { name: "磁盘剩余", n: (disk.free_mb || 0) + " MB" },
      { name: "Cloudflare 回源", n: (data.via_cf || 0) + " / " + (data.total || 0) },
      { name: "最近查询", n: data.last_query ? (data.last_query.command + " " + (data.last_query.resolved || "")) : "—" },
      { name: "日志库", n: Math.round((h.db_bytes || 0) / 1024) + " KB" },
      { name: "白名单", n: String(((h.qos || {}).whitelist || []).length) + " 条" },
    ].concat(nodeLines));
    fillList("hourly", (data.hours || []).map((row) => ({
      name: fmtTime(row.bucket * 3600000).slice(5, 16),
      n: row.n,
    })), "暂无趋势");
    fillList("commands", data.commands);
    fillList("countries", data.countries);
    fillList("asns", (data.asns || []).map((row) => ({
      name: row.name && row.name !== "—" ? "AS" + String(row.name).replace(/^AS/i, "") : "—",
      n: row.n,
    })));
    fillList("ips", data.ips);
    fillList("targets", data.targets);
  } catch (err) {
    $("screen-err").textContent = err.message;
  }
}

function logQuery() {
  const p = new URLSearchParams();
  p.set("range", range);
  p.set("page", String(logPage));
  p.set("gap", $("gap").value);
  p.set("sort", $("sort").value);
  p.set("flat", grouped ? "0" : "1");
  ["ip", "country", "asn", "command", "status", "bot", "q"].forEach((id) => {
    if ($(id).value) p.set(id, $(id).value);
  });
  return p;
}

function addRow(tbody, row, child) {
  const tr = document.createElement("tr");
  tr.className = child ? "child clickable" : (grouped ? "group clickable" : "clickable");
  const values = [
    fmtTime(row.ts1 || row.ts),
    row.ip || "—",
    asnText(row),
    row.cf_country || "—",
    (row.commands && row.commands.join(", ")) || row.command || row.path || "—",
    row.resolved || row.target || "—",
    row.n && row.n > 1 ? row.status + " ×" + row.n : row.status,
    row.result || "—",
    (row.device || "") + " · " + (row.browser || ""),
    (row.dur_ms || 0) + " ms",
  ];
  values.forEach((value) => {
    const td = document.createElement("td");
    td.textContent = value;
    tr.appendChild(td);
  });
  tbody.appendChild(tr);
  tr.addEventListener("click", (event) => {
    event.stopPropagation();
    openDetail(row, !child && row.items ? row.items : []);
  });
  if (!child && row.items && row.items.length > 1) {
    tr.title = "点击查看详情，再次点击可展开这一组";
    tr.addEventListener("dblclick", (event) => {
      event.stopPropagation();
      const open = tr.dataset.open === "1";
      let next = tr.nextSibling;
      while (next && next.classList.contains("child")) {
        const drop = next;
        next = next.nextSibling;
        drop.remove();
      }
      tr.dataset.open = open ? "0" : "1";
      if (!open) row.items.forEach((item) => addRowAfter(tr, item));
    });
  }
}

function addRowAfter(tr, item) {
  const fake = document.createElement("tbody");
  addRow(fake, item, true);
  tr.parentNode.insertBefore(fake.firstChild, tr.nextSibling);
}

async function loadLogs() {
  $("log-err").textContent = "";
  try {
    const data = await api("/admin/api/logs?" + logQuery().toString());
    const pages = Math.max(1, Math.ceil((data.total || 0) / (data.size || 40)));
    $("rows").textContent = "";
    (data.rows || []).forEach((row) => addRow($("rows"), row, false));
    $("count").textContent = (data.hits || 0) + " 条记录，" + (data.total || 0) + (data.grouped ? " 组" : " 条");
    $("pageno").textContent = logPage + " / " + pages;
  } catch (err) {
    $("log-err").textContent = err.message;
  }
}

let editIndex = -1;

function featureText(node) {
  const items = [];
  if (node.ping && node.ping !== "off") items.push("ping/" + node.ping);
  if (node.traceroute && node.traceroute !== "off") items.push("traceroute/" + node.traceroute);
  if (node.mtr) items.push("mtr");
  if (node.nexttrace) items.push("nexttrace");
  if (node.bgp) items.push("bgp");
  return items.join(", ") || "未开启";
}

function renderNodes() {
  const box = $("node-rows");
  box.textContent = "";
  nodes.forEach((node, index) => {
    const tr = document.createElement("tr");
    [
      node.name || node.id || "—",
      (node.ssh_host || "本机") + (node.ssh_user ? " · " + node.ssh_user : ""),
      featureText(node),
      node.ros_host ? (node.ros_host + " · " + (node.ros_method || "ssh").toUpperCase()) : "—",
      node.enabled === false ? "停用" : "启用",
    ].forEach((value) => {
      const td = document.createElement("td");
      td.textContent = value;
      tr.appendChild(td);
    });
    tr.addEventListener("click", () => openNode(index));
    box.appendChild(tr);
  });
}

function openNode(index) {
  editIndex = index;
  const node = index >= 0 ? (nodes[index] || {}) : {};
  $("node-modal-title").textContent = index < 0 || !node.id ? "新增节点" : "编辑节点";
  $("node-id").value = node.id || "";
  $("node-name").value = node.name || "";
  $("node-v4").value = node.ipv4 || "";
  $("node-v6").value = node.ipv6 || "";
  $("node-on").checked = node.enabled !== false;
  $("ssh-host").value = node.ssh_host || "";
  $("ssh-port").value = node.ssh_port || 22;
  $("ssh-user").value = node.ssh_user || "";
  $("ssh-auth").value = node.ssh_auth || "password";
  $("ssh-password").value = "";
  $("ssh-password").placeholder = node.ssh_password_set ? "已保存，留空不改" : "";
  $("ssh-key").value = node.ssh_key || "";
  $("node-ping").value = node.ping || "linux";
  $("node-traceroute").value = node.traceroute || "linux";
  $("node-mtr").checked = node.mtr !== false;
  $("node-nexttrace").checked = node.nexttrace !== false;
  $("node-bgp").checked = !!node.bgp;
  $("ros-host").value = node.ros_host || "";
  $("ros-method").value = node.ros_method || "ssh";
  $("ros-ssh-port").value = node.ros_ssh_port || 22;
  $("ros-api-port").value = node.ros_api_port || 8728;
  $("ros-user").value = node.ros_user || "";
  $("ros-password").value = "";
  $("ros-password").placeholder = node.ros_password_set ? "已保存，留空不改" : "";
  $("node-modal-err").textContent = "";
  show("node-modal", true);
}

function readNodeForm() {
  return {
    id: $("node-id").value.trim(),
    name: $("node-name").value.trim(),
    ipv4: $("node-v4").value.trim(),
    ipv6: $("node-v6").value.trim(),
    enabled: $("node-on").checked,
    ssh_host: $("ssh-host").value.trim(),
    ssh_port: Number($("ssh-port").value || 22),
    ssh_user: $("ssh-user").value.trim(),
    ssh_auth: $("ssh-auth").value,
    ssh_password: $("ssh-password").value,
    ssh_key: $("ssh-key").value.trim(),
    ping: $("node-ping").value,
    traceroute: $("node-traceroute").value,
    mtr: $("node-mtr").checked,
    nexttrace: $("node-nexttrace").checked,
    bgp: $("node-bgp").checked,
    ros_host: $("ros-host").value.trim(),
    ros_method: $("ros-method").value,
    ros_ssh_port: Number($("ros-ssh-port").value || 22),
    ros_api_port: Number($("ros-api-port").value || 8728),
    ros_user: $("ros-user").value.trim(),
    ros_password: $("ros-password").value,
  };
}

async function saveNodes(next) {
  const data = await api("/admin/api/nodes", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF": csrf },
    body: JSON.stringify({ nodes: next }),
  });
  nodes = data.nodes || [];
  settings.nodes = nodes;
  renderNodes();
}

function fillSettings() {
  if (!settings) return;
  const qos = settings.qos || {};
  $("site-title").value = settings.site_title || "";
  $("site-footer").value = settings.site_footer || "";
  $("site-host").value = settings.site_host || "";
  $("site-asn").value = settings.asn || "";
  $("qos-on").checked = !!qos.enabled;
  $("per-min").value = qos.per_ip_per_min;
  $("per-hour").value = qos.per_ip_per_hour;
  $("per-conc").value = qos.per_ip_concurrency;
  $("global-conc").value = qos.global_concurrency;
  $("cooldown").value = qos.cooldown_sec;
  ["ping", "traceroute", "mtr", "nexttrace", "bgp"].forEach((name) => {
    $("cmd-" + name).checked = !qos.commands || qos.commands[name] !== false;
  });
  $("whitelist").value = (qos.whitelist || []).join("\n");
  $("retention").value = settings.retention_days;
  $("hours").value = settings.session_hours;
  $("logon").checked = !!settings.log_enabled;
  $("curuser").textContent = settings.admin_user || "";
  nodes = JSON.parse(JSON.stringify(settings.nodes || []));
  renderNodes();
}

async function boot() {
  try {
    const me = await api("/admin/api/me");
    csrf = me.csrf;
    settings = me.settings;
    show("login", false);
    show("app", true);
    setNav();
    fillSettings();
    if (page === "screen") {
      loadScreen();
      setInterval(loadScreen, 5000);
    }
    if (page === "logs") loadLogs();
  } catch (err) {
    show("app", false);
    show("login", true);
  }
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("login-err").textContent = "";
  try {
    await api("/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("username").value, password: $("password").value }),
    });
    location.reload();
  } catch (err) {
    $("login-err").textContent = err.message;
  }
});

$("logout").addEventListener("click", async () => {
  await api("/admin/logout", { method: "POST", headers: { "X-CSRF": csrf } });
  location.href = "/admin/";
});

$("refresh").addEventListener("click", loadScreen);
$("query").addEventListener("click", () => { logPage = 1; loadLogs(); });
$("fold").addEventListener("click", () => {
  grouped = !grouped;
  $("fold").classList.toggle("on", grouped);
  logPage = 1;
  loadLogs();
});
$("prev").addEventListener("click", () => { if (logPage > 1) { logPage -= 1; loadLogs(); } });
$("next").addEventListener("click", () => { logPage += 1; loadLogs(); });
$("export").addEventListener("click", () => {
  location.href = "/admin/export.csv?" + logQuery().toString();
});
$("detail-close").addEventListener("click", () => show("detail", false));

document.querySelectorAll("[data-range]").forEach((btn) => {
  btn.addEventListener("click", () => {
    range = btn.dataset.range;
    document.querySelectorAll("[data-range]").forEach((item) => item.classList.toggle("on", item.dataset.range === range));
    if (page === "screen") loadScreen();
    if (page === "logs") { logPage = 1; loadLogs(); }
  });
});

$("add-node").addEventListener("click", () => {
  openNode(-1);
  $("node-id").value = "node" + (nodes.length + 1);
  $("node-name").value = "新节点";
});
$("node-close").addEventListener("click", () => show("node-modal", false));
$("node-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("node-modal-err").textContent = "";
  const item = readNodeForm();
  const next = nodes.slice();
  if (editIndex >= 0) next[editIndex] = Object.assign({}, nodes[editIndex], item);
  else next.push(item);
  try {
    await saveNodes(next);
    show("node-modal", false);
    $("node-err").textContent = "已保存";
  } catch (err) {
    $("node-modal-err").textContent = err.message;
  }
});
$("node-delete").addEventListener("click", async () => {
  if (editIndex < 0) {
    show("node-modal", false);
    return;
  }
  const next = nodes.filter((_, index) => index !== editIndex);
  try {
    await saveNodes(next);
    show("node-modal", false);
    $("node-err").textContent = "已删除";
  } catch (err) {
    $("node-modal-err").textContent = err.message;
  }
});

$("save").addEventListener("click", async () => {
  $("set-err").textContent = "";
  try {
    const data = await api("/admin/api/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF": csrf },
      body: JSON.stringify({
        site_title: $("site-title").value,
        site_footer: $("site-footer").value,
        site_host: $("site-host").value,
        asn: $("site-asn").value,
        retention_days: Number($("retention").value),
        session_hours: Number($("hours").value),
        log_enabled: $("logon").checked,
        qos: {
          enabled: $("qos-on").checked,
          per_ip_per_min: Number($("per-min").value),
          per_ip_per_hour: Number($("per-hour").value),
          per_ip_concurrency: Number($("per-conc").value),
          global_concurrency: Number($("global-conc").value),
          cooldown_sec: Number($("cooldown").value),
          commands: {
            ping: $("cmd-ping").checked,
            traceroute: $("cmd-traceroute").checked,
            mtr: $("cmd-mtr").checked,
            nexttrace: $("cmd-nexttrace").checked,
            bgp: $("cmd-bgp").checked,
          },
          whitelist: $("whitelist").value,
        },
      }),
    });
    settings = data.settings || settings;
    fillSettings();
    $("set-err").textContent = "已保存";
  } catch (err) {
    $("set-err").textContent = err.message;
  }
});

$("savepw").addEventListener("click", async () => {
  $("set-err").textContent = "";
  try {
    await api("/admin/api/password", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF": csrf },
      body: JSON.stringify({
        current: $("cur").value,
        username: $("user").value,
        password: $("npw").value,
      }),
    });
    location.href = "/admin/";
  } catch (err) {
    $("set-err").textContent = err.message;
  }
});

boot();
