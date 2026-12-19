const output = document.getElementById("output");
const form = document.getElementById("form");
const runBtn = document.getElementById("run");
const stopBtn = document.getElementById("stop");
const targetInput = document.getElementById("target");
const serverSelect = document.getElementById("server");
let controller = null;
let info = { nodes: [] };
let ansi = { fg: "", bg: "", bold: false, dim: false };

const ANSI_FG = {
  30: "#3b4048", 31: "#e06c75", 32: "#98c379", 33: "#e5c07b",
  34: "#61afef", 35: "#c678dd", 36: "#56b6c2", 37: "#d7dde4",
  90: "#7f8792", 91: "#ff8d7a", 92: "#7ddea0", 93: "#e4b25c",
  94: "#6cb6ff", 95: "#d2a8ff", 96: "#79d4e0", 97: "#ffffff",
};
const ANSI_BG = {
  40: "#3b4048", 41: "#e06c75", 42: "#98c379", 43: "#e5c07b",
  44: "#61afef", 45: "#c678dd", 46: "#56b6c2", 47: "#d7dde4",
  100: "#7f8792", 101: "#ff8d7a", 102: "#7ddea0", 103: "#e4b25c",
  104: "#6cb6ff", 105: "#d2a8ff", 106: "#79d4e0", 107: "#ffffff",
};

function setRunning(running) {
  runBtn.disabled = running;
  stopBtn.disabled = !running;
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));
}

function xtermColor(index) {
  const n = Number(index);
  if (n < 16) {
    const base = ["#000000", "#cd3131", "#0dbc79", "#e5e510", "#2472c8", "#bc3fbc", "#11a8cd", "#e5e5e5",
      "#666666", "#f14c4c", "#23d18b", "#f5f543", "#3b8eea", "#d670d6", "#29b8db", "#ffffff"];
    return base[n] || "#d7dde4";
  }
  if (n >= 232) {
    const v = 8 + (n - 232) * 10;
    return "rgb(" + v + "," + v + "," + v + ")";
  }
  const c = n - 16;
  const r = Math.floor(c / 36);
  const g = Math.floor((c % 36) / 6);
  const b = c % 6;
  const conv = (x) => (x === 0 ? 0 : 55 + x * 40);
  return "rgb(" + conv(r) + "," + conv(g) + "," + conv(b) + ")";
}

function applySgr(codes) {
  if (!codes.length) codes = [0];
  for (let i = 0; i < codes.length; i += 1) {
    const code = Number(codes[i] || 0);
    if (code === 0) ansi = { fg: "", bg: "", bold: false, dim: false };
    else if (code === 1) ansi.bold = true;
    else if (code === 2) ansi.dim = true;
    else if (code === 22) { ansi.bold = false; ansi.dim = false; }
    else if (code === 39) ansi.fg = "";
    else if (code === 49) ansi.bg = "";
    else if (ANSI_FG[code]) ansi.fg = ANSI_FG[code];
    else if (ANSI_BG[code]) ansi.bg = ANSI_BG[code];
    else if (code === 38 && codes[i + 1] === "5") { ansi.fg = xtermColor(codes[i + 2]); i += 2; }
    else if (code === 48 && codes[i + 1] === "5") { ansi.bg = xtermColor(codes[i + 2]); i += 2; }
    else if (code === 38 && codes[i + 1] === "2") { ansi.fg = "rgb(" + codes[i + 2] + "," + codes[i + 3] + "," + codes[i + 4] + ")"; i += 4; }
    else if (code === 48 && codes[i + 1] === "2") { ansi.bg = "rgb(" + codes[i + 2] + "," + codes[i + 3] + "," + codes[i + 4] + ")"; i += 4; }
  }
}

function styleAttr() {
  const parts = [];
  if (ansi.fg) parts.push("color:" + ansi.fg);
  if (ansi.bg) parts.push("background:" + ansi.bg);
  if (ansi.bold) parts.push("font-weight:700");
  if (ansi.dim) parts.push("opacity:.75");
  return parts.length ? ' style="' + parts.join(";") + '"' : "";
}

function renderAnsi(text) {
  const source = String(text);
  const re = /\x1b\[([0-9;?]*)([A-Za-z])/g;
  let html = "";
  let last = 0;
  let match;
  while ((match = re.exec(source))) {
    html += "<span" + styleAttr() + ">" + escapeHtml(source.slice(last, match.index)) + "</span>";
    if (match[2] === "m") applySgr(match[1] ? match[1].split(";") : [0]);
    last = match.index + match[0].length;
  }
  html += "<span" + styleAttr() + ">" + escapeHtml(source.slice(last)) + "</span>";
  return html;
}

function write(text, replace) {
  if (replace) {
    ansi = { fg: "", bg: "", bold: false, dim: false };
    output.innerHTML = renderAnsi(text);
  } else {
    output.insertAdjacentHTML("beforeend", renderAnsi(text));
  }
  output.parentElement.scrollTop = output.parentElement.scrollHeight;
}

function currentNode() {
  const id = serverSelect.value;
  return (info.nodes || []).find((item) => item.id === id) || (info.nodes || [])[0] || null;
}

function applyNode() {
  const node = currentNode();
  const command = document.getElementById("command");
  const enabled = (node && node.commands) || [];
  document.getElementById("info-node").textContent = (node && node.name) || "—";
  document.getElementById("info-asn").textContent = info.asn || "—";
  document.getElementById("info-v4").textContent = (node && node.ipv4) || "—";
  document.getElementById("info-v6").textContent = (node && node.ipv6) || "—";
  document.getElementById("term-title").textContent = node ? "lg@" + node.id : "lg";
  Array.from(command.options).forEach((option) => {
    option.hidden = enabled.indexOf(option.value) < 0;
  });
  if (enabled.indexOf(command.value) < 0 && enabled.length) command.value = enabled[0];
  if (node) write(LGI18N.t("selected", { name: node.name }), true);
}

async function loadInfo() {
  try {
    const params = new URLSearchParams(location.search);
    const wanted = params.get("server") || params.get("node") || "";
    const res = await fetch("/api/info" + (wanted ? "?node=" + encodeURIComponent(wanted) : ""));
    info = await res.json();
    document.title = (info.title || "Looking Glass") + (info.asn ? " · " + info.asn : "");
    document.getElementById("brand").textContent = info.title || "Looking Glass";
    document.getElementById("footer").textContent = info.footer || info.title || "Looking Glass";
    serverSelect.textContent = "";
    (info.nodes || []).forEach((node) => {
      const option = document.createElement("option");
      option.value = node.id;
      option.textContent = node.name;
      serverSelect.appendChild(option);
    });
    if (wanted && (info.nodes || []).some((node) => node.id === wanted)) serverSelect.value = wanted;
    else if (info.node_id) serverSelect.value = info.node_id;
    applyNode();
  } catch (err) {
    document.getElementById("info-v4").textContent = "—";
    document.getElementById("info-v6").textContent = "—";
  }
}

serverSelect.addEventListener("change", () => {
  const url = new URL(location.href);
  url.searchParams.set("server", serverSelect.value);
  history.replaceState(null, "", url);
  applyNode();
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const target = targetInput.value.trim();
  if (!target) {
    write(LGI18N.t("need_target") + "\n", true);
    return;
  }
  if (controller) controller.abort();
  controller = new AbortController();
  setRunning(true);
  write("", true);
  try {
    const res = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        command: document.getElementById("command").value,
        target,
        family: document.getElementById("family").value,
        node: serverSelect.value,
        lang: LGI18N.lang,
      }),
      signal: controller.signal,
    });
    if (!res.ok || !res.body) {
      const text = await res.text();
      write((text || LGI18N.t("request_failed")) + "\n", true);
      return;
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const parts = buf.split("\n\n");
      buf = parts.pop();
      for (const part of parts) {
        const line = part.split("\n").find((item) => item.startsWith("data:"));
        if (!line) continue;
        write(JSON.parse(line.slice(5)) + "\n");
      }
    }
  } catch (err) {
    if (err.name !== "AbortError") write(LGI18N.t("disconnected") + "\n");
    else write(LGI18N.t("stopped") + "\n");
  } finally {
    setRunning(false);
    controller = null;
  }
});

stopBtn.addEventListener("click", () => {
  if (controller) controller.abort();
});

document.querySelectorAll("[data-lang]").forEach((btn) => {
  btn.addEventListener("click", () => {
    LGI18N.setLang(btn.getAttribute("data-lang"));
    if (info.nodes && info.nodes.length) applyNode();
    else write(LGI18N.t("idle"), true);
  });
});

LGI18N.apply();
loadInfo();
targetInput.focus();
