/* opsx 原型共享脚本：注入侧边栏/顶栏，提供导航与图表辅助。
   页面用法：<body data-page="nodes" data-title="服务器管理">
             <main class="content">…页面内容…</main>
             <script src="../assets/opsx.js"></script>
   图表用内联 SVG（spark/line），无外部依赖，file:// 可直接打开。 */

const NAV = [
  { group: "纳管", items: [
    { page: "nodes", ico: "🖥", label: "服务器", href: "nodes.html" },
    { page: "tokens", ico: "🔑", label: "加入令牌", href: "tokens.html" },
    { page: "baseline", ico: "🧱", label: "服务器基线", href: "baseline.html" },
  ]},
  { group: "监控", items: [
    { page: "dashboard", ico: "📊", label: "主机看板", href: "dashboard.html" },
    { page: "logs", ico: "📜", label: "实时日志", href: "logs.html" },
    { page: "alerts", ico: "🔔", label: "告警中心", href: "alerts.html", badge: "3", m: 3 },
    { page: "alert-rules", ico: "⚙", label: "告警规则", href: "alert-rules.html", m: 3 },
  ]},
  { group: "交付", items: [
    { page: "packages", ico: "📦", label: "安装包", href: "packages.html" },
    { page: "deployments", ico: "🚀", label: "部署编排", href: "deployments.html", m: 3 },
    { page: "instances", ico: "🧩", label: "实例管理", href: "instances.html", m: 3 },
    { page: "tasks", ico: "✅", label: "任务", href: "tasks.html" },
    { page: "drift", ico: "🔍", label: "配置漂移", href: "drift.html", m: 3 },
  ]},
  { group: "治理", items: [
    { page: "audit", ico: "🧾", label: "审计日志", href: "audit.html" },
    { page: "approvals", ico: "✍", label: "审批中心", href: "approvals.html", badge: "2", m: 4 },
    { page: "users", ico: "👥", label: "用户与角色", href: "users.html", m: 4 },
    { page: "terminal", ico: "⌨", label: "Web 终端", href: "terminal.html", m: 4 },
  ]},
  { group: "系统", items: [
    { page: "backup", ico: "💾", label: "备份恢复", href: "backup.html" },
    { page: "settings", ico: "🛠", label: "系统设置", href: "settings.html" },
    { page: "security", ico: "🛡", label: "个人安全", href: "security.html", m: 4 },
  ]},
];

function buildShell() {
  const page = document.body.dataset.page || "";
  const title = document.body.dataset.title || "";
  const content = document.querySelector("main.content");

  const navHtml = NAV.map(g => `
    <div class="nav-group">
      <div class="nav-group-title">${g.group}</div>
      ${g.items.map(it => `
        <a class="nav-item ${it.page === page ? "active" : ""}" href="${it.href}">
          <span class="ico">${it.ico}</span><span>${it.label}</span>
          ${it.badge ? `<span class="badge">${it.badge}</span>` : ""}
        </a>`).join("")}
    </div>`).join("");

  const sidebar = document.createElement("aside");
  sidebar.className = "sidebar";
  sidebar.innerHTML = `
    <div class="brand"><div class="logo">o</div><div class="name">opsx</div><div class="ver">v0.2</div></div>
    <nav class="nav">${navHtml}</nav>`;

  const header = document.createElement("header");
  header.className = "header";
  header.innerHTML = `
    <div><div class="title">${title}</div></div>
    <div class="header-right">
      <button class="icon-btn" title="告警">🔔<span class="dot"></span></button>
      <button class="icon-btn" title="文档">📖</button>
      <div class="avatar" title="admin">A</div>
    </div>`;

  const main = document.createElement("div");
  main.className = "main";
  const layout = document.createElement("div");
  layout.className = "layout";

  document.body.innerHTML = "";
  main.appendChild(header);
  if (content) main.appendChild(content);
  layout.appendChild(sidebar);
  layout.appendChild(main);
  document.body.appendChild(layout);
}

/* 折线图：series=[{color,points:[..]}]，归一化到 viewBox */
function lineChart(el, series, opts = {}) {
  const w = 600, h = opts.h || 200, pad = 8;
  const all = series.flatMap(s => s.points);
  const max = opts.max ?? Math.max(...all, 1);
  const min = opts.min ?? Math.min(...all, 0);
  const span = (max - min) || 1;
  const n = Math.max(...series.map(s => s.points.length));
  const x = i => pad + (i / (n - 1)) * (w - pad * 2);
  const y = v => h - pad - ((v - min) / span) * (h - pad * 2);
  const grid = [0.25, 0.5, 0.75].map(f =>
    `<line x1="${pad}" x2="${w - pad}" y1="${h * f}" y2="${h * f}" stroke="#1e293b" stroke-width="1"/>`).join("");
  const paths = series.map(s => {
    const d = s.points.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    const area = opts.area ? `<path d="${d} L${x(s.points.length - 1)},${h - pad} L${x(0)},${h - pad} Z" fill="${s.color}" opacity="0.08"/>` : "";
    return `${area}<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round"/>`;
  }).join("");
  el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" style="width:100%;height:100%">${grid}${paths}</svg>`;
}

/* 迷你 sparkline */
function spark(el, points, color) {
  const w = 120, h = 36;
  const max = Math.max(...points), min = Math.min(...points), span = (max - min) || 1;
  const d = points.map((v, i) =>
    `${i ? "L" : "M"}${(i / (points.length - 1) * w).toFixed(1)},${(h - 2 - (v - min) / span * (h - 4)).toFixed(1)}`).join(" ");
  el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" style="width:100%;height:100%">
    <path d="${d}" fill="none" stroke="${color}" stroke-width="2"/></svg>`;
}

/* 伪随机序列（确定性，便于原型稳定展示） */
function series(seed, n, base, amp) {
  const out = []; let s = seed;
  for (let i = 0; i < n; i++) {
    s = (s * 9301 + 49297) % 233280;
    out.push(Math.max(0, base + (s / 233280 - 0.5) * amp + Math.sin(i / 3) * amp * 0.3));
  }
  return out;
}

document.addEventListener("DOMContentLoaded", buildShell);
