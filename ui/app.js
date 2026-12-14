(() => {
  'use strict';

  const CAT_COLORS = {
    ai: '#a855f7',
    web: '#38bdf8',
    ssh: '#f59e0b',
    db: '#10b981',
    app: '#6366f1',
    system: '#64748b',
    agent: '#ec4899',
  };

  // Host identity palettes, modelled on Windows Terminal per-machine colour schemes.
  //   prompt = [HOST] prompt text, bg = terminal background,
  //   tab = tab colour working locally, tabRemote = brighter tab while SSH'd in.
  // Tab text colours are chosen per tab colour for >= 4.5:1 contrast.
  // Which machine gets which preset comes from the server (`host_colors` in the config
  // file or PORTWATCH_HOST_COLORS), so no machine names live in this file.
  const THEME_PRESETS = {
    cyan: { prompt: '#61D6D6', bg: '#0C0C0C', tab: '#006B7D', tabRemote: '#008B9E', tabText: '#FFFFFF', tabRemoteText: '#0C0C0C' },
    green: { prompt: '#16C60C', bg: '#0B1711', tab: '#1E6B30', tabRemote: '#1E7E34', tabText: '#FFFFFF', tabRemoteText: '#FFFFFF' },
    yellow: { prompt: '#F9F1A5', bg: '#1A120B', tab: '#8A6508', tabRemote: '#B8860B', tabText: '#FFFFFF', tabRemoteText: '#1A120B' },
    blue: { prompt: '#3B78FF', bg: '#0A0F1C', tab: '#1F3F8A', tabRemote: '#2B55B8', tabText: '#FFFFFF', tabRemoteText: '#FFFFFF' },
    red: { prompt: '#E74856', bg: '#1C0A0C', tab: '#8A1F2B', tabRemote: '#B02A37', tabText: '#FFFFFF', tabRemoteText: '#FFFFFF' },
    magenta: { prompt: '#E06EE0', bg: '#140C1C', tab: '#6B218A', tabRemote: '#6B218A', tabText: '#FFFFFF', tabRemoteText: '#FFFFFF' },
  };
  const OTHER_THEME = THEME_PRESETS.magenta;
  let hostColors = {}; // MACHINE -> preset name, from snapshot.viewer.hostColors

  const hostKey = (name) => String(name || '').split('.')[0].toUpperCase();
  const themeFor = (name) => THEME_PRESETS[hostColors[hostKey(name)]] || OTHER_THEME;

  function hostChip(name, big) {
    const t = themeFor(name);
    const label = hostKey(name) || 'UNKNOWN';
    return `<span class="host-chip${big ? ' lg' : ''}" style="--chip-fg:${t.prompt};--chip-bg:${t.bg}" title="${esc(hostTooltip(name))}">[${esc(label)}]</span>`;
  }

  // ---- Machine addresses: Tailscale and LAN IPs per machine, and a name for any known IP ----
  const stripMapped = (ip) => String(ip || '').replace(/^::ffff:/i, '');

  // Host-only virtual adapters (Hyper-V switch, WSL, Docker...) per machine name, from the
  // hub's host list and the current snapshot. Each: { name, kind, addrs: [{ ip, prefixLen }] }.
  function virtualIfacesByHost() {
    const out = new Map();
    const add = (host, list) => {
      const key = hostKey(host);
      if (!key || !Array.isArray(list) || !list.length) return;
      const cur = out.get(key) || new Map();
      list.forEach((v) => cur.set(v.name, v));
      out.set(key, cur);
    };
    (state.hosts || []).forEach((h) => add(h.hostname, h.virtualIfaces));
    const m = (state.snapshot && state.snapshot.meta) || {};
    add(m.hostname, m.virtualIfaces);
    return out;
  }

  const ipv4ToInt = (ip) => {
    const p = String(ip).split('.').map(Number);
    if (p.length !== 4 || p.some((n) => !(n >= 0 && n <= 255))) return null;
    return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
  };

  // { host, kind, adapter, own } when ip belongs to a machine's virtual adapter (own = the
  // adapter's own address) or to a guest on its subnet; null otherwise.
  function virtualOwner(ipRaw) {
    const ip = stripMapped(ipRaw);
    const n = ipv4ToInt(ip);
    if (n === null) return null;
    for (const [host, ifaces] of virtualIfacesByHost()) {
      for (const v of ifaces.values()) {
        for (const a of v.addrs || []) {
          const base = ipv4ToInt(a.ip);
          if (base === null) continue;
          if (a.ip === ip) return { host, kind: v.kind, adapter: v.name, own: true };
          const len = Number(a.prefixLen) || 0;
          const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
          if (len >= 8 && ((n & mask) >>> 0) === ((base & mask) >>> 0)) {
            return { host, kind: v.kind, adapter: v.name, own: false };
          }
        }
      }
    }
    return null;
  }

  // Tailnet, LAN and virtual-adapter IPv4s for a machine name, from the hub's host list, the
  // current snapshot, and the Tailscale peer map. LAN and virtual IPs are known only for
  // machines running PortWatch.
  function hostAddrs(name) {
    const key = hostKey(name);
    const ts = new Set();
    const lan = new Set();
    for (const h of state.hosts || []) {
      if (hostKey(h.hostname) !== key && hostKey(h.hostId) !== key) continue;
      if (h.tailscaleIp) ts.add(h.tailscaleIp);
      (h.lanIps || []).forEach((ip) => lan.add(ip));
    }
    const m = (state.snapshot && state.snapshot.meta) || {};
    if (hostKey(m.hostname) === key) {
      if (m.tailscaleIp) ts.add(m.tailscaleIp);
      (m.lanIps || []).forEach((ip) => lan.add(ip));
    }
    const virt = [...((virtualIfacesByHost().get(key) || new Map()).values())];
    for (const [ip, n] of Object.entries(m.peerNames || {})) {
      if (hostKey(n) === key && !ip.includes(':')) ts.add(ip);
    }
    return { ts: [...ts], lan: [...lan], virt, known: (state.hosts || []).some((h) => hostKey(h.hostname) === key) || hostKey(m.hostname) === key };
  }

  function hostTooltip(name) {
    const key = hostKey(name);
    if (!key) return '';
    const a = hostAddrs(name);
    const lan = a.lan.length ? a.lan.join(', ') : a.known ? 'none reported' : 'not reported (PortWatch is not running there)';
    const virt = a.virt
      .map((v) => `${(v.addrs || []).map((x) => x.ip).join(', ')} (${v.kind}: ${v.name})`)
      .join('; ');
    return `${key}\nTailnet: ${a.ts.length ? a.ts.join(', ') : 'unknown'}\nLAN: ${lan}${virt ? `\nVirtual (this machine only): ${virt}` : ''}`;
  }

  // Machine name for an IP (Tailscale or LAN), or '' when unknown.
  function nameForIp(ipRaw) {
    const ip = stripMapped(ipRaw);
    if (!ip) return '';
    const m = (state.snapshot && state.snapshot.meta) || {};
    if (ip === '127.0.0.1' || ip === '::1') return hostKey(m.hostname);
    const pn = m.peerNames || {};
    if (pn[ip]) return hostKey(pn[ip]);
    for (const h of state.hosts || []) {
      if (h.tailscaleIp === ip || (h.lanIps || []).includes(ip)) return hostKey(h.hostname);
    }
    if (m.tailscaleIp === ip || (m.lanIps || []).includes(ip)) return hostKey(m.hostname);
    const v = virtualOwner(ip);
    if (v) return v.host;
    return '';
  }

  // " (WSL guest)" style note for an address on a machine's virtual adapter, else ''.
  function virtualNote(ip) {
    const v = virtualOwner(ip);
    if (!v) return '';
    return v.own ? `${v.kind} adapter` : `${v.kind} guest`;
  }

  // "[NAME] 100.x.y.z" (chip + code) for an IP; plain code when the name is unknown.
  // With `copy`, a small copy button follows the address.
  function ipHtml(ip, copy = false) {
    const n = nameForIp(ip);
    const note = virtualNote(ip);
    const title = note ? ` title="${esc(virtualOwner(ip).adapter)}"` : '';
    return `${n ? `${hostChip(n)} ` : ''}<code${title}>${esc(ip)}</code>${copy ? copyIcon(ip) : ''}${note ? ` <span class="ip-name">(${esc(note)})</span>` : ''}`;
  }

  // Icon-only copy button; the shared [data-copy] click handler does the copying.
  function copyIcon(text) {
    return `<button class="copy-icon" type="button" data-copy="${esc(text)}" title="Copy ${esc(text)}" aria-label="Copy ${esc(text)}"><svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M3 11V3a1 1 0 0 1 1-1h7" fill="none" stroke="currentColor" stroke-width="1.5"/></svg></button>`;
  }

  // Escapes text and adds " (NAME)" after every IPv4 (with optional :port) whose machine is
  // known, unless the text already names it in parentheses right after.
  function annotateIps(text) {
    const s = esc(text);
    return s.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})(:\d+)?/g, (match, ip, port, offset) => {
      const n = nameForIp(ip);
      if (!n || /^\s*\(/.test(s.slice(offset + match.length))) return match;
      const note = virtualNote(ip);
      return `${match} <span class="ip-name">(${esc(note ? `${n} ${note}` : n)})</span>`;
    });
  }

  // Resolves the three machines in play for the current snapshot.
  function identityOf(snap) {
    const meta = (snap && snap.meta) || {};
    const v = (snap && snap.viewer) || {};
    const source = hostKey(meta.hostname);
    let viewer = v.name ? hostKey(v.name) : '';
    if (!viewer && v.ip && meta.tailscaleIp && v.ip === meta.tailscaleIp) viewer = source;
    const servedBy = hostKey(v.servedBy);
    const viaHub = v.servedRole === 'hub' && servedBy && servedBy !== source ? servedBy : '';
    return { source, viewer, viewerIp: v.ip || '', viaHub, remote: viewer !== source };
  }

  // Which machine a client entry is: the data source itself for localhost, else its Tailscale
  // name, else a monitored machine whose LAN IP it is.
  function clientMachine(c, id) {
    if (c.isLocal) return id.source;
    const peer = c.tailscalePeer;
    if (peer && peer.hostName) return peer.hostName;
    return nameForIp(c.ip);
  }

  // 'you (this browser)' / 'hub relay' / '' for a client entry.
  function clientIsYou(c, machine, id) {
    if (id.viaHub) return machine && hostKey(machine) === id.viaHub ? 'hub relay' : '';
    const you = Boolean(c.ip && id.viewerIp && (c.ip === id.viewerIp || (c.isLocal && !id.remote)));
    return you ? 'you (this browser)' : '';
  }

  // "(local)" for loopback, "(self)" for the data source reaching its own Tailscale IP.
  function clientSuffix(c, machine, id) {
    if (c.isLocal) return ' (local)';
    return machine && hostKey(machine) === id.source ? ' (self)' : '';
  }

  // Name a LAN device gave for itself (reverse lookup on the agent). Shown as a label only:
  // it never makes a device count as one of the known machines.
  function lanDeviceName(c) {
    return (c && c.lanDevice && c.lanDevice.name) || '';
  }

  // Plain-text client name for pills, drawers and tables: "[HOST] (local)", a LAN device's own
  // name, or the server's name.
  function clientText(c, id) {
    const machine = clientMachine(c, id);
    return machine ? `[${hostKey(machine)}]${clientSuffix(c, machine, id)}` : lanDeviceName(c) || c.displayName;
  }

  // "svchost" alone says nothing; name the Windows service inside it when the agent knows it.
  function portProcessLabel(p) {
    const proc = (p.processName || '').replace(/\.exe$/i, '');
    return /^svchost$/i.test(proc) && p.hint ? `${proc} · ${p.hint}` : proc;
  }

  let lastThemeKey = '';
  function applyHostTheme(snap) {
    const id = identityOf(snap);
    const t = themeFor(id.source);
    const bar = id.remote ? t.tabRemote : t.tab;
    const barText = id.remote ? t.tabRemoteText : t.tabText;
    const viewerLabel = id.viewer || id.viewerIp || 'unknown';

    const key = [id.source, id.viewer, id.viewerIp, id.viaHub, hostTooltip(id.source), hostTooltip(id.viewer)].join('|');
    if (key === lastThemeKey) return;
    lastThemeKey = key;

    const root = document.documentElement;
    root.classList.add('host-themed');
    root.style.setProperty('--host-bg', t.bg);
    root.style.setProperty('--host-bar', bar);
    root.style.setProperty('--host-bar-text', barText);
    root.style.setProperty('--host-prompt', t.prompt);

    const arrow =
      '<svg class="identity-arrow" aria-hidden="true" viewBox="0 0 22 14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 7h17M14 2l5 5-5 5"/></svg>';
    const hop = (role, name) => `<span class="identity-hop"><span class="identity-role">${role}</span>${hostChip(name, true)}</span>`;
    const hops = [];
    if (!id.remote && !id.viaHub) {
      hops.push(hop('you are on · data from', id.source));
    } else {
      hops.push(hop('you are on', id.viewer || id.viewerIp || '?'));
      if (id.viaHub && id.viaHub !== id.viewer) hops.push(arrow, hop('hub', id.viaHub));
      hops.push(arrow, hop('data from', id.source));
    }
    $('#identityHops').innerHTML = hops.join('');

    const via = id.viaHub ? ` via ${id.viaHub} hub` : '';
    $('#identitySentence').textContent = id.remote
      ? `Showing ${id.source}${via} · viewed from ${viewerLabel}`
      : `Showing this machine${via}`;
    const mode = $('#identityMode');
    mode.textContent = id.remote ? 'REMOTE' : 'LOCAL';
    mode.classList.toggle('remote', id.remote);

    document.title = `[${id.source}]${id.remote ? ` via ${viewerLabel}` : ''} · PortWatch`;
    $('#themeColorMeta').setAttribute('content', bar);
    const initial = (id.source || '?').charAt(0);
    const svg =
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="${bar}"/>` +
      `<text x="16" y="23" text-anchor="middle" font-family="Consolas,monospace" font-weight="700" font-size="20" fill="${barText}">${esc(initial)}</text></svg>`;
    $('#hostFavicon').setAttribute('href', `data:image/svg+xml,${encodeURIComponent(svg)}`);
  }

  const state = {
    serverMode: 'agent', // 'agent' | 'hub'
    hosts: [],
    selectedHostId: null,
    snapshot: null,
    alerts: [],
    unackedAlertCount: 0,
    events: [],
    auditEntries: [],
    activeTab: 'overview',
    pollMs: 3000,
    pollTimer: null,
    filters: {
      search: '',
      category: 'all',
      hideSystem: true,
      activeOnly: false,
      hideLocalClients: false,
      historySearch: '',
      historyType: '',
    },
    drawerTarget: null,
    modal: {
      challenge: null,
      targetHostId: null,
      countdownTimer: null,
      busy: false,
    },
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function apiFetch(url, options = {}) {
    const headers = Object.assign({ 'X-PortWatch-UI': '1' }, options.headers || {});
    return fetch(url, Object.assign({}, options, { headers, cache: 'no-store' }));
  }

  function formatUptime(sec) {
    if (sec == null || Number.isNaN(sec)) return '—';
    if (sec < 60) return `${sec}s`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m`;
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (h < 24) return `${h}h ${m}m`;
    const d = Math.floor(h / 24);
    return `${d}d ${h % 24}h`;
  }

  // Clock time in the viewer's local zone and locale format, e.g. "9:39:16 AM".
  function formatTime(ts) {
    if (!ts) return '—';
    return new Date(ts).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' });
  }

  const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

  // Local, readable date-time: "Today 9:39:16 AM", "Yesterday 8:41 PM", "Thu, Dec 10, 3:05 PM".
  function formatWhen(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    const now = new Date();
    if (sameDay(d, now)) return `Today ${formatTime(ts)}`;
    const y = new Date(now);
    y.setDate(now.getDate() - 1);
    if (sameDay(d, y)) return `Yesterday ${d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`;
    const opts = { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' };
    if (d.getFullYear() !== now.getFullYear()) opts.year = 'numeric';
    return d.toLocaleString([], opts);
  }

  // "just now", "5 min ago", "3 h ago", "2 days ago".
  function formatAgo(ts) {
    const s = Math.round((Date.now() - ts) / 1000);
    if (s < 0) return 'in the future';
    if (s < 45) return 'just now';
    if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    const d = Math.round(s / 86400);
    return `${d} day${d === 1 ? '' : 's'} ago`;
  }

  // <time> element: readable local time, with the full date, time zone and age on hover.
  function whenHtml(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    const full = d.toLocaleString([], { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit', timeZoneName: 'short' });
    return `<time datetime="${d.toISOString()}" title="${esc(`${full} (${formatAgo(ts)})`)}">${esc(formatWhen(ts))}</time>`;
  }

  function scopeBadges(scopes) {
    return (scopes || [])
      .map((sc) => {
        if (sc === 'tailscale') return '<span class="pill pill-tailscale">Tailscale</span>';
        if (sc === 'localhost') return '<span class="pill pill-neutral">Localhost</span>';
        if (sc === 'all') return '<span class="pill pill-amber">0.0.0.0 / All</span>';
        if (sc === 'lan') return '<span class="pill pill-neutral">LAN</span>';
        return `<span class="pill pill-neutral">${esc(sc)}</span>`;
      })
      .join(' ');
  }

  let toastTimer = null;
  function showToast(msg, kind = 'ok') {
    const el = $('#toast');
    el.textContent = msg;
    el.className = `toast ${kind}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 4200);
  }

  function renderSparkline(container, values, color) {
    if (!container) return;
    const pts = values && values.length ? values : [0];
    const w = 115;
    const h = 34;
    const pad = 3;
    const max = Math.max(1, ...pts);
    const min = 0;

    const coords = pts.map((v, i) => {
      const x = pts.length === 1 ? w / 2 : pad + (i / (pts.length - 1)) * (w - pad * 2);
      const y = h - pad - ((v - min) / (max - min)) * (h - pad * 2);
      return [x.toFixed(1), y.toFixed(1)];
    });

    const lineD = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c[0]},${c[1]}`).join(' ');
    const areaD = `${lineD} L${coords[coords.length - 1][0]},${h} L${coords[0][0]},${h} Z`;
    const last = coords[coords.length - 1];

    container.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true">
        <path d="${areaD}" fill="${color}" fill-opacity="0.16"></path>
        <path d="${lineD}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></path>
        <circle cx="${last[0]}" cy="${last[1]}" r="2.8" fill="${color}"></circle>
      </svg>`;
  }

  function renderHostSwitcher() {
    const bar = $('#hostSwitcherBar');
    if (state.serverMode !== 'hub' || !state.hosts.length) {
      bar.classList.add('hidden');
      return;
    }
    bar.classList.remove('hidden');
    const currentId = state.selectedHostId || (state.snapshot && state.snapshot.meta.hostId);
    bar.innerHTML =
      `<span class="host-switcher-label">Monitored Hosts</span>` +
      state.hosts
        .map(
          (h) => `
          <button class="host-pill-btn ${h.hostId === currentId ? 'active' : ''}" type="button" data-select-host="${esc(h.hostId)}">
            <span class="host-dot ${h.online ? '' : 'offline'}"></span>
            ${hostChip(h.hostname)}
            <span class="pill pill-neutral">${h.listeningApps} ports · ${h.activeConnections} live · ${h.agentMemMb.toFixed(1)} MB</span>
            ${(h.jobs || []).map(jobPill).join('')}
          </button>`
        )
        .join('');
  }

  function renderAlertBanner() {
    const banner = $('#alertBanner');
    const countEl = $('#tabCountAlerts');
    countEl.textContent = state.unackedAlertCount;
    countEl.classList.toggle('has-alerts', state.unackedAlertCount > 0);

    const unacked = (state.alerts || []).filter((a) => !a.acknowledged);
    if (!unacked.length) {
      banner.classList.add('hidden');
      return;
    }
    const top = unacked[0];
    banner.className = `alert-banner ${top.severity === 'critical' ? 'critical' : ''}`;
    banner.innerHTML = `
      <div>
        <strong>${state.unackedAlertCount} Active Alert${state.unackedAlertCount > 1 ? 's' : ''}:</strong>
        ${esc(top.title)}
      </div>
      <div class="action-btn-group">
        <button class="btn btn-sm btn-secondary" type="button" data-jump="history">Review Alerts →</button>
        <button class="btn btn-sm btn-secondary" type="button" data-ack-alert="${top.id}">Acknowledge</button>
      </div>`;
  }

  function renderTopology(snapshot) {
    const host = $('#topologyCanvas');
    if (!host) return;
    const topo = snapshot.topology || { clients: [], services: [], agents: [], links: [], agentLinks: [] };

    const clients = topo.clients || [];
    const services = topo.services || [];
    const agents = topo.agents || [];

    const maxRows = Math.max(clients.length, services.length, agents.length, 1);
    const rowH = 56;
    const padY = 18;
    const svgH = Math.max(240, maxRows * rowH + padY * 2);
    const svgW = 1080;

    const colX = { client: 18, service: 390, agent: 785 };
    const nodeW = { client: 255, service: 280, agent: 275 };
    const nodeH = 44;

    const posMap = new Map();
    const layoutColumn = (items, x, width) => {
      const totalH = items.length * rowH;
      const startY = Math.max(padY, (svgH - totalH) / 2);
      return items.map((item, idx) => {
        const y = startY + idx * rowH + (rowH - nodeH) / 2;
        const rect = { x, y, w: width, h: nodeH, cy: y + nodeH / 2 };
        posMap.set(item.id, rect);
        return { item, rect };
      });
    };

    const clientNodes = layoutColumn(clients, colX.client, nodeW.client);
    const serviceNodes = layoutColumn(services, colX.service, nodeW.service);
    const agentNodes = layoutColumn(agents, colX.agent, nodeW.agent);

    const linksSvg = [];
    for (const ln of topo.links || []) {
      const a = posMap.get(ln.from);
      const b = posMap.get(ln.to);
      if (!a || !b) continue;
      const x1 = a.x + a.w, y1 = a.cy, x2 = b.x, y2 = b.cy, mx = (x1 + x2) / 2;
      const strokeW = Math.min(5, 1.5 + Math.log2(Math.max(1, ln.count)));
      const stroke = ln.active ? '#38bdf8' : '#475569';
      const opacity = ln.active ? '0.78' : '0.35';
      const dash = ln.active ? '' : 'stroke-dasharray="4 4"';
      linksSvg.push(`<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" fill="none" stroke="${stroke}" stroke-width="${strokeW}" stroke-opacity="${opacity}" ${dash} />`);
    }

    for (const ln of topo.agentLinks || []) {
      const a = posMap.get(ln.from);
      const b = posMap.get(ln.to);
      if (!a || !b) continue;
      const x1 = a.x + a.w, y1 = a.cy, x2 = b.x, y2 = b.cy, mx = (x1 + x2) / 2;
      const stroke = ln.kind === 'ssh' ? '#f59e0b' : '#a855f7';
      linksSvg.push(`<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" fill="none" stroke="${stroke}" stroke-width="2" stroke-opacity="0.72" />`);
    }

    const trunc = (s, n) => (s && s.length > n ? s.slice(0, n - 1) + '…' : s || '');

    const id = identityOf(snapshot);
    const clientByIp = new Map((snapshot.clients || []).map((c) => [c.ip, c]));
    const clientSvg = clientNodes
      .map(({ item, rect }) => {
        // Known machines are drawn in their own terminal colours, named [HOST].
        const full = clientByIp.get(item.ip) || item;
        const machine = clientMachine(full, id);
        const t = machine ? themeFor(machine) : null;
        const accent = t ? t.prompt : item.isTailscale ? '#60a5fa' : item.isLocal ? '#64748b' : '#f59e0b';
        const nodeFill = t ? `fill: ${t.bg}` : 'fill: var(--bg-card)';
        const tag = clientIsYou(full, machine, id);
        const shortTag = tag === 'hub relay' ? ' · hub' : tag ? ' · you' : clientSuffix(full, machine, id);
        const label = machine ? `[${hostKey(machine)}]${shortTag}` : lanDeviceName(full) || item.label;
        const sub = item.sshUser ? `${item.sshUser} · ${item.ip}` : `${item.sub} · ${item.ip}`;
        return `
          <g class="topo-node" data-drawer-type="client" data-drawer-id="${esc(item.ip)}">
            <rect class="node-bg" x="${rect.x}" y="${rect.y}" width="${rect.w}" height="${rect.h}" rx="8" style="${nodeFill}" stroke="${accent}" stroke-opacity="0.75" stroke-width="1.2"/>
            <rect x="${rect.x}" y="${rect.y}" width="4" height="${rect.h}" rx="2" fill="${accent}"/>
            <text x="${rect.x + 14}" y="${rect.y + 18}" fill="${t ? t.prompt : '#e6edf7'}" font-size="12.5" font-weight="700"${machine ? ' font-family="ui-monospace, Consolas, monospace"' : ''}>${esc(trunc(label, 27))}</text>
            <text x="${rect.x + 14}" y="${rect.y + 34}" fill="#93a4be" font-size="10.5" font-family="ui-monospace, Consolas, monospace">${esc(trunc(sub, 30))}</text>
            <rect x="${rect.x + rect.w - 38}" y="${rect.y + 12}" width="28" height="20" rx="10" fill="${accent}" fill-opacity="0.18"/>
            <text x="${rect.x + rect.w - 24}" y="${rect.y + 26}" text-anchor="middle" fill="#e6edf7" font-size="11" font-weight="700">${item.activeCount}</text>
          </g>`;
      })
      .join('');

    const serviceSvg = serviceNodes
      .map(({ item, rect }) => {
        const accent = CAT_COLORS[item.category] || CAT_COLORS.app;
        const sub = item.hint ? `${item.label} · ${item.hint}` : `${item.label} (PID ${item.pid})`;
        return `
          <g class="topo-node" data-drawer-type="service" data-drawer-id="${esc(item.id)}">
            <rect class="node-bg" x="${rect.x}" y="${rect.y}" width="${rect.w}" height="${rect.h}" rx="8" style="fill: var(--bg-card)" stroke="${accent}" stroke-opacity="0.6" stroke-width="1.2"/>
            <rect x="${rect.x}" y="${rect.y}" width="4" height="${rect.h}" rx="2" fill="${accent}"/>
            <text x="${rect.x + 14}" y="${rect.y + 18}" fill="#ffffff" font-size="12.5" font-weight="700" font-family="ui-monospace, Consolas, monospace">:${item.port} <tspan fill="#cbd5e1" font-family="Segoe UI, sans-serif" font-weight="600">${esc(trunc(item.label, 18))}</tspan></text>
            <text x="${rect.x + 14}" y="${rect.y + 34}" fill="#93a4be" font-size="10.5">${esc(trunc(sub, 33))}</text>
            <rect x="${rect.x + rect.w - 44}" y="${rect.y + 12}" width="34" height="20" rx="10" fill="${item.activeCount > 0 ? '#22c55e' : '#334155'}" fill-opacity="${item.activeCount > 0 ? '0.24' : '0.45'}"/>
            <text x="${rect.x + rect.w - 27}" y="${rect.y + 26}" text-anchor="middle" fill="${item.activeCount > 0 ? '#86efac' : '#94a3b8'}" font-size="11" font-weight="700">${item.activeCount}</text>
          </g>`;
      })
      .join('');

    const agentSvg = agentNodes
      .map(({ item, rect }) => {
        const accent = item.kind === 'llm-server' ? CAT_COLORS.ai : CAT_COLORS.agent;
        const sub = `${item.user || 'user'} · ${item.memMb} MB${item.viaSsh ? ' · via SSH' : ''}`;
        return `
          <g class="topo-node" data-drawer-type="agent" data-drawer-id="${item.pid}">
            <rect class="node-bg" x="${rect.x}" y="${rect.y}" width="${rect.w}" height="${rect.h}" rx="8" style="fill: var(--bg-card)" stroke="${accent}" stroke-opacity="0.6" stroke-width="1.2"/>
            <rect x="${rect.x}" y="${rect.y}" width="4" height="${rect.h}" rx="2" fill="${accent}"/>
            <text x="${rect.x + 14}" y="${rect.y + 18}" fill="#f8fafc" font-size="12.5" font-weight="700">${esc(trunc(item.label, 18))} <tspan fill="#f9a8d4" font-size="10.5" font-family="ui-monospace, Consolas, monospace">PID ${item.pid}</tspan></text>
            <text x="${rect.x + 14}" y="${rect.y + 34}" fill="#93a4be" font-size="10.5">${esc(trunc(item.hint || sub, 34))}</text>
          </g>`;
      })
      .join('');

    const emptyHints = [];
    if (clients.length === 0) emptyHints.push(`<text x="${colX.client + 125}" y="${svgH / 2}" text-anchor="middle" fill="#64748b" font-size="12">No active remote clients</text>`);
    if (services.length === 0) emptyHints.push(`<text x="${colX.service + 140}" y="${svgH / 2}" text-anchor="middle" fill="#64748b" font-size="12">No open app ports detected</text>`);
    if (agents.length === 0) emptyHints.push(`<text x="${colX.agent + 135}" y="${svgH / 2}" text-anchor="middle" fill="#64748b" font-size="12">No agy / claude / LLM processes</text>`);

    host.innerHTML = `<svg viewBox="0 0 ${svgW} ${svgH}" width="100%" height="${svgH}">${linksSvg.join('')}${clientSvg}${serviceSvg}${agentSvg}${emptyHints.join('')}</svg>`;
  }

  function renderHeaderAndKpis(snap) {
    const meta = snap.meta || {};
    const sum = snap.summary || {};

    if (state.serverMode === 'hub') {
      $('#modeBadge').textContent = `${hostKey((snap.viewer && snap.viewer.servedBy) || '')} Hub`.trim();
      $('#modeBadge').className = 'pill pill-ok';
    } else {
      $('#modeBadge').textContent = meta.hubConnected ? 'Drop-In UI · Hub Linked' : 'Drop-In Agent UI';
      $('#modeBadge').className = meta.hubConnected ? 'pill pill-ok' : 'pill pill-amber';
    }

    applyHostTheme(snap);
    $('#hostBadge').outerHTML = `<span id="hostBadge">${hostChip(meta.hostname || 'UNKNOWN')}</span>`;
    $('#tailscaleBadge').textContent = meta.tailscaleIp ? `Tailscale ${meta.tailscaleIp}` : 'Localhost Mode';
    $('#tailscaleBadge').title = hostTooltip(meta.hostname);
    $('#collectorBadge').textContent = `${meta.collectorSource === 'win32+etw' ? 'Win32 + ETW' : 'Win32'} · ${(meta.selfMemMb || 0).toFixed(1)} MB · 0 VRAM`;

    $('#metaSubtitle').textContent =
      `Host RAM ${meta.usedMemGb || 0}/${meta.totalMemGb || 0} GB · ${meta.cpuCount || '?'} vCPU · Uptime ${formatUptime(meta.uptimeSec)} · Scan ${meta.collectDurationMs || 0}ms · Updated ${formatTime(meta.ts)}`;

    $('#kpiListening').textContent = sum.listeningApps ?? 0;
    $('#kpiSystemNote').textContent = `+${sum.listeningSystem ?? 0} system`;
    $('#kpiActiveConns').textContent = sum.activeConnections ?? 0;
    $('#kpiClients').textContent = sum.uniqueClients ?? 0;
    $('#kpiRemoteNote').textContent = `${sum.uniqueRemoteClients ?? 0} remote`;
    $('#kpiAgents').textContent = sum.activeAgentsCount ?? 0;
    $('#kpiSshNote').textContent = `${sum.sshSessionsCount ?? 0} SSH`;

    $('#tabCountPorts').textContent = sum.listeningApps ?? 0;
    $('#tabCountClients').textContent = (snap.clients || []).length;
    $('#tabCountSsh').textContent = (snap.sshSessions || []).length + (snap.agents || []).length;

    const hist = snap.history || [];
    renderSparkline($('#sparkListening'), hist.map((h) => h.listeningApps), '#38bdf8');
    renderSparkline($('#sparkConns'), hist.map((h) => h.activeConnections), '#22c55e');
    renderSparkline($('#sparkClients'), hist.map((h) => h.uniqueClients), '#60a5fa');
    renderSparkline($('#sparkAgents'), hist.map((h) => h.activeAgentsCount), '#ec4899');
  }

  // The line that says what happened: the first line, or the first item under it when the
  // first line is a heading ending in ':' (same rule as the agent's cause_line).
  function causeLine(msg) {
    const lines = (msg || '').split('\n').map((l) => l.trim()).filter(Boolean);
    if (!lines.length) return '';
    if (lines[0].endsWith(':') && lines[1]) return lines[1].replace(/^[-* ]+/, '');
    return lines[0];
  }

  // Status of one watched job, in words plus a symbol (readable without telling colours apart).
  function jobState(j) {
    const ago = (ts) => (ts ? formatAgo(ts) : '');
    switch (j.state) {
      case 'ok':
        return { cls: 'pill-ok', short: '✓', word: 'OK', detail: `last run ${formatWhen(j.lastEventTs)} (${ago(j.lastEventTs)})` };
      case 'warn':
        return { cls: 'pill-amber', short: '⚠', word: 'problems', detail: `last run ${formatWhen(j.lastEventTs)}` };
      case 'error':
        return { cls: 'pill-danger', short: '✗', word: 'failed', detail: `last run ${formatWhen(j.lastEventTs)}` };
      case 'overdue': {
        const since = j.lastOkTs ? `no success since ${formatWhen(j.lastOkTs)}` : 'no successful run seen yet';
        return { cls: 'pill-danger', short: '✗', word: 'overdue', detail: since };
      }
      default:
        return { cls: 'pill-neutral', short: '…', word: 'waiting', detail: 'no run seen yet' };
    }
  }

  // Compact label for a host button: "agent-state-snapshot ✓ 3:00 AM" / "... ✗ overdue".
  function jobPill(j) {
    const st = jobState(j);
    const when = j.state === 'ok' && j.lastEventTs ? ` ${new Date(j.lastEventTs).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}` : ` ${st.word}`;
    const firstLine = causeLine(j.message);
    const tip = `${j.name}: ${st.word}, ${st.detail}${firstLine ? `\n${firstLine}` : ''}`;
    return `<span class="pill ${st.cls}" title="${esc(tip)}">${esc(j.name)} ${st.short}${esc(when)}</span>`;
  }

  function renderJobsList(snap) {
    const jobs = snap.jobs || [];
    $('#overviewJobsPanel').classList.toggle('hidden', !jobs.length);
    if (!jobs.length) return;
    $('#overviewJobsList').innerHTML = jobs
      .map((j) => {
        const st = jobState(j);
        const cause = j.state === 'ok' ? '' : causeLine(j.message);
        const due = j.nextDueTs ? `next run due by ${formatWhen(j.nextDueTs)}` : '';
        const streak = j.okStreak > 1 ? ` · ${j.okStreak} OK in a row` : '';
        return `
          <div class="compact-row" data-jump="history" title="${esc(j.message || '')}">
            <div class="compact-left">
              <span class="port-badge cat-job">job</span>
              <div class="truncate">
                <strong>${esc(j.name)}</strong> <span class="svc-hint">${esc(st.detail)}${esc(streak)}</span>
                <div class="svc-hint truncate">${cause ? `<span class="job-cause">${esc(cause)}</span>` : esc(due)}</div>
              </div>
            </div>
            <span class="pill ${st.cls}">${st.short} ${esc(st.word)}</span>
          </div>`;
      })
      .join('');
  }

  function renderOverviewLists(snap) {
    renderJobsList(snap);
    const appPorts = (snap.services || []).filter((s) => s.category !== 'system').slice(0, 8);
    const portsHost = $('#overviewPortsList');
    portsHost.innerHTML = appPorts.length
      ? appPorts
          .map(
            (s) => `
          <div class="compact-row" data-drawer-type="service" data-drawer-id="${esc(s.id)}">
            <div class="compact-left">
              <span class="port-badge cat-${esc(s.category)}">:${s.port}</span>
              <div class="truncate">
                <strong>${esc(s.processName)}</strong>
                <div class="svc-hint truncate">${esc(s.hint || `PID ${s.pid} · ${s.binds.join(', ')}`)}</div>
              </div>
            </div>
            <div class="action-btn-group">
              ${s.activeCount > 0 ? `<span class="pill pill-ok">${s.activeCount} live</span>` : '<span class="pill pill-neutral">idle</span>'}
            </div>
          </div>`
          )
          .join('')
      : '<div class="empty-state">No non-system listening ports found right now.</div>';

    const agentsHost = $('#overviewAgentsList');
    const items = [];
    for (const a of (snap.agents || []).slice(0, 6)) {
      items.push(`
        <div class="compact-row" data-drawer-type="agent" data-drawer-id="${a.pid}">
          <div class="compact-left">
            <span class="port-badge ${a.kind === 'llm-server' ? 'cat-ai' : 'cat-agent'}">${esc(a.badge)}</span>
            <div class="truncate">
              <strong>${esc(a.name)}</strong> <span class="svc-hint">PID ${a.pid}</span>
              <div class="svc-hint truncate">${esc(a.hint || a.user || 'running')}</div>
            </div>
          </div>
          <span class="pill ${a.viaSsh ? 'pill-amber' : 'pill-neutral'}">${a.viaSsh ? 'via SSH' : `${a.memMb} MB`}</span>
        </div>`);
    }
    for (const sh of (snap.sshSessions || []).slice(0, 4)) {
      items.push(`
        <div class="compact-row" data-jump="ssh">
          <div class="compact-left">
            <span class="port-badge cat-ssh">SSH</span>
            <div class="truncate">
              <strong>${esc(sh.user)}</strong>
              <div class="svc-hint truncate">${esc(sh.remoteDisplay || sh.remoteIp || 'Active session')}</div>
            </div>
          </div>
          <span class="pill pill-amber">${sh.agentCount} agent(s)</span>
        </div>`);
    }
    agentsHost.innerHTML = items.length ? items.join('') : '<div class="empty-state">No active SSH sessions or agy / claude / LLM processes detected.</div>';
  }

  function renderActionButtons(pid, processName, isProtected, isSelf) {
    if (isProtected || isSelf) {
      return `<span class="protected-tag">🔒 ${isSelf ? 'PortWatch (Self)' : 'Protected System'}</span>`;
    }
    return `
      <div class="action-btn-group">
        <button class="btn btn-sm btn-warn-outline" type="button" data-action="stop" data-pid="${pid}" data-name="${esc(processName)}">Stop…</button>
        <button class="btn btn-sm btn-danger-outline" type="button" data-action="kill-tree" data-pid="${pid}" data-name="${esc(processName)}">Kill Tree…</button>
      </div>`;
  }

  function renderPortsTab(snap) {
    const container = $('#portsContainer');
    const q = state.filters.search.trim().toLowerCase();

    const filtered = (snap.services || []).filter((s) => {
      if (state.filters.hideSystem && s.category === 'system') return false;
      if (state.filters.category !== 'all' && s.category !== state.filters.category) return false;
      if (state.filters.activeOnly && s.activeCount === 0) return false;
      if (q) {
        const hay = [
          String(s.port),
          s.processName,
          s.hint,
          s.cmd,
          s.user,
          String(s.pid),
          ...(s.clients || []).map((c) => `${c.ip} ${c.displayName} ${c.sshUser || ''}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      container.innerHTML = '<div class="empty-state">No ports match your current filters.</div>';
      return;
    }

    container.innerHTML = filtered
      .map((s) => {
        const clientsHtml =
          s.clients && s.clients.length
            ? `<div class="client-pills">
                ${s.clients
                  .slice(0, 6)
                  .map(
                    (c) => `
                    <span class="client-pill ${c.isLocal ? 'local' : ''}" data-drawer-type="client" data-drawer-id="${esc(c.ip)}" style="cursor:pointer">
                      ${esc(clientText(c, identityOf(state.snapshot)))} <strong>×${c.activeCount || c.totalCount}</strong>
                    </span>`
                  )
                  .join('')}
                ${s.clients.length > 6 ? `<span class="pill pill-neutral">+${s.clients.length - 6} more</span>` : ''}
              </div>`
            : '<div class="svc-hint">No active client connections</div>';

        return `
          <article class="svc-card cat-${esc(s.category)}">
            <div class="svc-card-top">
              <div>
                <div class="svc-title">
                  <span class="port-badge cat-${esc(s.category)}">${esc(s.proto)} :${s.port}</span>
                  <span>${esc(s.processName)}</span>
                </div>
                ${s.hint ? `<div class="svc-hint">${esc(s.hint)}</div>` : ''}
              </div>
              <span class="pill ${s.activeCount > 0 ? 'pill-ok' : 'pill-neutral'}">${s.activeCount} active</span>
            </div>
            <div class="svc-meta-row">
              <span>PID <code>${s.pid}</code></span>
              ${s.user ? `<span>User <strong>${esc(s.user)}</strong></span>` : ''}
              <span>RAM ${s.memMb} MB</span>
              ${s.uptimeSec != null ? `<span>Up ${formatUptime(s.uptimeSec)}</span>` : ''}
            </div>
            <div>${scopeBadges(s.scopes)}</div>
            ${s.cmd ? `<div class="svc-cmd" title="${esc(s.cmd)}">${esc(s.cmd)}</div>` : ''}
            ${clientsHtml}
            <div class="svc-card-actions">
              <button class="link-btn" type="button" data-drawer-type="service" data-drawer-id="${esc(s.id)}">Inspect details</button>
              ${renderActionButtons(s.pid, s.processName, s.protected, s.isSelf)}
            </div>
          </article>`;
      })
      .join('');
  }

  function renderClientsTab(snap) {
    const container = $('#clientsContainer');
    const clients = (snap.clients || []).filter((c) => !(state.filters.hideLocalClients && c.isLocal));
    if (!clients.length) {
      container.innerHTML = '<div class="empty-state">No connected clients detected right now.</div>';
      return;
    }

    const id = identityOf(snap);
    container.innerHTML = clients
      .map((c) => {
        const peer = c.tailscalePeer;
        // Name each client as the machine it is, in that machine's colours. "Localhost" means
        // the data source, which is not the viewer's machine when viewing remotely.
        const machine = clientMachine(c, id);
        const devName = lanDeviceName(c);
        const nameHtml = machine
          ? `${hostChip(machine)}${clientSuffix(c, machine, id) ? ` <span class="svc-hint">${clientSuffix(c, machine, id).trim()}</span>` : ''}`
          : devName
          ? `${esc(devName)} <span class="svc-hint" title="Name the device gave for itself on the network">(device name)</span>`
          : esc(c.displayName);
        const mac = c.lanDevice && c.lanDevice.mac;
        const youText = clientIsYou(c, machine, id);
        const youTag = youText ? ` <span class="you-tag">${youText}</span>` : '';
        const badge = c.isTailscale
          ? `<span class="pill pill-tailscale">Tailscale${peer && peer.os ? ` · ${esc(peer.os)}` : ''}</span>`
          : c.isLocal
          ? '<span class="pill pill-neutral">Localhost</span>'
          : c.lanDevice && c.lanDevice.mac
          ? '<span class="pill pill-amber">LAN</span>'
          : '<span class="pill pill-amber">LAN / External</span>';

        const portsHtml = (c.ports || [])
          .map(
            (p) => `
            <span class="port-badge cat-${esc(p.category)}" data-drawer-type="service" data-drawer-id="${esc(p.serviceId)}" style="cursor:pointer">
              :${p.port} ${esc(portProcessLabel(p))} (×${p.activeCount || p.totalCount})
            </span>`
          )
          .join(' ');

        return `
          <article class="svc-card ${c.isTailscale ? 'cat-web' : c.isLocal ? 'cat-system' : 'cat-ssh'}">
            <div class="svc-card-top">
              <div>
                <div class="svc-title">${nameHtml}${youTag}</div>
                <div class="svc-hint"><code>${esc(c.ip)}</code>${mac ? ` · MAC <code>${esc(mac)}</code>` : ''}${peer && peer.userLogin ? ` · ${esc(peer.userLogin)}` : ''}</div>
              </div>
              <span class="pill ${c.activeCount > 0 ? 'pill-ok' : 'pill-neutral'}">${c.activeCount} live / ${c.totalCount} total</span>
            </div>
            <div class="svc-meta-row">
              ${badge}
              ${c.sshUser ? `<span class="pill pill-amber">SSH: ${esc(c.sshUser)}</span>` : ''}
            </div>
            <div class="client-pills">${portsHtml}</div>
            <div class="svc-card-actions">
              <button class="link-btn" type="button" data-drawer-type="client" data-drawer-id="${esc(c.ip)}">View connection details</button>
              <span class="svc-hint">${Object.entries(c.states || {}).map(([k, v]) => `${k}:${v}`).join(' · ')}</span>
            </div>
          </article>`;
      })
      .join('');
  }

  function renderProcessTreeNode(node) {
    if (!node) return '';
    const kids = (node.children || []).map(renderProcessTreeNode).join('');
    return `
      <li>
        <div class="proc-node-row ${node.isAgent ? 'is-agent' : ''}">
          <div class="truncate">
            ${node.isAgent ? `<span class="port-badge cat-agent">${esc(node.agentBadge)}</span> ` : ''}
            <strong>${esc(node.name)}</strong>
            <span class="svc-hint">PID ${node.pid}${node.memMb ? ` · ${node.memMb} MB` : ''}${node.user ? ` · ${esc(node.user)}` : ''}</span>
            ${node.hint ? `<div class="svc-hint truncate">${esc(node.hint)}</div>` : ''}
          </div>
          <div>${renderActionButtons(node.pid, node.name, node.protected, false)}</div>
        </div>
        ${kids ? `<ul>${kids}</ul>` : ''}
      </li>`;
  }

  function renderSshTab(snap) {
    const agentsHost = $('#agentsContainer');
    const agents = snap.agents || [];
    agentsHost.innerHTML = agents.length
      ? agents
          .map(
            (a) => `
          <article class="svc-card ${a.kind === 'llm-server' ? 'cat-ai' : 'cat-agent'}">
            <div class="svc-card-top">
              <div>
                <div class="svc-title">
                  <span class="port-badge ${a.kind === 'llm-server' ? 'cat-ai' : 'cat-agent'}">${esc(a.badge.toUpperCase())}</span>
                  <span>${esc(a.name)}</span>
                </div>
                ${a.hint ? `<div class="svc-hint">${esc(a.hint)}</div>` : ''}
              </div>
              <span class="pill ${a.viaSsh ? 'pill-amber' : 'pill-neutral'}">${a.viaSsh ? 'Remote SSH' : 'Local'}</span>
            </div>
            <div class="svc-meta-row">
              <span>PID <code>${a.pid}</code></span>
              ${a.user ? `<span>User <strong>${esc(a.user)}</strong></span>` : ''}
              <span>RAM ${a.memMb} MB</span>
              ${a.uptimeSec != null ? `<span>Up ${formatUptime(a.uptimeSec)}</span>` : ''}
              ${a.ports.length ? `<span>Ports ${a.ports.map((p) => `<code>:${p}</code>`).join(' ')}</span>` : ''}
            </div>
            ${a.cmd ? `<div class="svc-cmd" title="${esc(a.cmd)}">${esc(a.cmd)}</div>` : ''}
            <div class="svc-card-actions">
              <button class="link-btn" type="button" data-drawer-type="agent" data-drawer-id="${a.pid}">Inspect</button>
              ${renderActionButtons(a.pid, a.name, a.protected, false)}
            </div>
          </article>`
          )
          .join('')
      : '<div class="empty-state">No <code>agy.exe</code>, <code>claude.exe</code>, or <code>llama.exe</code> processes running right now.</div>';

    const sshHost = $('#sshSessionsContainer');
    const sessions = snap.sshSessions || [];
    sshHost.innerHTML = sessions.length
      ? sessions
          .map(
            (s) => `
          <div class="ssh-session-card">
            <div class="ssh-session-head">
              <div>
                <strong>${esc(s.user)}</strong>
                <span class="svc-hint">from ${esc(s.remoteDisplay || s.remoteIp || 'remote client')}</span>
              </div>
              <div class="action-btn-group">
                ${s.remoteIp ? `<span class="pill pill-tailscale">${nameForIp(s.remoteIp) ? `${esc(nameForIp(s.remoteIp))} · ` : ''}${esc(s.remoteIp)}</span>` : ''}
                ${s.uptimeSec != null ? `<span class="pill pill-neutral">Up ${formatUptime(s.uptimeSec)}</span>` : ''}
              </div>
            </div>
            ${s.tree ? `<ul class="proc-tree">${renderProcessTreeNode(s.tree)}</ul>` : '<div class="svc-hint">Process tree requires running PortWatch as Administrator / SYSTEM.</div>'}
          </div>`
          )
          .join('')
      : '<div class="empty-state">No active SSH sessions detected.</div>';

    const loginsHost = $('#recentSshLoginsList');
    const logins = snap.recentSshLogins || [];
    loginsHost.innerHTML = logins.length
      ? `<table class="data-table">
          <thead><tr><th>Time</th><th>User</th><th>Client IP</th><th>Method</th><th>Key</th></tr></thead>
          <tbody>
            ${logins
              .slice(0, 12)
              .map(
                (l) => `<tr><td>${l.tsMs ? whenHtml(l.tsMs) : esc(l.time || '—')}</td><td><strong>${esc(l.user)}</strong></td><td>${ipHtml(l.ip)}</td><td>${esc(l.method)}</td><td>${sshKeyCell(l)}</td></tr>`
              )
              .join('')}
          </tbody>
        </table>`
      : '<div class="svc-hint">No recent OpenSSH/Operational events available.</div>';
  }

  // Key column: the [ssh_keys] label (red with the reason when used unexpectedly), else a
  // shortened fingerprint, else a dash for password logins.
  function sshKeyCell(l) {
    if (l.keyLabel) {
      return l.unexpected
        ? `<span class="pill pill-danger" title="${esc(`Unexpected: ${l.unexpected}`)}">${esc(l.keyLabel)} ⚠</span>`
        : `<span class="pill pill-ok" title="${esc(l.fingerprint || '')}">${esc(l.keyLabel)}</span>`;
    }
    if (l.fingerprint) {
      const short = l.fingerprint.length > 18 ? `${l.fingerprint.slice(0, 18)}…` : l.fingerprint;
      return `<span class="pill pill-neutral" title="${esc(`${l.keyType || ''} ${l.fingerprint}`.trim())}">${esc(short)}</span>`;
    }
    return '—';
  }

  function renderHistoryAndAlertsTab() {
    const alertsHost = $('#alertsContainer');
    const alerts = state.alerts || [];
    if (!alerts.length) {
      alertsHost.innerHTML = '<div class="empty-state">No alerts triggered. Baseline port &amp; watched-process monitors are healthy.</div>';
    } else {
      alertsHost.innerHTML = alerts
        .map(
          (a) => `
          <div class="alert-card ${a.severity === 'critical' ? 'critical' : ''} ${a.acknowledged ? 'acked' : ''}">
            <div>
              <div>
                <span class="pill ${a.severity === 'critical' ? 'pill-danger' : 'pill-amber'}">${esc(a.severity.toUpperCase())}</span>
                <strong>${annotateIps(a.title)}</strong>
                <span class="svc-hint">· ${whenHtml(a.ts)} · ${esc(formatAgo(a.ts))}</span>
              </div>
              <div class="svc-hint">${annotateIps(a.detail)}</div>
            </div>
            <div class="action-btn-group">
              ${
                a.ruleId === 'unexpected_wildcard_bind' && a.port
                  ? `<button class="btn btn-sm btn-secondary" type="button" data-trust-host="${esc(a.hostId)}" data-trust-port="${a.port}" data-trust-proc="${esc(a.processName || '')}">Trust :${a.port}</button>`
                  : ''
              }
              ${!a.acknowledged ? `<button class="btn btn-sm btn-secondary" type="button" data-ack-alert="${a.id}">Acknowledge</button>` : '<span class="pill pill-neutral">Acked</span>'}
            </div>
          </div>`
        )
        .join('');
    }

    const evHost = $('#historyContainer');
    const events = state.events || [];
    if (!events.length) {
      evHost.innerHTML = '<div class="empty-state">No delta transitions recorded yet (only changes like port open/close, peer connect, or agent run are logged).</div>';
    } else {
      evHost.innerHTML = `
        <table class="data-table">
          <thead><tr><th>Time</th><th>Host</th><th>Event</th><th>Port / PID</th><th>Summary</th></tr></thead>
          <tbody>
            ${events
              .map(
                (e) => `
                <tr>
                  <td class="nowrap">${whenHtml(e.ts)}</td>
                  <td><strong>${esc(e.hostId)}</strong></td>
                  <td><span class="pill ${e.severity === 'critical' ? 'pill-danger' : e.severity === 'warn' ? 'pill-amber' : 'pill-neutral'}">${esc(e.eventType)}</span></td>
                  <td>${e.port ? `<code>:${e.port}</code> ` : ''}${e.pid ? `<span class="svc-hint">PID ${e.pid}</span>` : ''}</td>
                  <td>${annotateIps(e.summary)}</td>
                </tr>`
              )
              .join('')}
          </tbody>
        </table>`;
    }
  }

  function renderAuditTab() {
    const entries = state.auditEntries || [];
    $('#tabCountAudit').textContent = entries.length;
    const host = $('#auditContainer');
    if (!entries.length) {
      host.innerHTML = '<div class="empty-state">No management actions recorded yet.</div>';
      return;
    }
    host.innerHTML = `
      <table class="data-table">
        <thead>
          <tr><th>Time</th><th>Host</th><th>Type</th><th>Viewer IP</th><th>Action</th><th>Target</th><th>Result / Detail</th></tr>
        </thead>
        <tbody>
          ${entries
            .map(
              (e) => `
              <tr>
                <td class="nowrap">${whenHtml(e.ts)}</td>
                <td><strong>${esc(e.hostId || 'local')}</strong></td>
                <td><span class="pill ${e.ok === false || e.eventType === 'access-denied' ? 'pill-danger' : e.eventType === 'action-executed' ? 'pill-ok' : 'pill-neutral'}">${esc(e.eventType)}</span></td>
                <td>${e.clientIp ? ipHtml(e.clientIp) : '—'}</td>
                <td>${esc(e.action || '—')}</td>
                <td>${e.processName ? `${esc(e.processName)}${e.pid ? ` (PID ${e.pid})` : ''}` : '—'}</td>
                <td>${e.detail ? annotateIps(e.detail) : '—'}</td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>`;
  }

  function openDrawer(type, id) {
    state.drawerTarget = { type, id };
    renderDrawer();
    $('#detailDrawer').classList.remove('hidden');
    $('#drawerScrim').classList.remove('hidden');
  }

  function closeDrawer() {
    state.drawerTarget = null;
    $('#detailDrawer').classList.add('hidden');
    $('#drawerScrim').classList.add('hidden');
  }

  // Copies text; falls back to a hidden textarea because navigator.clipboard needs HTTPS or
  // localhost, and the dashboard is usually opened over plain HTTP on the tailnet.
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        if (!ok) throw new Error('copy refused');
      }
      showToast('Copied to clipboard', 'ok');
    } catch {
      showToast('Copy failed: select the text and press Ctrl+C', 'err');
    }
  }

  const copyBtn = (text, label = 'Copy') =>
    `<button class="btn btn-sm btn-secondary" type="button" data-copy="${esc(text)}">${esc(label)}</button>`;

  const EVENT_IDS = [
    ['1001', 'Service started or stopped, token meter state'],
    ['2001', 'Listening port opened or closed'],
    ['3001', 'Stop / kill confirmation requested'],
    ['3002', 'Process stopped or killed'],
    ['3003', 'Action blocked'],
    ['3004', 'Connection closed'],
    ['3005', 'Request rejected by a guard'],
    ['4001', 'Alert raised'],
  ];

  // Event Log sources of the scheduled jobs this machine watches, with a ready-made command.
  function jobSourcesHtml(snap, host) {
    const jobs = snap.jobs || [];
    if (!jobs.length) return '';
    return `
      <div>
        <h4>Watched scheduled jobs</h4>
        <p class="svc-hint">These jobs write their own results to the Application log; PortWatch reads them. Run on ${esc(host)}:</p>
        ${jobs
          .map((j) => {
            // The provider comes from the agent; build a command only from a name the agent's
            // own config validation would accept, so a copied command can't carry anything else.
            const safe = /^[A-Za-z0-9._ -]{1,128}$/.test(j.provider || '');
            const cmd = safe
              ? `Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='${j.provider}' } -MaxEvents 10 | Format-Table TimeCreated, Id, LevelDisplayName, Message -Wrap`
              : '';
            return `<div class="svc-hint"><strong>${esc(j.name)}</strong>, source <code>${esc(j.provider)}</code>${j.watchMode === 'polling' ? ' (checked every 10 min: live subscription unavailable)' : ''}</div>
              ${cmd ? `<div class="log-path"><code class="wrap">${esc(cmd)}</code>${copyBtn(cmd)}</div>` : ''}`;
          })
          .join('')}
      </div>`;
  }

  function renderLogsDrawer(snap) {
    const host = hostKey(snap.meta.hostname) || 'this machine';
    const info = snap.meta.logInfo;
    const remote = identityOf(snap).remote;
    const ps = "Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='PortWatch' } -MaxEvents 50 | Format-Table TimeCreated, Id, Message -Wrap";
    $('#drawerEyebrow').textContent = 'WHERE PORTWATCH KEEPS ITS RECORDS';
    $('#drawerTitle').textContent = `Logs on [${host}]`;
    const files = info
      ? [{ label: 'PortWatch folder', path: info.dataDir }].concat(info.files || [])
          .map((f) => `<div class="log-path"><div><div class="svc-hint">${esc(f.label)}</div><code>${esc(f.path)}</code></div>${copyBtn(f.path, 'Copy path')}</div>`)
          .join('')
      : '<div class="svc-hint">This host runs an older PortWatch that does not report its paths. The default folder is <code>C:\\ProgramData\\PortWatch</code>.</div>';
    $('#drawerBody').innerHTML = `
      <p class="logs-intro">PortWatch does not write text log files. Its events go to the <strong>Windows Event Log</strong>, and its history, alerts and settings live in the files below.${remote ? ` These are on <strong>${esc(host)}</strong>, not the machine you're browsing from.` : ''}</p>
      <div>
        <h4>Open the folder</h4>
        <ol class="logs-steps">
          <li>Click <strong>Copy path</strong> next to the folder below.</li>
          <li>Press <kbd>Win</kbd>+<kbd>R</kbd> on ${esc(host)}, paste with <kbd>Ctrl</kbd>+<kbd>V</kbd>, and press <kbd>Enter</kbd>. File Explorer opens the folder.</li>
        </ol>
        <p class="svc-hint">A web page can't open folders on your computer by itself, so copying the path is the quickest route.</p>
      </div>
      <div class="log-paths">${files}</div>
      <div>
        <h4>See the event log</h4>
        <ol class="logs-steps">
          <li>Press <kbd>Win</kbd>+<kbd>R</kbd>, type <code>eventvwr.msc</code>, press <kbd>Enter</kbd>. ${copyBtn('eventvwr.msc')}</li>
          <li>Open <strong>Windows Logs → Application</strong>.</li>
          <li>Click <strong>Filter Current Log…</strong> on the right, choose <strong>${esc((info && info.eventSource) || 'PortWatch')}</strong> under Event sources, and click OK.</li>
        </ol>
        <p class="svc-hint">Or run this in PowerShell on ${esc(host)} to list the latest 50 entries:</p>
        <div class="log-path"><code class="wrap">${esc(ps)}</code>${copyBtn(ps)}</div>
      </div>
      <div>
        <h4>Event IDs</h4>
        <table class="data-table"><tbody>${EVENT_IDS.map(([id, what]) => `<tr><td><code>${id}</code></td><td>${esc(what)}</td></tr>`).join('')}</tbody></table>
      </div>${jobSourcesHtml(snap, host)}`;
  }

  // Live TCP connections with a per-connection Close button (drops one connection, the
  // owning process keeps running). Windows can only do this for IPv4.
  function renderConnTable(conns, snap, selfPid) {
    const live = (conns || []).filter((k) => k.state === 'ESTABLISHED');
    if (!live.length) return '';
    const id = identityOf(snap);
    const shown = live.slice(0, 60);
    const rows = shown
      .map((k) => {
        const ipv6 = k.localIp.includes(':') || k.remoteIp.includes(':');
        const own = k.pid === selfPid;
        const why = own ? 'PortWatch\'s own connection' : ipv6 ? 'Windows can only close IPv4 connections individually' : '';
        const age = k.sinceMs ? formatUptime(Math.max(0, Math.round((Date.now() - k.sinceMs) / 1000))) : '—';
        return `<tr>
          <td><strong>${esc(clientText(k.client, id))}</strong></td>
          <td><code>${esc(k.remoteIp)}:${k.remotePort}</code>${nameForIp(k.remoteIp) ? `<br><span class="svc-hint">${esc(nameForIp(k.remoteIp))}</span>` : ''}</td>
          <td><code>:${k.localPort}</code></td>
          <td>${age}</td>
          <td><button class="btn btn-sm btn-warn-outline" type="button" data-close-conn="1"
                data-pid="${k.pid}" data-lip="${esc(k.localIp)}" data-lport="${k.localPort}"
                data-rip="${esc(k.remoteIp)}" data-rport="${k.remotePort}"
                ${why ? `disabled title="${esc(why)}"` : 'title="Drop this one connection; the process keeps running"'}>Close…</button></td>
        </tr>`;
      })
      .join('');
    const more = live.length > shown.length ? `<div class="svc-hint">${live.length - shown.length} more not shown.</div>` : '';
    return `<div>
        <h4>Live Connections (${live.length})</h4>
        <table class="data-table"><thead><tr><th>Client</th><th>Remote</th><th>Local</th><th>Age</th><th></th></tr></thead>
        <tbody>${rows}</tbody></table>${more}
      </div>`;
  }

  function selfPidOf(snap) {
    const me = (snap.services || []).find((x) => x.isSelf);
    return me ? me.pid : -1;
  }

  function renderDrawer() {
    if (!state.drawerTarget || !state.snapshot) return;
    const { type, id } = state.drawerTarget;
    const snap = state.snapshot;

    if (type === 'logs') {
      // Static content: re-rendering on every poll would reset scroll and selection.
      if ($('#drawerBody').dataset.logsFor !== snap.meta.hostId) {
        renderLogsDrawer(snap);
        $('#drawerBody').dataset.logsFor = snap.meta.hostId;
      }
      return;
    }
    delete $('#drawerBody').dataset.logsFor;

    if (type === 'service') {
      const s = (snap.services || []).find((x) => x.id === id);
      if (!s) {
        $('#drawerTitle').textContent = 'Service exited';
        $('#drawerBody').innerHTML = '<div class="empty-state">This service is no longer listening.</div>';
        return;
      }
      $('#drawerEyebrow').textContent = `${s.proto} LISTENING PORT`;
      $('#drawerTitle').textContent = `:${s.port} — ${s.processName}`;
      $('#drawerBody').innerHTML = `
        <dl class="kv-grid">
          <dt>Host</dt><dd><strong>${esc(snap.meta.hostname)}</strong></dd>
          <dt>PID / Parent</dt><dd><code>${s.pid}</code> (PPID <code>${s.ppid}</code>)</dd>
          <dt>Category</dt><dd>${esc(s.category.toUpperCase())}${s.hint ? ` · ${esc(s.hint)}` : ''}</dd>
          <dt>Owner</dt><dd>${esc(s.user || '—')}</dd>
          <dt>Memory</dt><dd>${s.memMb} MB</dd>
          <dt>Uptime</dt><dd>${formatUptime(s.uptimeSec)}</dd>
          <dt>Bindings</dt><dd><code>${esc(s.binds.join(', '))}</code></dd>
          <dt>Executable</dt><dd><code>${esc(s.exePath || '—')}</code></dd>
          <dt>Command</dt><dd><code>${esc(s.cmd || '—')}</code></dd>
        </dl>
        <div>
          <h4>Connected Clients (${s.clients.length})</h4>
          ${
            s.clients.length
              ? `<table class="data-table"><thead><tr><th>Client</th><th>IP</th><th>Live</th><th>States</th></tr></thead><tbody>
                  ${s.clients
                    .map(
                      (c) => `<tr>
                        <td><strong>${esc(clientText(c, identityOf(snap)))}</strong>${c.sshUser ? `<br><span class="svc-hint">SSH: ${esc(c.sshUser)}</span>` : ''}</td>
                        <td>${ipHtml(c.ip, true)}</td>
                        <td>${c.activeCount}</td>
                        <td>${Object.entries(c.states || {}).map(([k, v]) => `${k}:${v}`).join(' ')}</td>
                      </tr>`
                    )
                    .join('')}
                </tbody></table>`
              : '<div class="svc-hint">No active or recent connections.</div>'
          }
        </div>
        ${renderConnTable(s.connections, snap, selfPidOf(snap))}
        <div class="svc-card-actions">
          <span class="svc-hint">Double-verified control</span>
          ${renderActionButtons(s.pid, s.processName, s.protected, s.isSelf)}
        </div>`;
    } else if (type === 'client') {
      const c = (snap.clients || []).find((x) => x.ip === id);
      if (!c) {
        $('#drawerTitle').textContent = 'Client disconnected';
        $('#drawerBody').innerHTML = '<div class="empty-state">No active sockets from this IP.</div>';
        return;
      }
      const peer = c.tailscalePeer;
      $('#drawerEyebrow').textContent = c.isTailscale ? 'TAILSCALE PEER' : c.isLocal ? 'LOCALHOST CLIENT' : 'REMOTE CLIENT';
      $('#drawerTitle').textContent = clientText(c, identityOf(snap));
      $('#drawerBody').innerHTML = `
        <dl class="kv-grid">
          <dt>IP Address</dt><dd>${ipHtml(c.ip, true)}</dd>
          ${lanDeviceName(c) ? `<dt>Device name</dt><dd><code>${esc(lanDeviceName(c))}</code>${copyIcon(lanDeviceName(c))} <span class="svc-hint">(reported by the device)</span></dd>` : ''}
          ${c.lanDevice && c.lanDevice.mac ? `<dt>MAC address</dt><dd><code>${esc(c.lanDevice.mac)}</code>${copyIcon(c.lanDevice.mac)}</dd>` : ''}
          ${c.isLan && !c.lanDevice ? '<dt>Device</dt><dd class="svc-hint">No name or MAC found yet (lookups repeat every few minutes)</dd>' : ''}
          ${peer ? `<dt>Tailscale DNS</dt><dd><code>${esc(peer.dnsName || '—')}</code>${peer.dnsName ? copyIcon(peer.dnsName) : ''}</dd>` : ''}
          ${peer ? `<dt>OS / Owner</dt><dd>${esc(peer.os || '—')} · ${esc(peer.userLogin || '—')}</dd>` : ''}
          ${c.sshUser ? `<dt>SSH User</dt><dd><strong>${esc(c.sshUser)}</strong></dd>` : ''}
          <dt>Connections</dt><dd>${c.activeCount} ESTABLISHED / ${c.totalCount} total</dd>
        </dl>
        <div>
          <h4>Ports Accessed</h4>
          <table class="data-table">
            <thead><tr><th>Port</th><th>Service</th><th>Live</th><th>Total</th></tr></thead>
            <tbody>
              ${(c.ports || [])
                .map((p) => `<tr><td><code>:${p.port}</code></td><td>${esc(portProcessLabel(p))}</td><td>${p.activeCount}</td><td>${p.totalCount}</td></tr>`)
                .join('')}
            </tbody>
          </table>
        </div>
        ${renderConnTable((snap.services || []).flatMap((x) => x.connections || []).filter((k) => k.remoteIp === c.ip), snap, selfPidOf(snap))}`;
    } else if (type === 'agent') {
      const pid = Number(id);
      const a = (snap.agents || []).find((x) => x.pid === pid);
      if (!a) {
        $('#drawerTitle').textContent = 'Process exited';
        $('#drawerBody').innerHTML = '<div class="empty-state">This agent process is no longer running.</div>';
        return;
      }
      $('#drawerEyebrow').textContent = a.kind === 'llm-server' ? 'AI / LLM SERVER' : 'CLI AI AGENT';
      $('#drawerTitle').textContent = `${a.name} (PID ${a.pid})`;
      $('#drawerBody').innerHTML = `
        <dl class="kv-grid">
          <dt>Host</dt><dd><strong>${esc(snap.meta.hostname)}</strong></dd>
          <dt>User</dt><dd>${esc(a.user || '—')}</dd>
          <dt>Parent</dt><dd>${esc(a.parentName || '—')} (PPID <code>${a.ppid}</code>)</dd>
          <dt>Origin</dt><dd>${a.viaSsh ? 'Spawned inside SSH session' : 'Local / Direct'}</dd>
          <dt>Memory</dt><dd>${a.memMb} MB</dd>
          <dt>Uptime</dt><dd>${formatUptime(a.uptimeSec)}</dd>
          <dt>Ports</dt><dd>${a.ports.length ? a.ports.map((p) => `<code>:${p}</code>`).join(' ') : 'None'}</dd>
          <dt>Command</dt><dd><code>${esc(a.cmd || '—')}</code></dd>
        </dl>
        <div class="svc-card-actions">
          <span class="svc-hint">Double-verified control</span>
          ${renderActionButtons(a.pid, a.name, a.protected, false)}
        </div>`;
    }
  }

  function currentTargetHostParam() {
    if (state.serverMode === 'hub') {
      const hid = state.selectedHostId || (state.snapshot && state.snapshot.meta.hostId);
      if (hid) return `?host=${encodeURIComponent(hid)}`;
    }
    return '';
  }

  function closeVerifyModal() {
    clearInterval(state.modal.countdownTimer);
    state.modal.challenge = null;
    state.modal.targetHostId = null;
    state.modal.busy = false;
    $('#verifyModalBackdrop').classList.add('hidden');
  }

  function updateModalConfirmButton() {
    const ch = state.modal.challenge;
    const checked = $('#modalCheckbox').checked;
    const typed = $('#modalCodeInput').value.trim().toUpperCase();
    const expired = !ch || Date.now() >= ch.expiresAt;
    // The code to type carries the target host's initial (B-7K2Q), so typing it names the machine.
    $('#modalConfirmBtn').disabled = !Boolean(ch && !state.modal.busy && !expired && checked && typed === ch.displayCode);
  }

  // Host-prefixed confirmation code shown and typed in the modal; the server only sees the code.
  const hostPrefixedCode = (host, code) => `${(hostKey(host) || '?').charAt(0)}-${code}`;
  const stripHostPrefix = (typed) => typed.replace(/^[A-Z?]-/, '');

  async function startDoubleVerification(action, pid, processName, conn) {
    $('#modalError').classList.add('hidden');
    $('#modalCautionBanner').classList.add('hidden');
    $('#modalCheckbox').checked = false;
    $('#modalCodeInput').value = '';
    $('#modalCodeDisplay').textContent = '…';
    $('#modalConfirmBtn').disabled = true;
    const hostLabel = hostKey((state.snapshot && state.snapshot.meta.hostname) || 'Host');
    const isClose = action === 'close-conn';
    $('#verifyModalTitle').textContent = `${isClose ? 'Close Connection' : action === 'kill-tree' ? 'Force Kill Process Tree' : 'Stop Process'} on [${hostLabel}]`;
    $('#modalTargetSummary').innerHTML = '<div class="svc-hint">Requesting live verification challenge…</div>';
    $('#verifyModalBackdrop').classList.remove('hidden');

    state.modal.targetHostId = state.selectedHostId || (state.snapshot && state.snapshot.meta.hostId) || null;
    const q = state.serverMode === 'hub' && state.modal.targetHostId ? `?host=${encodeURIComponent(state.modal.targetHostId)}` : '';

    try {
      const resp = await apiFetch(`/api/actions/challenge${q}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(conn ? { action, pid, processName, conn } : { action, pid, processName }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        $('#modalError').textContent = data.error || 'Could not initiate verification challenge.';
        $('#modalError').classList.remove('hidden');
        $('#modalTargetSummary').innerHTML = '';
        $('#modalCodeDisplay').textContent = 'ERR';
        return;
      }

      const t = data.target;
      const expiresAt = Date.now() + (data.expiresInSec || 60) * 1000;
      state.modal.challenge = { ...data, expiresAt, displayCode: hostPrefixedCode(hostLabel, data.confirmCode) };
      const mid = identityOf(state.snapshot);
      const hostLine = `
        <div class="modal-host-line">
          <span>You are on</span>${hostChip(mid.viewer || mid.viewerIp || '?')}
          <span>· this runs on</span>${hostChip(hostLabel)}
        </div>`;

      if (isClose) {
        const k = t.conn;
        const who = t.connPeer ? `${t.connPeer} (${k.remoteIp})` : k.remoteIp;
        $('#modalTargetSummary').innerHTML = `${hostLine}
          <dl class="kv-grid">
            <dt>Host</dt><dd><strong>${esc(hostLabel)}</strong></dd>
            <dt>Action</dt><dd><strong>Close one TCP connection</strong></dd>
            <dt>Connection</dt><dd><code>${esc(k.localIp)}:${k.localPort}</code> &harr; <code>${esc(k.remoteIp)}:${k.remotePort}</code></dd>
            <dt>Remote</dt><dd>${esc(who)}</dd>
            <dt>Owner</dt><dd><strong>${esc(t.processName)}</strong> · PID <code>${t.pid}</code> keeps running</dd>
            <dt>Effect</dt><dd>Both ends get a connection reset. Apps that reconnect (browsers, SSH clients) will try again; an SSH session on this connection ends.</dd>
          </dl>`;
        $('#modalCheckboxText').textContent = `I want to close ${k.remoteIp}:${k.remotePort} -> :${k.localPort} on ${hostLabel}; ${t.processName} stays running.`;
      } else {
      if (t.caution === 'ssh-daemon') {
        $('#modalCautionBanner').textContent =
          'WARNING: This target is an OpenSSH (sshd) process. Stopping it may immediately disconnect your active remote SSH sessions!';
        $('#modalCautionBanner').classList.remove('hidden');
      }

      const portsText = t.ports && t.ports.length ? t.ports.map((p) => `${p.proto} :${p.port}`).join(', ') : 'None';
      const clientsText = t.activeClients && t.activeClients.length ? t.activeClients.map((c) => `${c.displayName} (×${c.activeCount})`).join(', ') : 'None';
      const kidsText = t.childProcesses && t.childProcesses.length ? t.childProcesses.map((k) => `${k.name} (${k.pid})`).join(', ') : 'None';

      $('#modalTargetSummary').innerHTML = `${hostLine}
        <dl class="kv-grid">
          <dt>Host</dt><dd><strong>${esc(hostLabel)}</strong></dd>
          <dt>Action</dt><dd><strong>${action === 'kill-tree' ? 'Force Kill Process & Child Tree' : 'Graceful Console CTRL+BREAK / Stop'}</strong></dd>
          <dt>Target</dt><dd><strong>${esc(t.processName)}</strong> · PID <code>${t.pid}</code></dd>
          <dt>User / RAM</dt><dd>${esc(t.user || '—')} · ${t.memMb} MB</dd>
          <dt>Ports Closed</dt><dd><code>${esc(portsText)}</code></dd>
          <dt>Clients Affected</dt><dd>${esc(clientsText)}</dd>
          <dt>Child Processes</dt><dd>${esc(kidsText)}</dd>
          ${t.cmd ? `<dt>Command</dt><dd><code>${esc(t.cmd)}</code></dd>` : ''}
        </dl>`;

      $('#modalCheckboxText').textContent = `I have verified PID ${t.pid} (${t.processName}) on ${hostLabel} and confirm this action.`;
      }
      $('#modalCodeDisplay').textContent = state.modal.challenge.displayCode;
      $('#modalCodeInput').setAttribute('maxlength', String(state.modal.challenge.displayCode.length));
      $('#modalCodeInput').focus();

      clearInterval(state.modal.countdownTimer);
      const tick = () => {
        if (!state.modal.challenge) return;
        const left = Math.max(0, Math.ceil((state.modal.challenge.expiresAt - Date.now()) / 1000));
        $('#modalCountdown').textContent = left > 0 ? `${left}s` : 'EXPIRED';
        if (left === 0) {
          clearInterval(state.modal.countdownTimer);
          $('#modalError').textContent = 'Challenge expired. Cancel and try again.';
          $('#modalError').classList.remove('hidden');
        }
        updateModalConfirmButton();
      };
      tick();
      state.modal.countdownTimer = setInterval(tick, 500);
      loadAudit();
    } catch (err) {
      $('#modalError').textContent = err.message || 'Network error contacting server.';
      $('#modalError').classList.remove('hidden');
    }
  }

  async function executeVerifiedAction() {
    const ch = state.modal.challenge;
    if (!ch || state.modal.busy) return;
    state.modal.busy = true;
    $('#modalConfirmBtn').disabled = true;
    $('#modalConfirmBtn').textContent = 'Executing…';
    $('#modalError').classList.add('hidden');

    const q = state.serverMode === 'hub' && state.modal.targetHostId ? `?host=${encodeURIComponent(state.modal.targetHostId)}` : '';

    try {
      const resp = await apiFetch(`/api/actions/execute${q}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: ch.challengeId,
          checkboxConfirmed: $('#modalCheckbox').checked,
          typedConfirmation: stripHostPrefix($('#modalCodeInput').value.trim().toUpperCase()),
        }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        $('#modalError').textContent = data.error || 'Action failed.';
        $('#modalError').classList.remove('hidden');
        state.modal.busy = false;
        $('#modalConfirmBtn').textContent = 'Confirm & Execute';
        updateModalConfirmButton();
        loadAudit();
        return;
      }

      closeVerifyModal();
      $('#modalConfirmBtn').textContent = 'Confirm & Execute';
      showToast(data.action === 'close-conn' ? `Closed connection; ${data.processName} still running` : `Terminated ${data.processName} (PID ${data.pid})`, 'ok');
      if (data.snapshot) applySnapshot(data.snapshot);
      else fetchSnapshot(true);
      loadAudit();
      loadHistoryAndAlerts();
    } catch (err) {
      $('#modalError').textContent = err.message || 'Execution failed.';
      $('#modalError').classList.remove('hidden');
      state.modal.busy = false;
      $('#modalConfirmBtn').textContent = 'Confirm & Execute';
      updateModalConfirmButton();
    }
  }

  // True while the user has text highlighted on the page. Re-rendering replaces the DOM
  // nodes the highlight sits on, which clears it before Ctrl+C can copy it.
  function textSelected() {
    const sel = window.getSelection && window.getSelection();
    return !!sel && !sel.isCollapsed && sel.toString().trim() !== '';
  }

  function applySnapshot(snap) {
    if (!snap || !snap.meta) return;
    if (snap.viewer && snap.viewer.hostColors) hostColors = snap.viewer.hostColors;
    state.snapshot = snap;
    if (textSelected()) {
      // Keep the data; draw it once the highlight is gone (see the selectionchange listener).
      state.renderDeferred = true;
      return;
    }
    state.renderDeferred = false;
    if (!state.selectedHostId && state.serverMode === 'hub') {
      state.selectedHostId = snap.meta.hostId;
    }
    renderHostSwitcher();
    renderHeaderAndKpis(snap);
    renderTopology(snap);
    renderOverviewLists(snap);
    renderPortsTab(snap);
    renderClientsTab(snap);
    renderSshTab(snap);
    renderDrawer();
  }

  async function fetchSnapshot(force = false) {
    try {
      if (state.serverMode === 'hub') {
        const hr = await apiFetch('/api/hosts');
        if (hr.ok) {
          const hd = await hr.json();
          state.hosts = hd.hosts || [];
          state.unackedAlertCount = hd.unackedAlerts || 0;
        }
      }

      const params = new URLSearchParams();
      if (force) params.set('refresh', '1');
      if (state.serverMode === 'hub' && state.selectedHostId) {
        params.set('host', state.selectedHostId);
      }
      const qs = params.toString() ? `?${params.toString()}` : '';
      const resp = await apiFetch(`/api/snapshot${qs}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const snap = await resp.json();

      const ind = $('#liveIndicator');
      ind.classList.remove('error');
      ind.classList.toggle('paused', state.pollMs === 0);
      $('#liveText').textContent = state.pollMs === 0 ? 'Paused' : 'Live';
      applySnapshot(snap);
      if (state.activeTab === 'history' || state.unackedAlertCount > 0) {
        loadHistoryAndAlerts();
      }
    } catch {
      const ind = $('#liveIndicator');
      ind.classList.add('error');
      $('#liveText').textContent = 'Disconnected';
    }
  }

  async function loadHistoryAndAlerts() {
    try {
      const params = new URLSearchParams();
      if (state.serverMode === 'hub' && state.selectedHostId) params.set('host', state.selectedHostId);
      if (state.filters.historyType) params.set('eventType', state.filters.historyType);
      if (state.filters.historySearch.trim()) params.set('search', state.filters.historySearch.trim());

      const [evResp, alResp] = await Promise.all([
        apiFetch(`/api/events?${params.toString()}`),
        apiFetch('/api/alerts'),
      ]);
      if (evResp.ok) {
        const evData = await evResp.json();
        state.events = evData.events || [];
      }
      if (alResp.ok) {
        const alData = await alResp.json();
        state.alerts = alData.alerts || [];
        state.unackedAlertCount = alData.unackedCount ?? state.alerts.filter((a) => !a.acknowledged).length;
      }
      renderAlertBanner();
      renderHistoryAndAlertsTab();
    } catch {}
  }

  async function loadAudit() {
    try {
      const resp = await apiFetch(`/api/audit${currentTargetHostParam()}`);
      if (!resp.ok) return;
      const data = await resp.json();
      state.auditEntries = data.entries || [];
      renderAuditTab();
    } catch {}
  }

  function resetPollTimer() {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
    if (state.pollMs > 0) {
      state.pollTimer = setInterval(() => fetchSnapshot(false), state.pollMs);
    }
  }

  // ---- Token meter tab (hub only: /api/token-meter/* exists on the hub) ----
  const meter = { hosts: [], host: null, mode: 'current', timer: null };
  const fmtInt = (n) => Number(n || 0).toLocaleString('en-US');
  const fmtUsd = (n) => '$' + Number(n || 0).toFixed(Number(n || 0) >= 10 ? 2 : 3);

  async function loadMeterHosts() {
    try {
      const resp = await apiFetch('/api/token-meter/hosts');
      meter.hosts = resp.ok ? ((await resp.json()).meters || []) : [];
    } catch {
      meter.hosts = [];
    }
    const has = meter.hosts.length > 0;
    $('#tabBtnMeter').classList.toggle('hidden', !has);
    if (!has) {
      if (state.activeTab === 'meter') switchTab('overview');
      return;
    }
    if (!meter.hosts.some((m) => m.hostId === meter.host)) meter.host = meter.hosts[0].hostId;
    const sel = $('#meterHostSelect');
    sel.innerHTML = meter.hosts.map((m) => `<option value="${esc(m.hostId)}">${esc(m.hostId)}</option>`).join('');
    sel.value = meter.host;
    sel.classList.toggle('hidden', meter.hosts.length < 2);
    const cur = meter.hosts.find((m) => m.hostId === meter.host);
    $('#tabCountMeter').textContent = cur ? fmtInt(cur.status.requests24h) : '0';
  }

  function meterRollupTable(title, list, tiers) {
    const keys = Object.keys(tiers);
    if (!list || !list.length) return '';
    const head = ['<th>' + esc(title) + '</th>', '<th class="num">Requests</th>', '<th class="num">Tokens</th>', '<th class="num">GPU time</th>']
      .concat(keys.map((k) => `<th class="num">${esc(tiers[k])}</th>`), ['<th class="num">Electricity</th>']).join('');
    const rows = list.map((g) => '<tr>' + [
      `<td>${esc(g.key || '(none)')}</td>`,
      `<td class="num">${fmtInt(g.requests)}</td>`,
      `<td class="num">${fmtInt(g.totalTokens)}</td>`,
      `<td class="num">${(g.elapsedMs / 1000).toFixed(1)} s</td>`,
    ].concat(keys.map((k) => `<td class="num">${fmtUsd(g.equivalents[k] && g.equivalents[k].standardUsd)}</td>`),
      [`<td class="num">${fmtUsd(g.electricityUsd)}</td>`]).join('') + '</tr>').join('');
    return `<div class="meter-section mini-table-wrap"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  async function loadMeter() {
    await loadMeterHosts();
    if (!meter.host) return;
    const host = encodeURIComponent(meter.host);
    try {
      const [sr, rr] = await Promise.all([
        apiFetch(`/api/token-meter/summary?host=${host}&mode=${meter.mode}`),
        apiFetch(`/api/token-meter/runs?host=${host}&limit=25`),
      ]);
      if (!sr.ok || !rr.ok) throw new Error(`HTTP ${sr.status}/${rr.status}`);
      const s = await sr.json();
      const runs = (await rr.json()).runs || [];
      const L = s.lifetime;
      const cur = meter.hosts.find((m) => m.hostId === meter.host);
      const st = cur ? cur.status : {};
      const cards = [
        ['Requests', fmtInt(L.requests), `${fmtInt(st.requests24h)} in last 24 h`],
        ['Tokens', fmtInt(L.totalTokens), `${fmtInt(L.promptTokens)} in / ${fmtInt(L.completionTokens)} out`],
        ['GPU time', (L.elapsedMs / 3600000).toFixed(2) + ' h', `electricity ${fmtUsd(L.electricityUsd)}`],
      ];
      Object.keys(s.tiers).forEach((k) => {
        const e = L.equivalents[k] || {};
        cards.push([s.tiers[k], fmtUsd(e.standardUsd), `batch ${fmtUsd(e.batchUsd)}`]);
      });
      $('#meterCards').innerHTML = cards.map(([l, v, sub]) =>
        `<div class="meter-card"><div class="meter-label">${esc(l)}</div><div class="meter-value">${esc(v)}</div><div class="meter-sub">${esc(sub)}</div></div>`).join('');
      const runRows = runs.map((r) => `<tr><td class="nowrap">${whenHtml(r.ts * 1000)}</td><td>${esc(r.device)}</td><td>${esc(r.job || '')}</td><td>${esc(r.model)}</td>` +
        `<td class="num">${fmtInt(r.promptTokens)} / ${fmtInt(r.completionTokens)}</td><td class="num">${r.predictedTps ? r.predictedTps.toFixed(1) : ''}</td><td>${esc(r.finishReason || '')}</td></tr>`).join('');
      $('#meterTables').innerHTML =
        meterRollupTable('Job', s.byJob, s.tiers) +
        meterRollupTable('Device', s.byDevice, s.tiers) +
        meterRollupTable('Model', s.byModel, s.tiers) +
        meterRollupTable('llama.cpp build', s.byBuild, s.tiers) +
        `<div class="meter-section"><h3>Recent requests</h3><div class="mini-table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Device</th><th>Job</th><th>Model</th><th class="num">Tokens in / out</th><th class="num">tok/s</th><th>Finish</th></tr></thead><tbody>${runRows}</tbody></table></div></div>`;
      $('#meterDesc').textContent = `${meter.host}: meter ${st.mode || '?'} on port ${st.port || '?'}${st.upstreamOk ? '' : ' (llama.cpp not answering)'} · ` +
        `${s.mode} rates · GPU ${s.electricity.gpuWatts} W at $${s.electricity.usdPerKwh}/kWh. No prompts or completions are stored.`;
    } catch (e) {
      $('#meterTables').innerHTML = `<div class="empty-state">Token meter unavailable: ${esc(e.message)}</div>`;
    }
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    $$('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tabName));
    $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tabName}`));
    if (tabName === 'audit') loadAudit();
    if (tabName === 'history') loadHistoryAndAlerts();
    clearInterval(meter.timer);
    meter.timer = null;
    if (tabName === 'meter') {
      loadMeter();
      meter.timer = setInterval(loadMeter, 30000);
    }
  }

  function bindEvents() {
    $$('.tab-btn').forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));

    document.addEventListener('click', async (e) => {
      const hostBtn = e.target.closest('[data-select-host]');
      if (hostBtn) {
        state.selectedHostId = hostBtn.dataset.selectHost;
        closeDrawer();
        fetchSnapshot(false);
        loadHistoryAndAlerts();
        loadAudit();
        return;
      }

      const ackBtn = e.target.closest('[data-ack-alert]');
      if (ackBtn) {
        const id = Number(ackBtn.dataset.ackAlert);
        await apiFetch('/api/alerts/ack', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id }),
        });
        loadHistoryAndAlerts();
        return;
      }

      const trustBtn = e.target.closest('[data-trust-port]');
      if (trustBtn) {
        await apiFetch('/api/baseline/trust', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            hostId: trustBtn.dataset.trustHost,
            port: Number(trustBtn.dataset.trustPort),
            processName: trustBtn.dataset.trustProc || 'trusted',
          }),
        });
        showToast(`Trusted port :${trustBtn.dataset.trustPort} in baseline`, 'ok');
        loadHistoryAndAlerts();
        return;
      }

      const copyEl = e.target.closest('[data-copy]');
      if (copyEl) {
        e.stopPropagation();
        copyText(copyEl.dataset.copy);
        return;
      }

      const jumpEl = e.target.closest('[data-jump]');
      if (jumpEl) {
        switchTab(jumpEl.dataset.jump);
        return;
      }

      const closeBtn = e.target.closest('[data-close-conn]');
      if (closeBtn) {
        e.stopPropagation();
        const d = closeBtn.dataset;
        startDoubleVerification('close-conn', Number(d.pid), '', {
          localIp: d.lip, localPort: Number(d.lport), remoteIp: d.rip, remotePort: Number(d.rport),
        });
        return;
      }
      const actBtn = e.target.closest('[data-action][data-pid]');
      if (actBtn) {
        e.stopPropagation();
        startDoubleVerification(actBtn.dataset.action, Number(actBtn.dataset.pid), actBtn.dataset.name || '');
        return;
      }

      const drawerEl = e.target.closest('[data-drawer-type][data-drawer-id]');
      if (drawerEl) {
        e.stopPropagation();
        openDrawer(drawerEl.dataset.drawerType, drawerEl.dataset.drawerId);
      }
    });

    $('#pollSelect').addEventListener('change', (e) => {
      state.pollMs = parseInt(e.target.value, 10);
      $('#liveIndicator').classList.toggle('paused', state.pollMs === 0);
      $('#liveText').textContent = state.pollMs === 0 ? 'Paused' : 'Live';
      resetPollTimer();
    });

    $('#refreshBtn').addEventListener('click', () => {
      fetchSnapshot(true);
      loadHistoryAndAlerts();
      loadAudit();
    });

    $('#refreshAuditBtn').addEventListener('click', loadAudit);
    $('#refreshMeterBtn').addEventListener('click', loadMeter);
    $('#meterHostSelect').addEventListener('change', (e) => { meter.host = e.target.value; loadMeter(); });
    $('#meterModeSelect').addEventListener('change', (e) => { meter.mode = e.target.value; loadMeter(); });
    $('#refreshHistoryBtn').addEventListener('click', loadHistoryAndAlerts);
    $('#ackAllAlertsBtn').addEventListener('click', async () => {
      await apiFetch('/api/alerts/ack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ all: true }),
      });
      loadHistoryAndAlerts();
    });

    $('#portSearch').addEventListener('input', (e) => {
      state.filters.search = e.target.value;
      if (state.snapshot) renderPortsTab(state.snapshot);
    });

    $$('#categoryChips .chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        state.filters.category = chip.dataset.cat;
        $$('#categoryChips .chip').forEach((c) => c.classList.toggle('active', c === chip));
        if (state.snapshot) renderPortsTab(state.snapshot);
      });
    });

    $('#hideSystemToggle').addEventListener('change', (e) => {
      state.filters.hideSystem = e.target.checked;
      if (state.snapshot) renderPortsTab(state.snapshot);
    });

    $('#activeOnlyToggle').addEventListener('change', (e) => {
      state.filters.activeOnly = e.target.checked;
      if (state.snapshot) renderPortsTab(state.snapshot);
    });

    $('#hideLocalClientsToggle').addEventListener('change', (e) => {
      state.filters.hideLocalClients = e.target.checked;
      if (state.snapshot) renderClientsTab(state.snapshot);
    });

    $('#historySearch').addEventListener('input', (e) => {
      state.filters.historySearch = e.target.value;
      loadHistoryAndAlerts();
    });

    $('#historyTypeSelect').addEventListener('change', (e) => {
      state.filters.historyType = e.target.value;
      loadHistoryAndAlerts();
    });

    document.addEventListener('selectionchange', () => {
      if (state.renderDeferred && !textSelected()) applySnapshot(state.snapshot);
    });
    $('#drawerCloseBtn').addEventListener('click', closeDrawer);
    $('#drawerScrim').addEventListener('click', closeDrawer);
    $('#logsBtn').addEventListener('click', () => openDrawer('logs', 'logs'));
    $('#modalCloseBtn').addEventListener('click', closeVerifyModal);
    $('#modalCancelBtn').addEventListener('click', closeVerifyModal);
    $('#modalCheckbox').addEventListener('change', updateModalConfirmButton);
    $('#modalCodeInput').addEventListener('input', updateModalConfirmButton);
    $('#modalConfirmBtn').addEventListener('click', executeVerifiedAction);

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (!$('#verifyModalBackdrop').classList.contains('hidden')) closeVerifyModal();
        else if (!$('#detailDrawer').classList.contains('hidden')) closeDrawer();
      }
    });
  }

  async function boot() {
    bindEvents();
    try {
      const hr = await apiFetch('/api/health');
      if (hr.ok) {
        const hd = await hr.json();
        state.serverMode = hd.mode || 'agent';
      }
    } catch {}
    await fetchSnapshot(true);
    loadHistoryAndAlerts();
    loadAudit();
    resetPollTimer();
    // The tab appears only on a hub that sees a metered host; re-checked every minute.
    if (state.serverMode === 'hub') {
      loadMeterHosts();
      setInterval(loadMeterHosts, 60000);
    }
  }

  boot();
})();
