import './style.css';

interface HealthStatus {
  state: 'healthy' | 'degraded' | 'unhealthy' | 'stopped';
  proxy_configured: boolean;
  proxy_host: string;
  proxy_port: number;
  proxy_alive: boolean;
  proxy_latency_ms: number;
  singbox_running: boolean;
  tun_present: boolean;
  wfp_active: boolean;
  wfp_filter_count: number;
  watchdog_kills: number;
  routing_mode: string;
  vless_enabled: boolean;
  vless_node_name?: string;
  vless_server?: string;
  proxy_detour_vless: boolean;
  last_error?: string;
}

interface Config {
  enabled: boolean;
  proxy_host: string;
  proxy_port: number;
  allow_lan: boolean;
  direct_processes: string[];
  direct_domains: string[];
}

interface ProxyTestResult {
  ok: boolean;
  exit_ip?: string;
  latency_ms: number;
  error?: string;
}

interface VLESSNodeInfo {
  id: string;
  name: string;
  server: string;
  port: number;
  security: string;
  transport: string;
  flow?: string;
  needs_xray: boolean;
  active: boolean;
}

interface VLESSStatus {
  enabled: boolean;
  has_subscription: boolean;
  active_node_id?: string;
  active_node_name?: string;
  routing_mode: 'all_proxy' | 'split_vless';
  proxy_detour_vless: boolean;
  nodes: VLESSNodeInfo[];
}

interface DoctorReport {
  timestamp: string;
  overall: 'pass' | 'warn' | 'fail';
  checks: { name: string; status: 'pass' | 'warn' | 'fail'; detail: string; fix_hint?: string }[];
}

interface ConnectionInfo {
  process: string;
  network: string;
  host: string;
  dest_ip: string;
  dest_port: string;
  chains: string[];
  rule: string;
}

interface GatekeeperDecision {
  allowed: boolean;
  state: string;
  reason: string;
}

interface GoBackend {
  GetStatus(): Promise<HealthStatus>;
  GetConfig(): Promise<Config>;
  TestProxy(raw: string): Promise<ProxyTestResult>;
  SetProxy(raw: string): Promise<ProxyTestResult>;
  GetVLESSStatus(): Promise<VLESSStatus>;
  ImportVLESS(raw: string): Promise<VLESSStatus>;
  SelectVLESS(nodeID: string, enable: boolean): Promise<VLESSStatus>;
  DisableVLESS(): Promise<VLESSStatus>;
  SetRoutingMode(mode: string, proxyDetourVLESS: boolean): Promise<VLESSStatus>;
  SaveDirectExceptions(processes: string[], domains: string[], allowLAN: boolean): Promise<Config>;
  EnableIsolation(): Promise<HealthStatus>;
  DisableIsolation(): Promise<HealthStatus>;
  RunDoctor(): Promise<DoctorReport>;
  GetConnections(): Promise<ConnectionInfo[]>;
  TailLogs(target: string, lines: number): Promise<string[]>;
  LaunchAntigravity(): Promise<GatekeeperDecision>;
}

declare global {
  interface Window {
    go?: { main?: { App?: GoBackend } };
  }
}

const backend = (): GoBackend => {
  const api = window.go?.main?.App;
  if (!api) {
    throw new Error('Wails backend not available (запустите через bubbled-ui.exe)');
  }
  return api;
};

type Tab = 'dashboard' | 'proxy' | 'vless' | 'direct' | 'doctor' | 'monitor';
let activeTab: Tab = 'dashboard';
let status: HealthStatus | null = null;
let config: Config | null = null;
let vlessStatus: VLESSStatus | null = null;
let flashMsg: { kind: 'ok' | 'err'; text: string } | null = null;
let doctorReport: DoctorReport | null = null;
let connections: ConnectionInfo[] = [];
let logLines: string[] = [];
let logTarget: 'svc' | 'singbox' | 'xray' = 'svc';

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] || c));
}

async function refreshStatus() {
  try {
    status = await backend().GetStatus();
  } catch (e) {
    status = {
      state: 'stopped',
      proxy_configured: false,
      proxy_host: '',
      proxy_port: 0,
      proxy_alive: false,
      proxy_latency_ms: 0,
      singbox_running: false,
      tun_present: false,
      wfp_active: false,
      wfp_filter_count: 0,
      watchdog_kills: 0,
      routing_mode: 'all_proxy',
      vless_enabled: false,
      proxy_detour_vless: false,
      last_error: String(e),
    };
  }
  if (activeTab === 'dashboard') render();
}

async function loadConfig() {
  try {
    config = await backend().GetConfig();
  } catch {
    // ignore if offline
  }
}

async function loadVLESS() {
  try {
    vlessStatus = await backend().GetVLESSStatus();
  } catch {
    // ignore if offline
  }
}

function setFlash(kind: 'ok' | 'err', text: string) {
  flashMsg = { kind, text };
  render();
}

function renderDashboard(): string {
  const s = status;
  const state = s?.state ?? 'stopped';
  const labelMap: Record<string, string> = {
    healthy: 'ЦЕПОЧКА ЗДОРОВА (FAIL-CLOSED)',
    unhealthy: 'НЕЗДОРОВА — ТРАФИК ЗАБЛОКИРОВАН',
    stopped: 'ИЗОЛЯЦИЯ ОТКЛЮЧЕНА / СЛУЖБА НЕДОСТУПНА',
    degraded: 'ДЕГРАДАЦИЯ',
  };
  const modeLabel =
    s?.routing_mode === 'split_vless'
      ? 'Split: Antigravity → SOCKS5, остальное и Telegram → VLESS'
      : s?.vless_enabled
        ? 'All Proxy + Telegram → VLESS'
        : 'Весь трафик → SOCKS5';

  return `
    <div class="card">
      <div class="status-banner">
        <div>
          <div class="pill ${state}">${labelMap[state] || state}</div>
          ${s?.last_error ? `<div class="msg err">${escapeHtml(s.last_error)}</div>` : ''}
        </div>
        <div class="row">
          <button class="primary" id="btn-launch-ag">Запустить Antigravity</button>
          <button class="secondary" id="btn-enable">Включить</button>
          <button class="danger" id="btn-disable">Отключить (откат WFP)</button>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Состояние слоёв</h2>
      <div class="grid-2">
        <div class="metric">
          <div class="label">Купленный SOCKS5</div>
          <div class="value">${s?.proxy_configured ? `${escapeHtml(s.proxy_host)}:${s.proxy_port} (${s.proxy_alive ? `OK, ${s.proxy_latency_ms}ms` : 'НЕДОСТУПЕН'})` : 'Не задан'}</div>
        </div>
        <div class="metric">
          <div class="label">VLESS / PaperVPN (Telegram)</div>
          <div class="value">${s?.vless_enabled ? `${escapeHtml(s.vless_node_name || 'Активен')} (${escapeHtml(s.vless_server || '')})` : 'Отключён (Этап 1)'}</div>
        </div>
        <div class="metric">
          <div class="label">WFP Kill-Switch (Boot-time + Persistent)</div>
          <div class="value">${s?.wfp_active ? `Активен (${s.wfp_filter_count} фильтров)` : 'Неактивен'}</div>
        </div>
        <div class="metric">
          <div class="label">sing-box + Wintun TUN</div>
          <div class="value">sing-box: ${s?.singbox_running ? 'работает' : 'остановлен'} | TUN: ${s?.tun_present ? 'активен' : 'нет'}</div>
        </div>
        <div class="metric">
          <div class="label">Режим маршрутизации</div>
          <div class="value">${escapeHtml(modeLabel)}</div>
        </div>
        <div class="metric">
          <div class="label">Watchdog (защита Antigravity)</div>
          <div class="value">Принудительных завершений: ${s?.watchdog_kills ?? 0}</div>
        </div>
      </div>
    </div>
  `;
}

function renderProxy(): string {
  return `
    <div class="card">
      <h2>Купленный SOCKS5-прокси</h2>
      <p style="color:var(--muted);margin-top:0">
        Введите строку вида <code>логин:пароль@адрес:порт</code>. Пароль шифруется через Windows DPAPI и не попадает в логи.
        Перед применением выполняется полное SOCKS5-рукопожатие и проверка выходного IP.
      </p>
      <input type="password" id="proxy-input" placeholder="user:pass@1.2.3.4:1080" autocomplete="off" />
      <div class="row" style="margin-top:12px">
        <button class="secondary" id="btn-test-proxy">Проверить (без применения)</button>
        <button class="primary" id="btn-set-proxy">Проверить и применить атомарно</button>
      </div>
      ${flashMsg ? `<div class="msg ${flashMsg.kind}">${escapeHtml(flashMsg.text)}</div>` : ''}
    </div>
  `;
}

function renderVLESS(): string {
  const vs = vlessStatus;
  const rows = (vs?.nodes || [])
    .map(
      (n) => `
      <tr>
        <td><strong>${escapeHtml(n.name)}</strong>${n.active && vs?.enabled ? ' <span class="pill healthy">АКТИВЕН</span>' : ''}</td>
        <td><code>${escapeHtml(n.server)}:${n.port}</code></td>
        <td>${escapeHtml(n.security)} / ${escapeHtml(n.transport)}</td>
        <td>${n.needs_xray ? 'xray.exe' : 'sing-box'}</td>
        <td><button class="secondary btn-select-vless" data-id="${escapeHtml(n.id)}">Выбрать</button></td>
      </tr>`
    )
    .join('');

  return `
    <div class="card">
      <h2>Подписка PaperVPN / VLESS (для Telegram и Split-режима)</h2>
      <p style="color:var(--muted);margin-top:0">
        Вставьте URL подписки (например <code>https://...#PaperVPN</code>) или ссылку <code>vless://...</code>.
        Токены и UUID шифруются через DPAPI и никогда не выводятся в логи.
      </p>
      <input type="password" id="vless-input" placeholder="https://...#PaperVPN или vless://..." autocomplete="off" />
      <div class="row" style="margin-top:12px">
        <button class="primary" id="btn-import-vless">Импортировать подписку / узел</button>
        ${vs?.enabled ? `<button class="danger" id="btn-disable-vless">Отключить VLESS</button>` : ''}
      </div>
      ${flashMsg ? `<div class="msg ${flashMsg.kind}">${escapeHtml(flashMsg.text)}</div>` : ''}
    </div>

    <div class="card">
      <h2>Узлы VLESS (${vs?.nodes?.length ?? 0})</h2>
      <table>
        <thead><tr><th>Имя</th><th>Сервер</th><th>Защита / транспорт</th><th>Движок</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" style="color:var(--muted)">Узлы ещё не импортированы</td></tr>'}</tbody>
      </table>
    </div>

    <div class="card">
      <h2>Режим маршрутизации</h2>
      <div class="row" style="margin-bottom:10px">
        <label><input type="radio" name="rmode" value="all_proxy" ${(vs?.routing_mode ?? 'all_proxy') === 'all_proxy' ? 'checked' : ''} /> <strong>All Proxy</strong> — всё через купленный SOCKS5 (Telegram → VLESS)</label>
      </div>
      <div class="row" style="margin-bottom:10px">
        <label><input type="radio" name="rmode" value="split_vless" ${vs?.routing_mode === 'split_vless' ? 'checked' : ''} /> <strong>Split VLESS</strong> — Antigravity → SOCKS5, остальной трафик + Telegram → VLESS</label>
      </div>
      <div class="row" style="margin-bottom:12px">
        <label><input type="checkbox" id="chk-detour" ${vs?.proxy_detour_vless ? 'checked' : ''} /> Подключаться к купленному SOCKS5 поверх VLESS (<code>detour</code>, если провайдер блокирует IP прокси)</label>
      </div>
      <button class="primary" id="btn-save-mode">Применить режим маршрутизации</button>
    </div>
  `;
}

function renderDirect(): string {
  const procs = (config?.direct_processes || []).join('\n');
  const doms = (config?.direct_domains || []).join('\n');
  const allowLAN = config?.allow_lan ?? true;
  return `
    <div class="card">
      <h2>Точечные direct-исключения (домашний IP)</h2>
      <p style="color:var(--muted);margin-top:0">
        По одному значению на строку. Antigravity, Telegram и широкие домены Google/Anthropic защищены валидатором и не могут быть добавлены.
      </p>
      <div class="grid-2">
        <div>
          <label class="label">Процессы (например <code>steam.exe</code>)</label>
          <textarea id="direct-procs">${escapeHtml(procs)}</textarea>
        </div>
        <div>
          <label class="label">Домены (например <code>gosuslugi.ru</code>)</label>
          <textarea id="direct-doms">${escapeHtml(doms)}</textarea>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <label><input type="checkbox" id="chk-lan" ${allowLAN ? 'checked' : ''} /> Разрешить локальную сеть (LAN / роутер / принтер)</label>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="primary" id="btn-save-direct">Сохранить и применить</button>
      </div>
      ${flashMsg ? `<div class="msg ${flashMsg.kind}">${escapeHtml(flashMsg.text)}</div>` : ''}
    </div>
  `;
}

function renderDoctor(): string {
  const rows = (doctorReport?.checks || [])
    .map(
      (c) => `
      <tr>
        <td><span class="pill ${c.status === 'pass' ? 'healthy' : c.status}">${c.status.toUpperCase()}</span></td>
        <td><strong>${escapeHtml(c.name)}</strong></td>
        <td>${escapeHtml(c.detail)}${c.fix_hint ? `<div style="color:var(--muted);margin-top:3px">Совет: ${escapeHtml(c.fix_hint)}</div>` : ''}</td>
      </tr>`
    )
    .join('');

  return `
    <div class="card">
      <div class="status-banner">
        <h2 style="margin:0">Диагностика слоёв (Doctor)</h2>
        <button class="primary" id="btn-run-doctor">Запустить проверку</button>
      </div>
      ${
        doctorReport
          ? `<table style="margin-top:14px"><thead><tr><th>Статус</th><th>Слой</th><th>Результат</th></tr></thead><tbody>${rows}</tbody></table>`
          : `<p style="color:var(--muted)">Нажмите «Запустить проверку» для аудита SOCKS5, ретранслятора, TUN, WFP, VLESS, DNS на подмену и активных маршрутов Clash API.</p>`
      }
    </div>
  `;
}

function renderMonitor(): string {
  const connRows = connections
    .slice(0, 50)
    .map(
      (c) => `
      <tr>
        <td>${escapeHtml(c.process || '-')}</td>
        <td>${escapeHtml(c.network)}</td>
        <td>${escapeHtml((c.host || c.dest_ip) + ':' + c.dest_port)}</td>
        <td>${escapeHtml((c.chains || []).join(' → '))}</td>
      </tr>`
    )
    .join('');

  return `
    <div class="card">
      <div class="status-banner">
        <h2 style="margin:0">Активные соединения (Clash API)</h2>
        <button class="secondary" id="btn-refresh-mon">Обновить</button>
      </div>
      <table style="margin-top:10px">
        <thead><tr><th>Процесс</th><th>Протокол</th><th>Назначение</th><th>Маршрут</th></tr></thead>
        <tbody>${connRows || '<tr><td colspan="4" style="color:var(--muted)">Нет данных</td></tr>'}</tbody>
      </table>
    </div>
    <div class="card">
      <div class="status-banner" style="margin-bottom:10px">
        <h2 style="margin:0">Логи (${logTarget === 'svc' ? 'svc.log' : logTarget === 'singbox' ? 'sing-box.log' : 'xray.log'})</h2>
        <div class="row">
          <button class="secondary" id="btn-log-svc">svc.log</button>
          <button class="secondary" id="btn-log-sb">sing-box.log</button>
          <button class="secondary" id="btn-log-xr">xray.log</button>
        </div>
      </div>
      <pre class="logbox">${escapeHtml(logLines.join('\n') || 'Лог пуст')}</pre>
    </div>
  `;
}

function render() {
  const root = document.getElementById('app');
  if (!root) return;

  let content = '';
  if (activeTab === 'dashboard') content = renderDashboard();
  else if (activeTab === 'proxy') content = renderProxy();
  else if (activeTab === 'vless') content = renderVLESS();
  else if (activeTab === 'direct') content = renderDirect();
  else if (activeTab === 'doctor') content = renderDoctor();
  else content = renderMonitor();

  root.innerHTML = `
    <div class="layout">
      <aside class="sidebar">
        <div class="brand">BubbleDouble<span>Windows Fail-Closed TUN</span></div>
        <button class="nav-btn ${activeTab === 'dashboard' ? 'active' : ''}" data-tab="dashboard">Статус и запуск</button>
        <button class="nav-btn ${activeTab === 'proxy' ? 'active' : ''}" data-tab="proxy">SOCKS5-прокси</button>
        <button class="nav-btn ${activeTab === 'vless' ? 'active' : ''}" data-tab="vless">VPN / Telegram</button>
        <button class="nav-btn ${activeTab === 'direct' ? 'active' : ''}" data-tab="direct">Исключения (Direct)</button>
        <button class="nav-btn ${activeTab === 'doctor' ? 'active' : ''}" data-tab="doctor">Диагностика</button>
        <button class="nav-btn ${activeTab === 'monitor' ? 'active' : ''}" data-tab="monitor">Соединения и логи</button>
      </aside>
      <main class="main">${content}</main>
    </div>
  `;

  root.querySelectorAll<HTMLButtonElement>('.nav-btn').forEach((btn) => {
    btn.onclick = async () => {
      activeTab = btn.dataset.tab as Tab;
      flashMsg = null;
      if (activeTab === 'direct') await loadConfig();
      if (activeTab === 'vless') await loadVLESS();
      if (activeTab === 'monitor') await refreshMonitor();
      render();
    };
  });

  bindEvents();
}

async function refreshMonitor() {
  try {
    connections = (await backend().GetConnections()) || [];
  } catch {
    connections = [];
  }
  try {
    logLines = (await backend().TailLogs(logTarget, 80)) || [];
  } catch {
    logLines = [];
  }
}

function bindEvents() {
  const byId = (id: string) => document.getElementById(id);

  const btnLaunch = byId('btn-launch-ag');
  if (btnLaunch) {
    btnLaunch.onclick = async () => {
      try {
        const dec = await backend().LaunchAntigravity();
        alert(dec.allowed ? `Antigravity запущен: ${dec.reason}` : `ЗАПУСК ЗАБЛОКИРОВАН GATEKEEPER:\n${dec.reason}`);
      } catch (e) {
        alert(`Ошибка Gatekeeper: ${e}`);
      }
    };
  }

  const btnEn = byId('btn-enable');
  if (btnEn) btnEn.onclick = async () => { status = await backend().EnableIsolation(); render(); };

  const btnDis = byId('btn-disable');
  if (btnDis) {
    btnDis.onclick = async () => {
      if (!confirm('Отключить изоляцию и снять WFP-фильтры?')) return;
      status = await backend().DisableIsolation();
      render();
    };
  }

  const btnTestProxy = byId('btn-test-proxy');
  if (btnTestProxy) {
    btnTestProxy.onclick = async () => {
      const val = (byId('proxy-input') as HTMLInputElement).value.trim();
      setFlash('ok', 'Проверка SOCKS5-рукопожатия и выходного IP...');
      try {
        const res = await backend().TestProxy(val);
        if (res.ok) setFlash('ok', `Прокси исправен! Выходной IP: ${res.exit_ip} (${res.latency_ms}ms)`);
        else setFlash('err', `Проверка не пройдена: ${res.error}`);
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnSetProxy = byId('btn-set-proxy');
  if (btnSetProxy) {
    btnSetProxy.onclick = async () => {
      const val = (byId('proxy-input') as HTMLInputElement).value.trim();
      setFlash('ok', 'Проверка и атомарное обновление WFP + прокси...');
      try {
        const res = await backend().SetProxy(val);
        setFlash('ok', `Применено! Выходной IP: ${res.exit_ip} (${res.latency_ms}ms)`);
        await refreshStatus();
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnImportVless = byId('btn-import-vless');
  if (btnImportVless) {
    btnImportVless.onclick = async () => {
      const val = (byId('vless-input') as HTMLInputElement).value.trim();
      setFlash('ok', 'Загрузка и разбор подписки VLESS...');
      try {
        vlessStatus = await backend().ImportVLESS(val);
        setFlash('ok', `Импортировано узлов: ${vlessStatus.nodes.length}. Выберите узел ниже для активации.`);
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  document.querySelectorAll<HTMLButtonElement>('.btn-select-vless').forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.id || '';
      setFlash('ok', 'Активация VLESS и обновление WFP + sing-box...');
      try {
        vlessStatus = await backend().SelectVLESS(id, true);
        setFlash('ok', `Активен узел: ${vlessStatus.active_node_name}. Telegram направлен в VLESS.`);
        await refreshStatus();
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  });

  const btnDisableVless = byId('btn-disable-vless');
  if (btnDisableVless) {
    btnDisableVless.onclick = async () => {
      try {
        vlessStatus = await backend().DisableVLESS();
        setFlash('ok', 'VLESS отключён; возврат к режиму All Proxy.');
        await refreshStatus();
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnSaveMode = byId('btn-save-mode');
  if (btnSaveMode) {
    btnSaveMode.onclick = async () => {
      const checked = document.querySelector<HTMLInputElement>('input[name="rmode"]:checked');
      const mode = checked?.value || 'all_proxy';
      const detour = (byId('chk-detour') as HTMLInputElement)?.checked ?? false;
      try {
        vlessStatus = await backend().SetRoutingMode(mode, detour);
        setFlash('ok', `Режим маршрутизации обновлён: ${vlessStatus.routing_mode}`);
        await refreshStatus();
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnSaveDirect = byId('btn-save-direct');
  if (btnSaveDirect) {
    btnSaveDirect.onclick = async () => {
      const procs = (byId('direct-procs') as HTMLTextAreaElement).value.split('\n').map((s) => s.trim()).filter(Boolean);
      const doms = (byId('direct-doms') as HTMLTextAreaElement).value.split('\n').map((s) => s.trim()).filter(Boolean);
      const lan = (byId('chk-lan') as HTMLInputElement).checked;
      try {
        config = await backend().SaveDirectExceptions(procs, doms, lan);
        setFlash('ok', 'Исключения сохранены и применены.');
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnDoc = byId('btn-run-doctor');
  if (btnDoc) {
    btnDoc.onclick = async () => {
      doctorReport = await backend().RunDoctor();
      render();
    };
  }

  const btnMon = byId('btn-refresh-mon');
  if (btnMon) btnMon.onclick = async () => { await refreshMonitor(); render(); };

  const btnSvc = byId('btn-log-svc');
  if (btnSvc) btnSvc.onclick = async () => { logTarget = 'svc'; await refreshMonitor(); render(); };

  const btnSb = byId('btn-log-sb');
  if (btnSb) btnSb.onclick = async () => { logTarget = 'singbox'; await refreshMonitor(); render(); };

  const btnXr = byId('btn-log-xr');
  if (btnXr) btnXr.onclick = async () => { logTarget = 'xray'; await refreshMonitor(); render(); };
}

render();
refreshStatus();
setInterval(refreshStatus, 2500);
