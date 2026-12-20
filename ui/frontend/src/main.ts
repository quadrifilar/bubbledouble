import './style.css';

type RoutingMode = 'all_proxy' | 'split_vless' | 'direct_default';

interface ProtectedApp {
  id: string;
  name: string;
  enabled: boolean;
  processes: string[];
  path_regexes?: string[];
  launch_path?: string;
  protected_domains?: string[];
  kill_on_failure: boolean;
  builtin?: boolean;
}

interface HealthStatus {
  enabled: boolean;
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
  watchdog_kill_enabled: boolean;
  protected_app_names?: string[];
  routing_mode: RoutingMode;
  vless_enabled: boolean;
  vless_node_name?: string;
  vless_server?: string;
  proxy_detour_vless: boolean;
  use_vpn_exceptions: boolean;
  vpn_exception_count: number;
  use_direct_exceptions: boolean;
  direct_exception_count: number;
  last_error?: string;
}

interface Config {
  enabled: boolean;
  routing_mode: RoutingMode;
  proxy_host: string;
  proxy_port: number;
  allow_lan: boolean;
  watchdog_kill_enabled: boolean;
  watchdog_fail_threshold: number;
  protected_apps?: ProtectedApp[];
  use_direct_exceptions: boolean;
  direct_processes: string[];
  direct_domains: string[];
  use_vpn_exceptions: boolean;
  vpn_processes?: string[];
  vpn_domains?: string[];
  telegram_processes?: string[];
  vless_enabled: boolean;
  proxy_detour_vless: boolean;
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
  subscription_name?: string;
  active_node_id?: string;
  active_node_name?: string;
  routing_mode: RoutingMode;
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

interface AutostartStatus {
  ui_enabled: boolean;
  service_enabled: boolean;
  service_error?: string;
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
  SaveProtectedApps(apps: ProtectedApp[], watchdogKill: boolean, failThreshold: number): Promise<Config>;
  SaveDirectExceptions(enabled: boolean, processes: string[], domains: string[], allowLAN: boolean): Promise<Config>;
  SaveVPNExceptions(enabled: boolean, processes: string[], domains: string[]): Promise<Config>;
  EnableIsolation(): Promise<HealthStatus>;
  DisableIsolation(): Promise<HealthStatus>;
  RunDoctor(): Promise<DoctorReport>;
  GetConnections(): Promise<ConnectionInfo[]>;
  TailLogs(target: string, lines: number): Promise<string[]>;
  LaunchProtectedApp(appID: string): Promise<GatekeeperDecision>;
  GetAutostartStatus(): Promise<AutostartStatus>;
  SetUIAutostart(enabled: boolean): Promise<AutostartStatus>;
  SetServiceAutostart(enabled: boolean): Promise<AutostartStatus>;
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

type Tab = 'dashboard' | 'protected' | 'proxy' | 'vpn' | 'direct' | 'doctor' | 'monitor';
let activeTab: Tab = 'dashboard';
let status: HealthStatus | null = null;
let config: Config | null = null;
let vlessStatus: VLESSStatus | null = null;
let autostartStatus: AutostartStatus | null = null;
let flashMsg: { kind: 'ok' | 'err'; text: string } | null = null;
let doctorReport: DoctorReport | null = null;
let connections: ConnectionInfo[] = [];
let logLines: string[] = [];
let logTarget: 'svc' | 'singbox' | 'xray' = 'svc';
let shellMounted = false;

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] || c));
}

function displayNodeName(raw: string): string {
  const s = (raw || '').trim();
  const idx = s.lastIndexOf('#');
  if (idx !== -1 && idx + 1 < s.length) {
    try {
      return decodeURIComponent(s.slice(idx + 1).trim());
    } catch {
      return s.slice(idx + 1).trim();
    }
  }
  if (/^vless:\/\//i.test(s) || /^https?:\/\//i.test(s)) {
    return 'Xray VPN узел';
  }
  return s || 'Xray VPN узел';
}

async function refreshStatus(inPlace = false) {
  try {
    status = await backend().GetStatus();
  } catch (e) {
    status = {
      enabled: false,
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
      watchdog_kill_enabled: true,
      protected_app_names: [],
      routing_mode: 'all_proxy',
      vless_enabled: false,
      proxy_detour_vless: false,
      use_vpn_exceptions: false,
      vpn_exception_count: 0,
      use_direct_exceptions: false,
      direct_exception_count: 0,
      last_error: String(e),
    };
  }
  if (status && status.state !== 'stopped') {
    const cachedNames = (config?.protected_apps || []).filter((a) => a.enabled).map((a) => a.name).join('|');
    const liveNames = (status.protected_app_names || []).join('|');
    if (!config || cachedNames !== liveNames) {
      await loadConfig();
    }
  }
  if (activeTab === 'dashboard') {
    if (inPlace && document.getElementById('dash-banner')) {
      patchDashboardLive();
    } else {
      renderContent();
    }
  }
}

async function loadConfig() {
  try {
    config = await backend().GetConfig();
  } catch {
    // ignore if offline
  }
}

async function loadAutostart() {
  try {
    autostartStatus = await backend().GetAutostartStatus();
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
  renderContent();
}

function renderDashBannerInner(s: HealthStatus | null): string {
  const state = s?.state ?? 'stopped';
  const isOn = Boolean(s?.enabled || (s?.state && s.state !== 'stopped'));
  const labelMap: Record<string, string> = {
    healthy: 'ЦЕПОЧКА ЗДОРОВА (FAIL-CLOSED)',
    unhealthy: 'НЕЗДОРОВА — ТРАФИК ЗАБЛОКИРОВАН',
    stopped: 'ИЗОЛЯЦИЯ ОТКЛЮЧЕНА / СЛУЖБА НЕДОСТУПНА',
    degraded: 'ДЕГРАДАЦИЯ',
  };

  const activeApps = (config?.protected_apps || []).filter((a) => a.enabled);
  const appSig = activeApps.map((a) => `${a.id}:${a.name}`).join('|');
  const appSelect =
    activeApps.length > 0
      ? `<select id="dash-launch-select" data-sig="${escapeHtml(appSig)}">${activeApps
          .map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.name)}</option>`)
          .join('')}</select>
         <button class="primary" id="btn-launch-selected">Запустить (Gatekeeper)</button>`
      : '';

  return `
    <div class="status-banner">
      <div id="dash-banner-status">
        <div class="pill ${state}">${labelMap[state] || state}</div>
        ${s?.last_error ? `<div class="msg err">${escapeHtml(s.last_error)}</div>` : ''}
      </div>
      <div class="row">
        <span id="dash-launch-wrap" class="row">${appSelect}</span>
        <button class="${isOn ? 'danger' : 'secondary'}" id="btn-toggle-isolation">${isOn ? 'Отключить' : 'Включить'}</button>
      </div>
    </div>
  `;
}

function renderSystemDiagram(s: HealthStatus | null): string {
  const tunClass = s?.singbox_running && s?.tun_present ? 'ok' : 'err';
  const wfpClass = s?.wfp_active ? 'ok' : 'err';
  const socksClass = s?.proxy_alive ? 'ok' : 'err';

  const protNames = s?.protected_app_names || [];
  const protLabel = protNames.length > 0 ? protNames.join(', ') : 'Не выбраны';

  const vpnActive = Boolean(s?.use_vpn_exceptions && s?.vless_enabled);
  const vpnClass = vpnActive ? 'accent' : 'muted';
  const vpnNodeTitle = displayNodeName(s?.vless_node_name || '');
  const vpnSub = vpnActive
    ? `${escapeHtml(vpnNodeTitle)} (${s?.vpn_exception_count ?? 0})`
    : s?.use_vpn_exceptions
      ? 'Узел Xray VPN не выбран'
      : 'Выключены';

  const directActive = Boolean(s?.use_direct_exceptions);
  const directClass = directActive ? 'ok' : 'muted';
  const directSub = directActive
    ? `Домашний IP (${s?.direct_exception_count ?? 0} правил)`
    : 'Выключены';

  const mode = s?.routing_mode || 'all_proxy';
  let finalTarget = 'Резидентские SOCKS5 прокси';
  let finalClass = socksClass;
  if (mode === 'split_vless') {
    finalTarget = s?.vless_enabled ? `Xray VPN (${vpnNodeTitle})` : 'Xray VPN (не настроен)';
    finalClass = s?.vless_enabled ? 'accent' : 'err';
  } else if (mode === 'direct_default') {
    finalTarget = 'Напрямую (домашний IP)';
    finalClass = 'ok';
  }

  return `
    <div class="diagram">
      <div class="diag-top">
        <div class="diag-node">
          <div class="diag-title">Приложения Windows</div>
          <div class="diag-sub">Весь трафик перехватывается на уровне TUN</div>
        </div>
      </div>
      <div class="diag-arrow">▼</div>
      <div class="diag-top">
        <div class="diag-node ${tunClass}">
          <div class="diag-title">BubbleDouble TUN (sing-box)</div>
          <div class="diag-sub">${s?.singbox_running && s?.tun_present ? 'Wintun активен · DoH DNS' : 'TUN остановлен'}</div>
        </div>
        <div class="diag-node ${wfpClass}">
          <div class="diag-title">WFP Kill-Switch</div>
          <div class="diag-sub">${s?.wfp_active ? `Активен (${s.wfp_filter_count} фильтров)` : 'Отключён'} · Watchdog: ${s?.watchdog_kill_enabled ? `вкл (${s?.watchdog_kills ?? 0})` : 'выкл'}</div>
        </div>
      </div>
      <div class="diag-arrow">▼</div>
      <div class="diag-branches">
        <div class="diag-branch">
          <div class="diag-node ${protNames.length > 0 ? socksClass : 'muted'}">
            <div class="diag-title">Защищённые приложения</div>
            <div class="diag-sub">${escapeHtml(protLabel)}</div>
          </div>
          <div class="diag-arrow">▼</div>
          <div class="diag-node ${socksClass}">
            <div class="diag-title">Резидентские SOCKS5 прокси</div>
            <div class="diag-sub">${s?.proxy_configured ? `${escapeHtml(s.proxy_host)}:${s.proxy_port}` : 'Не задан'}</div>
          </div>
        </div>

        <div class="diag-branch">
          <div class="diag-node ${vpnClass}">
            <div class="diag-title">Исключения через VPN</div>
            <div class="diag-sub">${s?.use_vpn_exceptions ? 'Включены' : 'Выключены'}</div>
          </div>
          <div class="diag-arrow">▼</div>
          <div class="diag-node ${vpnClass}">
            <div class="diag-title">Xray VPN</div>
            <div class="diag-sub">${vpnSub}</div>
          </div>
        </div>

        <div class="diag-branch">
          <div class="diag-node ${directClass}">
            <div class="diag-title">Исключения напрямую</div>
            <div class="diag-sub">${s?.use_direct_exceptions ? 'Включены' : 'Выключены'}</div>
          </div>
          <div class="diag-arrow">▼</div>
          <div class="diag-node ${directClass}">
            <div class="diag-title">Напрямую</div>
            <div class="diag-sub">${directSub}</div>
          </div>
        </div>

        <div class="diag-branch">
          <div class="diag-node ${finalClass}">
            <div class="diag-title">Остальной трафик</div>
            <div class="diag-sub">Общий маршрут (final)</div>
          </div>
          <div class="diag-arrow">▼</div>
          <div class="diag-node ${finalClass}">
            <div class="diag-title">${escapeHtml(finalTarget)}</div>
            <div class="diag-sub">${s?.proxy_detour_vless ? 'SOCKS5 через detour Xray VPN' : 'Прямой выход до шлюза'}</div>
          </div>
        </div>
      </div>
    </div>
  `;
}

function renderDashMetricsInner(s: HealthStatus | null): string {
  const vpnTitle = displayNodeName(s?.vless_node_name || '');
  return `
    <div class="grid-2">
      <div class="metric">
        <div class="label">Резидентские SOCKS5 прокси</div>
        <div class="value">${s?.proxy_configured ? `${escapeHtml(s.proxy_host)}:${s.proxy_port} (${s.proxy_alive ? `OK, ${s.proxy_latency_ms}ms` : 'НЕДОСТУПЕН'})` : 'Не задан'}</div>
      </div>
      <div class="metric">
        <div class="label">Xray VPN</div>
        <div class="value">${s?.vless_enabled ? `${escapeHtml(vpnTitle)} (${escapeHtml(s.vless_server || '')})` : 'Отключён'}</div>
      </div>
      <div class="metric">
        <div class="label">WFP Kill-Switch</div>
        <div class="value">${s?.wfp_active ? `Активен (${s.wfp_filter_count} фильтров)` : 'Неактивен'}</div>
      </div>
      <div class="metric">
        <div class="label">Watchdog (защищённые приложения)</div>
        <div class="value">${s?.watchdog_kill_enabled ? `Включён · завершений: ${s?.watchdog_kills ?? 0}` : 'Отключён (блокировка только через WFP)'}</div>
      </div>
    </div>
  `;
}

function patchDashboardLive() {
  const banner = document.getElementById('dash-banner');
  const diag = document.getElementById('dash-diagram');
  const metrics = document.getElementById('dash-metrics');
  if (banner) {
    const statusBox = document.getElementById('dash-banner-status');
    const toggleBtn = document.getElementById('btn-toggle-isolation');
    const launchWrap = document.getElementById('dash-launch-wrap');
    const curSel = document.getElementById('dash-launch-select') as HTMLSelectElement | null;

    if (statusBox && toggleBtn && launchWrap) {
      const s = status;
      const state = s?.state ?? 'stopped';
      const isOn = Boolean(s?.enabled || (s?.state && s.state !== 'stopped'));
      const labelMap: Record<string, string> = {
        healthy: 'ЦЕПОЧКА ЗДОРОВА (FAIL-CLOSED)',
        unhealthy: 'НЕЗДОРОВА — ТРАФИК ЗАБЛОКИРОВАН',
        stopped: 'ИЗОЛЯЦИЯ ОТКЛЮЧЕНА / СЛУЖБА НЕДОСТУПНА',
        degraded: 'ДЕГРАДАЦИЯ',
      };
      statusBox.innerHTML = `<div class="pill ${state}">${labelMap[state] || state}</div>${s?.last_error ? `<div class="msg err">${escapeHtml(s.last_error)}</div>` : ''}`;
      toggleBtn.className = isOn ? 'danger' : 'secondary';
      toggleBtn.textContent = isOn ? 'Отключить' : 'Включить';

      // Only rebuild the dropdown if the active ProtectedApps list actually changed AND the select is not open/focused.
      const activeApps = (config?.protected_apps || []).filter((a) => a.enabled);
      const nextSig = activeApps.map((a) => `${a.id}:${a.name}`).join('|');
      const curSig = curSel?.dataset.sig || '';
      const isFocused = document.activeElement?.id === 'dash-launch-select';
      if (!isFocused && nextSig !== curSig) {
        const prevVal = curSel?.value || '';
        launchWrap.innerHTML =
          activeApps.length > 0
            ? `<select id="dash-launch-select" data-sig="${escapeHtml(nextSig)}">${activeApps
                .map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.name)}</option>`)
                .join('')}</select>
               <button class="primary" id="btn-launch-selected">Запустить (Gatekeeper)</button>`
            : '';
        const newSel = document.getElementById('dash-launch-select') as HTMLSelectElement | null;
        if (newSel && prevVal && activeApps.some((a) => a.id === prevVal)) {
          newSel.value = prevVal;
        }
        bindDashBannerButtons();
      }
    } else {
      banner.innerHTML = renderDashBannerInner(status);
      bindDashBannerButtons();
    }
  }
  if (diag) {
    diag.innerHTML = renderSystemDiagram(status);
  }
  if (metrics) {
    metrics.innerHTML = renderDashMetricsInner(status);
  }
}

function renderDashboard(): string {
  const s = status;
  const mode = s?.routing_mode ?? 'all_proxy';
  return `
    <div class="card" id="dash-banner">
      ${renderDashBannerInner(s)}
    </div>

    <div class="card">
      <h2>Схема работы системы</h2>
      <div id="dash-diagram">${renderSystemDiagram(s)}</div>
    </div>

    <div class="card" id="dash-routing">
      <h2>Маршрут для остального трафика</h2>
      <p style="color:var(--muted);margin-top:0">
        Защищённые приложения всегда работают только через Резидентские SOCKS5 прокси. Ниже выбирается маршрут для остального трафика системы (и для процессов, когда исключения выключены).
      </p>
      <div class="mode-list">
        <label class="mode-option">
          <input type="radio" name="dash-rmode" value="all_proxy" ${mode === 'all_proxy' ? 'checked' : ''} />
          <span><strong>Резидентские SOCKS5 прокси</strong> — весь трафик системы через SOCKS5 (максимальная изоляция)</span>
        </label>
        <label class="mode-option">
          <input type="radio" name="dash-rmode" value="direct_default" ${mode === 'direct_default' ? 'checked' : ''} />
          <span><strong>Напрямую</strong> — если исключения выключены, остальной трафик идёт напрямую</span>
        </label>
        <label class="mode-option">
          <input type="radio" name="dash-rmode" value="split_vless" ${mode === 'split_vless' ? 'checked' : ''} />
          <span><strong>Xray VPN</strong> — весь остальной трафик через Xray VPN</span>
        </label>
      </div>
      <div class="row">
        <button class="primary" id="btn-save-dash-mode">Применить</button>
      </div>
      ${flashMsg ? `<div class="msg ${flashMsg.kind}">${escapeHtml(flashMsg.text)}</div>` : ''}
    </div>

    <div class="card">
      <h2>Состояние слоёв</h2>
      <div id="dash-metrics">${renderDashMetricsInner(s)}</div>
    </div>

    <div class="card" id="dash-autostart">
      <h2>Автозапуск Windows</h2>
      <div class="mode-list" style="margin-bottom:8px">
        <label class="mode-option">
          <input type="checkbox" id="chk-autostart-ui" ${autostartStatus?.ui_enabled ? 'checked' : ''} />
          <span><strong>Интерфейс в системном трее</strong> — запускать <code>bubbled-ui.exe --minimized</code> при входе в Windows</span>
        </label>
        <label class="mode-option">
          <input type="checkbox" id="chk-autostart-svc" ${autostartStatus?.service_enabled ? 'checked' : ''} />
          <span><strong>Фоновая служба BubbleDoubleSvc</strong> — автоматический старт изоляции и туннеля при загрузке ОС</span>
        </label>
      </div>
      <p style="color:var(--muted);margin:0;font-size:12px">
        Если изоляция включена, WFP-фильтры активны с момента загрузки Windows — отключать автозапуск службы рекомендуется только при выключенной изоляции.
      </p>
      ${autostartStatus?.service_error ? `<div class="msg err">${escapeHtml(autostartStatus.service_error)}</div>` : ''}
    </div>
  `;
}

function renderProtectedApps(): string {
  const apps = config?.protected_apps || [];
  const killEnabled = config?.watchdog_kill_enabled ?? true;
  const threshold = config?.watchdog_fail_threshold ?? 2;

  const cards = apps
    .map(
      (app, i) => `
      <div class="app-card" data-idx="${i}">
        <div class="app-card-head">
          <label class="mode-option" style="font-weight:700">
            <input type="checkbox" class="prot-enabled" data-idx="${i}" ${app.enabled ? 'checked' : ''} />
            ${escapeHtml(app.name)} ${app.builtin ? '<span style="font-size:11px;color:var(--muted);font-weight:400">(пресет)</span>' : ''}
          </label>
          <div class="row">
            <label class="mode-option" style="font-size:12px;color:var(--muted)">
              <input type="checkbox" class="prot-kill" data-idx="${i}" ${app.kill_on_failure ? 'checked' : ''} />
              Завершать при сбое
            </label>
            <button class="secondary btn-launch-prot" data-id="${escapeHtml(app.id)}">Запустить</button>
            ${!app.builtin ? `<button class="danger btn-del-prot" data-idx="${i}">Удалить</button>` : ''}
          </div>
        </div>
        <div class="grid-2" style="margin-top:8px">
          <div>
            <label class="label">Процессы (через запятую)</label>
            <input type="text" class="prot-procs" data-idx="${i}" value="${escapeHtml((app.processes || []).join(', '))}" />
          </div>
          <div>
            <label class="label">Путь к .exe для Gatekeeper (опционально)</label>
            <input type="text" class="prot-launch" data-idx="${i}" placeholder="Автоопределение или C:\\...\\App.exe" value="${escapeHtml(app.launch_path || '')}" />
          </div>
        </div>
      </div>`
    )
    .join('');

  return `
    <div class="card">
      <h2>Защищённые приложения (только Резидентские SOCKS5 прокси)</h2>
      <p style="color:var(--muted);margin-top:0">
        Включённые профили всегда привязаны к Резидентским SOCKS5 прокси выше любых исключений.
      </p>
      ${cards}
      <div class="row" style="margin-top:14px">
        <label class="mode-option">
          <input type="checkbox" id="chk-wd-kill" ${killEnabled ? 'checked' : ''} />
          Watchdog: завершать процессы с флагом «Завершать при сбое» при отказе цепочки
        </label>
        <label class="mode-option" style="margin-left:auto">
          Порог сбоев:
          <input type="number" id="num-wd-thresh" min="1" max="5" value="${threshold}" style="width:64px" />
        </label>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="primary" id="btn-save-protected">Применить</button>
      </div>
      ${flashMsg ? `<div class="msg ${flashMsg.kind}">${escapeHtml(flashMsg.text)}</div>` : ''}
    </div>

    <div class="card">
      <h2>Добавить своё приложение</h2>
      <div class="grid-2">
        <div>
          <label class="label">Название профиля</label>
          <input type="text" id="new-app-name" placeholder="Например: Рабочий браузер" />
        </div>
        <div>
          <label class="label">Процессы .exe (через запятую)</label>
          <input type="text" id="new-app-procs" placeholder="firefox.exe, plugin-container.exe" />
        </div>
      </div>
      <div class="row" style="margin-top:10px">
        <div style="flex:1">
          <label class="label">Путь к .exe для Gatekeeper (опционально)</label>
          <input type="text" id="new-app-launch" placeholder="C:\\Program Files\\Mozilla Firefox\\firefox.exe" />
        </div>
        <label class="mode-option" style="margin-top:16px">
          <input type="checkbox" id="new-app-kill" />
          Завершать при сбое
        </label>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="secondary" id="btn-add-protected">Добавить и применить</button>
      </div>
    </div>
  `;
}

function renderProxy(): string {
  return `
    <div class="card">
      <h2>Резидентские SOCKS5 прокси</h2>
      <p style="color:var(--muted);margin-top:0">
        Введите строку формата <code>логин:пароль@адрес:порт</code>.
      </p>
      <input type="password" id="proxy-input" placeholder="user:pass@1.2.3.4:1080" autocomplete="off" />
      <div class="row" style="margin-top:12px">
        <button class="secondary" id="btn-test-proxy">Проверить</button>
        <button class="primary" id="btn-set-proxy">Применить</button>
      </div>
      ${flashMsg ? `<div class="msg ${flashMsg.kind}">${escapeHtml(flashMsg.text)}</div>` : ''}
    </div>
  `;
}

function renderVPN(): string {
  const vs = vlessStatus;
  const vpnProcs = (config?.vpn_processes?.length ? config.vpn_processes : config?.telegram_processes || ['Telegram.exe', 'AyuGram.exe', 'Unigram.exe']).join('\n');
  const vpnDoms = (config?.vpn_domains || []).join('\n');
  const useVPN = config?.use_vpn_exceptions ?? false;

  const subBadge = vs?.has_subscription
    ? `<div style="margin-bottom:10px"><span class="pill healthy">Подписка: ${escapeHtml(vs.subscription_name || 'Активна')}</span></div>`
    : '';

  const rows = (vs?.nodes || [])
    .map(
      (n) => `
      <tr>
        <td><strong>${escapeHtml(displayNodeName(n.name))}</strong>${n.active && vs?.enabled ? ' <span class="pill healthy">АКТИВЕН</span>' : ''}</td>
        <td><code>${escapeHtml(n.server)}:${n.port}</code></td>
        <td>${escapeHtml(n.security)} / ${escapeHtml(n.transport)}</td>
        <td>${n.needs_xray ? 'xray.exe' : 'sing-box'}</td>
        <td><button class="secondary btn-select-vless" data-id="${escapeHtml(n.id)}">Выбрать</button></td>
      </tr>`
    )
    .join('');

  return `
    <div class="card">
      <h2>Исключения через VPN (Xray VPN)</h2>
      <label class="toggle-box">
        <input type="checkbox" id="chk-use-vpn" ${useVPN ? 'checked' : ''} />
        Использовать исключения
      </label>
      <p style="color:var(--muted);margin-top:0">
        По одному значению на строку. Если исключения выключены, эти процессы и домены идут по основному маршруту. Активные Защищённые приложения защищены валидатором.
      </p>
      <div class="grid-2">
        <div>
          <label class="label">Процессы (например <code>Telegram.exe</code>)</label>
          <textarea id="vpn-procs">${escapeHtml(vpnProcs)}</textarea>
        </div>
        <div>
          <label class="label">Домены (например <code>telegram.org</code>)</label>
          <textarea id="vpn-doms">${escapeHtml(vpnDoms)}</textarea>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="primary" id="btn-save-vpn-exc">Применить</button>
      </div>
      ${flashMsg ? `<div class="msg ${flashMsg.kind}">${escapeHtml(flashMsg.text)}</div>` : ''}
    </div>

    <div class="card">
      <h2>Подключение Xray VPN</h2>
      ${subBadge}
      <p style="color:var(--muted);margin-top:0">
        Вставьте URL подписки Xray VPN или ссылку <code>vless://...</code>. В интерфейсе отображается только название после <code>#</code>.
      </p>
      <input type="password" id="vless-input" placeholder="https://...#Название или vless://...#Название" autocomplete="off" />
      <div class="row" style="margin-top:12px">
        <button class="primary" id="btn-import-vless">Импортировать</button>
        ${vs?.enabled ? `<button class="danger" id="btn-disable-vless">Отключить Xray VPN</button>` : ''}
      </div>
      <div class="row" style="margin-top:12px">
        <label><input type="checkbox" id="chk-detour" ${vs?.proxy_detour_vless ? 'checked' : ''} /> Подключаться к Резидентским SOCKS5 прокси поверх Xray VPN (<code>detour</code>)</label>
      </div>
    </div>

    <div class="card">
      <h2>Узлы Xray VPN (${vs?.nodes?.length ?? 0})</h2>
      <table>
        <thead><tr><th>Название</th><th>Сервер</th><th>Защита / транспорт</th><th>Движок</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" style="color:var(--muted)">Узлы ещё не импортированы</td></tr>'}</tbody>
      </table>
    </div>
  `;
}

function renderDirect(): string {
  const procs = (config?.direct_processes || []).join('\n');
  const doms = (config?.direct_domains || []).join('\n');
  const useDirect = config?.use_direct_exceptions ?? false;
  const allowLAN = config?.allow_lan ?? true;
  return `
    <div class="card">
      <h2>Исключения напрямую</h2>
      <label class="toggle-box">
        <input type="checkbox" id="chk-use-direct" ${useDirect ? 'checked' : ''} />
        Использовать исключения
      </label>
      <p style="color:var(--muted);margin-top:0">
        По одному значению на строку. Если исключения выключены, эти процессы и домены идут по основному маршруту. Активные Защищённые приложения защищены валидатором.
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
        <button class="primary" id="btn-save-direct">Применить</button>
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
        <h2 style="margin:0">Диагностика слоёв</h2>
        <button class="primary" id="btn-run-doctor">Проверить</button>
      </div>
      ${
        doctorReport
          ? `<table style="margin-top:14px"><thead><tr><th>Статус</th><th>Слой</th><th>Результат</th></tr></thead><tbody>${rows}</tbody></table>`
          : `<p style="color:var(--muted)">Нажмите «Проверить» для аудита Резидентских SOCKS5 прокси, TUN, WFP, Xray VPN, DNS и активных маршрутов.</p>`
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
        <h2 style="margin:0">Активные соединения</h2>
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

function ensureShell() {
  if (shellMounted) return;
  const root = document.getElementById('app');
  if (!root) return;
  root.innerHTML = `
    <div class="layout">
      <aside class="sidebar">
        <div class="brand">BubbleDouble<span>Windows Fail-Closed TUN</span></div>
        <button class="nav-btn" data-tab="dashboard">Статус и запуск</button>
        <button class="nav-btn" data-tab="protected">Защищённые приложения</button>
        <button class="nav-btn" data-tab="proxy">Резидентские SOCKS5</button>
        <button class="nav-btn" data-tab="vpn">Исключения через VPN</button>
        <button class="nav-btn" data-tab="direct">Исключения напрямую</button>
        <button class="nav-btn" data-tab="doctor">Диагностика</button>
        <button class="nav-btn" data-tab="monitor">Соединения и логи</button>
      </aside>
      <main class="main" id="main-content"></main>
    </div>
  `;
  root.querySelectorAll<HTMLButtonElement>('.nav-btn').forEach((btn) => {
    btn.onclick = async () => {
      activeTab = btn.dataset.tab as Tab;
      flashMsg = null;
      if (activeTab === 'dashboard') {
        await Promise.all([loadConfig(), loadAutostart()]);
      }
      if (activeTab === 'protected' || activeTab === 'direct') await loadConfig();
      if (activeTab === 'vpn') {
        await Promise.all([loadConfig(), loadVLESS()]);
      }
      if (activeTab === 'monitor') await refreshMonitor();
      renderContent(true);
    };
  });
  shellMounted = true;
}

function renderContent(resetScroll = false) {
  ensureShell();
  document.querySelectorAll<HTMLButtonElement>('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === activeTab);
  });

  const main = document.getElementById('main-content');
  if (!main) return;
  const prevScroll = main.scrollTop;

  let content = '';
  if (activeTab === 'dashboard') content = renderDashboard();
  else if (activeTab === 'protected') content = renderProtectedApps();
  else if (activeTab === 'proxy') content = renderProxy();
  else if (activeTab === 'vpn') content = renderVPN();
  else if (activeTab === 'direct') content = renderDirect();
  else if (activeTab === 'doctor') content = renderDoctor();
  else content = renderMonitor();

  main.innerHTML = content;
  main.scrollTop = resetScroll ? 0 : prevScroll;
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

function bindDashBannerButtons() {
  const btnLaunch = document.getElementById('btn-launch-selected');
  if (btnLaunch) {
    btnLaunch.onclick = async () => {
      const sel = document.getElementById('dash-launch-select') as HTMLSelectElement | null;
      const appID = sel?.value || '';
      if (!appID) return;
      try {
        const dec = await backend().LaunchProtectedApp(appID);
        alert(dec.allowed ? `Приложение запущено: ${dec.reason}` : `ЗАПУСК ЗАБЛОКИРОВАН GATEKEEPER:\n${dec.reason}`);
      } catch (e) {
        alert(`Ошибка Gatekeeper: ${e}`);
      }
    };
  }

  const btnToggle = document.getElementById('btn-toggle-isolation');
  if (btnToggle) {
    btnToggle.onclick = async () => {
      const isOn = Boolean(status?.enabled || (status?.state && status.state !== 'stopped'));
      if (isOn) {
        if (!confirm('Отключить изоляцию и снять WFP-фильтры?')) return;
        status = await backend().DisableIsolation();
      } else {
        status = await backend().EnableIsolation();
      }
      patchDashboardLive();
    };
  }
}

function collectProtectedAppsFromDOM(): ProtectedApp[] {
  const base = (config?.protected_apps || []).map((a) => ({ ...a }));
  base.forEach((app, i) => {
    const en = document.querySelector<HTMLInputElement>(`.prot-enabled[data-idx="${i}"]`);
    const kl = document.querySelector<HTMLInputElement>(`.prot-kill[data-idx="${i}"]`);
    const pr = document.querySelector<HTMLInputElement>(`.prot-procs[data-idx="${i}"]`);
    const lp = document.querySelector<HTMLInputElement>(`.prot-launch[data-idx="${i}"]`);
    if (en) app.enabled = en.checked;
    if (kl) app.kill_on_failure = kl.checked;
    if (pr) {
      app.processes = pr.value
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
    }
    if (lp) app.launch_path = lp.value.trim();
  });
  return base;
}

function bindEvents() {
  const byId = (id: string) => document.getElementById(id);

  bindDashBannerButtons();

  const btnDashMode = byId('btn-save-dash-mode');
  if (btnDashMode) {
    btnDashMode.onclick = async () => {
      const checked = document.querySelector<HTMLInputElement>('input[name="dash-rmode"]:checked');
      const mode = checked?.value || 'all_proxy';
      const detour = status?.proxy_detour_vless ?? false;
      try {
        vlessStatus = await backend().SetRoutingMode(mode, detour);
        await refreshStatus(true);
        setFlash('ok', 'Режим маршрутизации применён.');
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const chkAutoUI = byId('chk-autostart-ui') as HTMLInputElement | null;
  if (chkAutoUI) {
    chkAutoUI.onchange = async () => {
      try {
        autostartStatus = await backend().SetUIAutostart(chkAutoUI.checked);
        setFlash('ok', chkAutoUI.checked ? 'Автозапуск интерфейса в трей включён.' : 'Автозапуск интерфейса отключён.');
      } catch (e) {
        chkAutoUI.checked = !chkAutoUI.checked;
        setFlash('err', `Ошибка настройки автозапуска интерфейса: ${e}`);
      }
    };
  }

  const chkAutoSvc = byId('chk-autostart-svc') as HTMLInputElement | null;
  if (chkAutoSvc) {
    chkAutoSvc.onchange = async () => {
      try {
        autostartStatus = await backend().SetServiceAutostart(chkAutoSvc.checked);
        setFlash('ok', chkAutoSvc.checked ? 'Автозапуск службы BubbleDoubleSvc включён.' : 'Автозапуск службы переключён в ручной режим.');
      } catch (e) {
        chkAutoSvc.checked = !chkAutoSvc.checked;
        setFlash('err', `Ошибка настройки автозапуска службы: ${e}`);
      }
    };
  }

  const btnSaveProt = byId('btn-save-protected');
  if (btnSaveProt) {
    btnSaveProt.onclick = async () => {
      const apps = collectProtectedAppsFromDOM();
      const wdKill = (byId('chk-wd-kill') as HTMLInputElement).checked;
      const thresh = parseInt((byId('num-wd-thresh') as HTMLInputElement).value, 10) || 2;
      try {
        config = await backend().SaveProtectedApps(apps, wdKill, thresh);
        await refreshStatus(true);
        setFlash('ok', 'Защищённые приложения и настройки Watchdog применены.');
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnAddProt = byId('btn-add-protected');
  if (btnAddProt) {
    btnAddProt.onclick = async () => {
      const name = (byId('new-app-name') as HTMLInputElement).value.trim();
      const procsRaw = (byId('new-app-procs') as HTMLInputElement).value;
      const launch = (byId('new-app-launch') as HTMLInputElement).value.trim();
      const kill = (byId('new-app-kill') as HTMLInputElement).checked;
      const procs = procsRaw
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!name || procs.length === 0) {
        setFlash('err', 'Укажите название профиля и хотя бы один процесс .exe.');
        return;
      }
      const apps = collectProtectedAppsFromDOM();
      apps.push({
        id: 'custom-' + Date.now(),
        name,
        enabled: true,
        processes: procs,
        launch_path: launch,
        kill_on_failure: kill,
        builtin: false,
      });
      const wdKill = (byId('chk-wd-kill') as HTMLInputElement).checked;
      const thresh = parseInt((byId('num-wd-thresh') as HTMLInputElement).value, 10) || 2;
      try {
        config = await backend().SaveProtectedApps(apps, wdKill, thresh);
        await refreshStatus(true);
        setFlash('ok', `Профиль «${name}» добавлен и применён.`);
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  document.querySelectorAll<HTMLButtonElement>('.btn-del-prot').forEach((btn) => {
    btn.onclick = async () => {
      const idx = parseInt(btn.dataset.idx || '-1', 10);
      const apps = collectProtectedAppsFromDOM().filter((_, i) => i !== idx);
      const wdKill = (byId('chk-wd-kill') as HTMLInputElement).checked;
      const thresh = parseInt((byId('num-wd-thresh') as HTMLInputElement).value, 10) || 2;
      try {
        config = await backend().SaveProtectedApps(apps, wdKill, thresh);
        await refreshStatus(true);
        setFlash('ok', 'Профиль удалён.');
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  });

  document.querySelectorAll<HTMLButtonElement>('.btn-launch-prot').forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.id || '';
      try {
        const dec = await backend().LaunchProtectedApp(id);
        alert(dec.allowed ? `Приложение запущено: ${dec.reason}` : `ЗАПУСК ЗАБЛОКИРОВАН GATEKEEPER:\n${dec.reason}`);
      } catch (e) {
        alert(`Ошибка Gatekeeper: ${e}`);
      }
    };
  });

  const btnTestProxy = byId('btn-test-proxy');
  if (btnTestProxy) {
    btnTestProxy.onclick = async () => {
      const val = (byId('proxy-input') as HTMLInputElement).value.trim();
      setFlash('ok', 'Проверка прокси...');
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
      setFlash('ok', 'Применение настроек...');
      try {
        const res = await backend().SetProxy(val);
        setFlash('ok', `Применено! Выходной IP: ${res.exit_ip} (${res.latency_ms}ms)`);
        await refreshStatus(true);
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnSaveVPNExc = byId('btn-save-vpn-exc');
  if (btnSaveVPNExc) {
    btnSaveVPNExc.onclick = async () => {
      const enabled = (byId('chk-use-vpn') as HTMLInputElement).checked;
      const procs = (byId('vpn-procs') as HTMLTextAreaElement).value.split('\n').map((s) => s.trim()).filter(Boolean);
      const doms = (byId('vpn-doms') as HTMLTextAreaElement).value.split('\n').map((s) => s.trim()).filter(Boolean);
      try {
        config = await backend().SaveVPNExceptions(enabled, procs, doms);
        await refreshStatus(true);
        setFlash('ok', enabled ? 'Исключения через Xray VPN включены и применены.' : 'Исключения через Xray VPN выключены.');
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnImportVless = byId('btn-import-vless');
  if (btnImportVless) {
    btnImportVless.onclick = async () => {
      const inputEl = byId('vless-input') as HTMLInputElement;
      const val = inputEl.value.trim();
      setFlash('ok', 'Загрузка узлов Xray VPN...');
      try {
        vlessStatus = await backend().ImportVLESS(val);
        const subName = vlessStatus.subscription_name ? ` (${vlessStatus.subscription_name})` : '';
        setFlash('ok', `Импортировано узлов${subName}: ${vlessStatus.nodes.length}. Выберите узел ниже.`);
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  document.querySelectorAll<HTMLButtonElement>('.btn-select-vless').forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.id || '';
      setFlash('ok', 'Активация узла Xray VPN...');
      try {
        vlessStatus = await backend().SelectVLESS(id, true);
        await loadConfig();
        await refreshStatus(true);
        setFlash('ok', `Активен узел Xray VPN: ${displayNodeName(vlessStatus.active_node_name || '')}.`);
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
        await loadConfig();
        await refreshStatus(true);
        setFlash('ok', 'Xray VPN отключён.');
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const chkDetour = byId('chk-detour') as HTMLInputElement | null;
  if (chkDetour) {
    chkDetour.onchange = async () => {
      try {
        const mode = vlessStatus?.routing_mode || status?.routing_mode || 'all_proxy';
        vlessStatus = await backend().SetRoutingMode(mode, chkDetour.checked);
        await refreshStatus(true);
        setFlash('ok', chkDetour.checked ? 'Включён detour SOCKS5 через Xray VPN.' : 'Detour отключён.');
      } catch (e) {
        chkDetour.checked = !chkDetour.checked;
        setFlash('err', String(e));
      }
    };
  }

  const btnSaveDirect = byId('btn-save-direct');
  if (btnSaveDirect) {
    btnSaveDirect.onclick = async () => {
      const enabled = (byId('chk-use-direct') as HTMLInputElement).checked;
      const procs = (byId('direct-procs') as HTMLTextAreaElement).value.split('\n').map((s) => s.trim()).filter(Boolean);
      const doms = (byId('direct-doms') as HTMLTextAreaElement).value.split('\n').map((s) => s.trim()).filter(Boolean);
      const lan = (byId('chk-lan') as HTMLInputElement).checked;
      try {
        config = await backend().SaveDirectExceptions(enabled, procs, doms, lan);
        await refreshStatus(true);
        setFlash('ok', enabled ? 'Исключения напрямую включены и применены.' : 'Исключения напрямую выключены.');
      } catch (e) {
        setFlash('err', String(e));
      }
    };
  }

  const btnDoc = byId('btn-run-doctor');
  if (btnDoc) {
    btnDoc.onclick = async () => {
      doctorReport = await backend().RunDoctor();
      renderContent();
    };
  }

  const btnMon = byId('btn-refresh-mon');
  if (btnMon) btnMon.onclick = async () => { await refreshMonitor(); renderContent(); };

  const btnSvc = byId('btn-log-svc');
  if (btnSvc) btnSvc.onclick = async () => { logTarget = 'svc'; await refreshMonitor(); renderContent(); };

  const btnSb = byId('btn-log-sb');
  if (btnSb) btnSb.onclick = async () => { logTarget = 'singbox'; await refreshMonitor(); renderContent(); };

  const btnXr = byId('btn-log-xr');
  if (btnXr) btnXr.onclick = async () => { logTarget = 'xray'; await refreshMonitor(); renderContent(); };
}

(async () => {
  await Promise.all([loadConfig(), loadAutostart()]);
  renderContent(true);
  await refreshStatus(false);
  setInterval(() => refreshStatus(true), 2500);
})();
