// GuardianBridge MAP page script. Values from the server come from window.GB_MAP_CFG,
// set by map_script.php just before this file loads. Served as a static file so browsers cache it.
// BUILT FILE: edit the parts in panel_src/map_app/, then run python3 scripts/build_panel_js.py.
    document.addEventListener('DOMContentLoaded', function() {
        // --- GLOBAL STATE & CONFIG ---
        let isStatusTabInitialized = false, isChatTabInitialized = false, isPollingActive = false;
        let isStatusPolling = false, isChatPolling = false;
        
        let map;
        let nodeMarkers = {};
        let nodeMarkersMeta = {};
        let lastNodesSignature = '';
        let lastPositionsSignature = '';
        const acknowledgedSosNodes = new Set();
        let activeSosNodeId = null;
        let autoFitEnabled = true; // Flag to control map auto-zoom
        let gbMapFocus = null;      // [lat, lon] that "Map It" asked for, applied once the map exists
        const POLLING_INTERVAL = window.GB_MAP_CFG.pollingInterval;
        const csrfToken = window.GB_MAP_CFG.csrfToken;
        const CHAT_POLLING_INTERVAL = window.GB_MAP_CFG.chatPollingInterval;
        const STALE_NODE_MINUTES = window.GB_MAP_CFG.staleNodeMinutes;
        const STALE_NODE_SECONDS = Math.max(0, Number(STALE_NODE_MINUTES)) * 60;
        const NODE_SCOPE_LIVE = 'live';
        const NODE_SCOPE_ALL = 'all';
        let chatCursor = 0;
        let subscribersMtime = 0;
        let chatSubscribersMtime = 0;
        let nodesEtag = '';
        let nodeListScope = NODE_SCOPE_LIVE;
        let dashboardEtag = '';
        let chatEtag = '';
        let chatTempGroupsToken = '';
        let lastFetchedTempGroups = [];
        const CHAT_GROUP_CHANNEL = '__CHANNEL__';
        let selectedChatGroup = '';
        let chatGroupSignature = '';
        let chatStreamSource = null;
        let chatStreamRetryTimer = null;
        let chatStreamConnected = false;
        const CHAT_STREAM_ENABLED = false;
        const CHAT_STREAM_TIMEOUT_MS = 20000;
        const CHAT_STREAM_RETRY_MS = 1500;
        const MAX_BACKOFF_MS = 30000;
        let statusBackoffMs = 0;
        let chatBackoffMs = 0;
        let statusPollTimer = null;
        let chatPollTimer = null;
        let statusPollInFlight = false;
        let chatPollInFlight = false;
        let updatePageInFlight = null;
        let updateDashboardInFlight = null;
        let updateChatInFlight = null;
        let mapUsersTableEtag = '';
        let mapUsersFetchInFlight = null;
        const opsNotesDraftByNode = new Map();
        const GATEWAY_LAT = window.GB_MAP_CFG.gatewayLat;
        const GATEWAY_LON = window.GB_MAP_CFG.gatewayLon;
        L.Icon.Default.imagePath = '/map-items/';
        // Connection watch: the time of the last good answer from the server, and whether the
        // login was lost. A banner says so when this page stops updating (see gbCheckStale).
        const gbConn = { lastOk: Date.now(), authLost: false, dash: null, visibleSince: Date.now() };
        const GB_STALE_MS = Math.max(30000, 3 * POLLING_INTERVAL);
        // ===== panel_src/map_app/01-dashboard.js =====
        async function updateDashboardData() {
            if (updateDashboardInFlight) {
                return updateDashboardInFlight;
            }
            const requestPromise = (async () => {
                try {
                    const requestHeaders = {};
                    if (dashboardEtag) {
                        requestHeaders['If-None-Match'] = dashboardEtag;
                    }
                    const response = await fetch('/map-items/api_get_dashboard.php', { headers: requestHeaders });
                    if (response.status === 401 || response.status === 403) {
                        gbConn.authLost = true;
                        gbCheckStale();
                        return false;
                    }
                    // Any other answer says nothing about the login: the "not updating" warning covers it.
                    gbConn.authLost = false;
                    if (response.ok || response.status === 304) {
                        gbConn.lastOk = Date.now();
                    }
                    const responseEtag = response.headers.get('ETag');
                    if (responseEtag) {
                        dashboardEtag = responseEtag;
                    }
                    if (response.status === 304) {
                        return true;
                    }
                    if (!response.ok) {
                        console.error('Failed to fetch dashboard data');
                        return false;
                    }
                    const data = await response.json();
                    gbConn.dash = data;
                    if (Array.isArray(data.leds)) gbRenderLeds(data.leds);
                    const clockBox = document.getElementById('gb-clock-warning');
                    if (clockBox && 'clock_warning' in data) {
                        if (clockBox.textContent !== (data.clock_warning || '')) clockBox.textContent = data.clock_warning || '';
                        clockBox.hidden = !data.clock_warning;
                    }
                    const details = data.readiness && data.readiness.details;
                    const detailBox = document.getElementById('gb-readiness-details');
                    if (detailBox && details) {
                        const rows = details.lines.map(line => {
                            const p = document.createElement('p');
                            p.className = 'text-sm text-slate-300';
                            p.textContent = line;
                            return p;
                        });
                        if (details.issues.length) {
                            const warning = document.createElement('p');
                            warning.className = 'text-red-300 font-bold';
                            warning.textContent = 'DEGRADED · ' + details.issues.join(' · ');
                            rows.unshift(warning);
                        }
                        detailBox.replaceChildren(...rows);
                    }
                    if (data.weather_alerts_active) gbRenderWxAlerts(data.weather_alerts_active);

                // 1. Update System Health Panel
                const healthContainer = document.getElementById('system-health-body');
                if (healthContainer) {
                    const health = data.system_health;
                    const restartCount = Number.isFinite(Number(health.dispatcher_restart_count))
                        ? Number(health.dispatcher_restart_count)
                        : 0;
                    const serviceResult = String(health.dispatcher_result || 'unknown');
                    const execCode = String(health.dispatcher_exec_code || 'n/a');
                    const execStatus = String(health.dispatcher_exec_status || 'n/a');
                    const subState = String(health.dispatcher_sub_state || 'unknown');
                    const serviceMetaAvailable = (
                        restartCount > 0 ||
                        serviceResult !== 'unknown' ||
                        subState !== 'unknown' ||
                        execCode !== 'n/a' ||
                        execStatus !== 'n/a'
                    );
                    const serviceMetaHtml = serviceMetaAvailable ? `
                        <p class="flex items-center"><span class="font-bold ${restartCount > 0 ? 'status-warn' : 'status-ok'} mr-3 text-lg">●</span> Restarts: ${restartCount} | Result: ${escapeHTML(serviceResult)} | SubState: ${escapeHTML(subState)}</p>
                        <p class="flex items-center"><span class="font-bold ${execCode === '0' ? 'status-ok' : 'status-warn'} mr-3 text-lg">●</span> Exec: code=${escapeHTML(execCode)} status=${escapeHTML(execStatus)}</p>
                    ` : '';
                    const lastException = String(health.dispatcher_last_exception || '');
                    const lastExceptionSource = String(health.dispatcher_last_exception_source || '');
                    const lastExceptionTime = String(health.dispatcher_last_exception_time || '');
                    const exceptionMeta = [lastExceptionSource, lastExceptionTime].filter(Boolean).join(' @ ');
                    const alerts = Array.isArray(health.alerts) ? health.alerts : [];
                    const alertsHtml = alerts.length
                        ? `<div class="mt-3 space-y-1">${alerts.map((alert) => {
                            const level = String((alert && alert.level) || 'warn').toLowerCase();
                            const levelClass = level === 'critical' ? 'text-red-300' : (level === 'warn' ? 'text-yellow-300' : 'text-blue-300');
                            const msg = escapeHTML(String((alert && alert.message) || ''));
                            const code = escapeHTML(String((alert && alert.code) || ''));
                            return `<p class="text-xs ${levelClass}">[${code}] ${msg}</p>`;
                        }).join('')}</div>`
                        : '<p class="text-xs text-slate-500 mt-2">No active dispatcher alerts.</p>';
                    healthContainer.innerHTML = `
                        <p class="flex items-center"><span class="font-bold ${health.dispatcher_active ? 'status-ok' : 'status-fail'} mr-3 text-lg">●</span> Dispatcher Service is ${health.dispatcher_active ? 'ACTIVE' : 'INACTIVE or FAILED'}</p>
                        ${serviceMetaHtml}
                        <p class="flex items-center"><span class="font-bold ${health.radio_connected === null ? 'status-unknown' : (health.radio_connected ? 'status-ok' : 'status-fail')} mr-3 text-lg">●</span> Radio: ${health.radio_connected === null ? 'not known (dispatcher not running)' : (health.radio_connected ? 'connected' : 'NOT connected')}</p>
                        <p class="flex items-center"><span class="font-bold ${health.weather_fetcher_ok ? 'status-ok' : 'status-warn'} mr-3 text-lg">●</span> Weather Fetcher Cron (Last run: ${health.weather_fetcher_last_run})</p>
                        <p class="flex items-center"><span class="font-bold ${health.email_processor_ok ? 'status-ok' : 'status-warn'} mr-3 text-lg">●</span> Email Processor Cron (Last run: ${health.email_processor_last_run})</p>
                        <p class="text-xs ${lastException ? 'text-yellow-300' : 'text-slate-500'}">Last exception: ${lastException ? escapeHTML(lastException) : 'none'}${exceptionMeta ? ` <span class="text-slate-500">(${escapeHTML(exceptionMeta)})</span>` : ''}</p>
                        ${alertsHtml}
                    `;
                }

                // 2. Update Weather & Alerts Panel
                const weatherContainer = document.getElementById('weather-card');
                if (weatherContainer) {
                    const weather = data.weather_info || {};
                    const stationLabel = weather.station_id ? `&middot; Station ${escapeHTML(String(weather.station_id))}` : '';
                    const staleLabel = weather.stale ? '<span class="ml-2 font-semibold">STALE</span>' : '';
                    const updatedClass = weather.stale ? 'text-red-400' : 'text-slate-500';
                    const tempLabel = escapeHTML(String(weather.temperature_f ?? 'N/A'));
                    const humidityLabel = escapeHTML(String(weather.humidity ?? 'N/A'));
                    const updatedLabel = escapeHTML(String(weather.last_update || 'n/a'));
                    const forecastSummary = escapeHTML(String(weather.forecast_summary || 'No forecast data available.'));
                    const sunMoon = Array.isArray(weather.sun_moon) ? weather.sun_moon : [];
                    const smLine = (kind) => sunMoon.filter((i) => String(i[0]).startsWith(kind)).map((i) => escapeHTML(`${i[0]} ${i[1]}`)).join(' &middot; ');
                    const sunMoonHtml = sunMoon.length ? `
                        <div class="mt-4" id="weather-sun-moon">
                            <h3 class="font-semibold text-lg text-amber-300">Sun &amp; Moon Today</h3>
                            <p class="text-slate-300 mt-1">&#9728;&#65038; ${smLine('Sun')}</p>
                            <p class="text-slate-300">&#9790; ${smLine('Moon') || 'No moonrise or moonset today'}</p>
                        </div>` : '';
                    const activeList = Array.isArray(weather.active_alerts) ? weather.active_alerts : null;
                    const wxItems = data.weather_alerts_active && Array.isArray(data.weather_alerts_active.alerts) ? data.weather_alerts_active.alerts : null;
                    // Each alert opens its full text (wx_alert_popup.js).
                    const alertSummary = wxItems
                        ? (wxItems.length ? wxItems.map((a) => `<button type="button" class="gb-wx-link" data-wx-alert="${escapeHTML(String(a.key || ''))}" title="Show the full alert">${escapeHTML(String(a.headline || ''))}</button>`).join('<br>') : 'No active alerts.')
                        : activeList
                        ? (activeList.length ? activeList.map((h) => escapeHTML(String(h))).join('<br>') : 'No active alerts.')
                        : escapeHTML(String(weather.active_alert || 'No active alerts.'));
                    weatherContainer.innerHTML = `
                        <h2 class="text-2xl font-bold mb-4 text-slate-100">Weather & Alerts</h2>
                        <div>
                            <h3 class="font-semibold text-lg text-blue-400">Current Weather</h3>
                            <p class="text-slate-300 mt-1">Temp: <span class="font-medium text-slate-100">${tempLabel}&deg;F</span>, Humidity: <span class="font-medium text-slate-100">${humidityLabel}% RH</span></p>
                            <p class="text-xs mt-2 ${updatedClass}">Updated: ${updatedLabel} ${stationLabel} ${staleLabel}</p>
                        </div>
                        <div class="mt-4">
                            <h3 class="font-semibold text-lg text-cyan-400">Forecast</h3>
                            <p class="text-slate-300 mt-1">${forecastSummary}</p>
                        </div>${sunMoonHtml}
                        <div class="mt-4">
                            <h3 class="font-semibold text-lg text-yellow-400">Active Weather Alerts</h3>
                            <p class="text-slate-300 mt-1">${alertSummary}</p>
                        </div>
                    `;
                }

                // 3. Update System Metrics Panel
                const metricsContainer = document.getElementById('metrics-body');
                if (metricsContainer) {
                    const metrics = data.metrics || {};
                    const mv = (v) => (v === undefined || v === null || v === '') ? '—' : v;  // no data is not 0
                    const mb = (v) => (typeof v === 'number') ? formatBytes(v) : '—';
                    const secs = (v) => {
                        if (typeof v !== 'number') return '—';
                        if (v < 90) return `${Math.round(v)} s`;
                        if (v < 5400) return `${Math.round(v / 60)} min`;
                        return `${Math.round(v / 3600)} h`;
                    };
                    const row = (label, value) => `<dt>${label}</dt><dd>${value}</dd>`;
                    metricsContainer.classList.toggle('opacity-60', !!data.metrics_stale);
                    metricsContainer.innerHTML = `${data.metrics_stale ? '<p class="text-xs text-amber-300 mb-1">Last known values: the dispatcher is not running.</p>' : ''}
                        <dl class="gb-kv">
                        ${row('Subscribers', mv(metrics.subscribers_count))}
                        ${row('Active SOS', mv(metrics.active_sos_count))}
                        ${row('Commands waiting', mv(metrics.command_backlog_count))}
                        ${row('Oldest waiting command', secs(metrics.command_oldest_age_seconds))}
                        ${row('Failed commands', mv(metrics.command_dead_letter_count))}
                        ${row('Radio send / command queue', `${mv(metrics.send_queue_depth)} / ${mv(metrics.command_queue_depth)}`)}
                        ${row('Database size', `${mb(metrics.db_total_bytes)} <span class="text-slate-500 text-xs">(log ${mb(metrics.db_wal_bytes)})</span>`)}
                        ${row('Dispatcher figures from', secs(metrics.dispatcher_state_age_seconds) === '—' ? '—' : secs(metrics.dispatcher_state_age_seconds) + ' ago')}
                        </dl>
                    `;
                }

                // 4. SOS tab: history list, tab badge (found by id; position-based lookups broke when cards moved)
                const sosLogContent = document.getElementById('sos-log-list');
                const sosTime = (log) => { const t = Date.parse(log.timestamp || ''); return Number.isNaN(t) ? 0 : t; };
                const sosLog = Array.isArray(data.sos_log)
                    ? data.sos_log.slice().sort((a, b) => (sosTime(b) - sosTime(a)) || (Number(b.id) - Number(a.id)))
                    : [];
                if (sosLogContent) {
                    if (sosLog.length > 0) {
                        sosLogContent.innerHTML = sosLog.map((log) => {
                            const info = log.user_info || {};
                            const when = log.timestamp ? new Date(log.timestamp).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : '';
                            const phone = info.phone_1 ? ` · ${escapeHTML(String(info.phone_1))}` : '';
                            const msg = log.message_payload ? `<p class="text-sm text-slate-300 mt-1">"${escapeHTML(String(log.message_payload))}"</p>` : '';
                            return `
                                <div class="${log.active ? 'bg-red-900/40 border border-red-500/40' : 'bg-black/20'} p-4 rounded-lg">
                                    <div class="flex justify-between items-center mb-1 gap-2">
                                        <span class="font-bold text-red-300">${log.drill ? '[TEST DRILL] ' : ''}SOS #${Number(log.id)}: ${escapeHTML(String(log.sos_type || 'GENERAL'))}${log.active ? ' <span class="text-yellow-300 text-sm">(active)</span>' : ''}</span>
                                        <span class="text-sm text-slate-400">${escapeHTML(when)} <a href="?view=report&amp;sos=${Number(log.id)}" target="_blank" rel="noopener" class="underline ml-2">Report</a></span>
                                    </div>
                                    <p class="text-sm">From <b>${escapeHTML(String(info.name || 'N/A'))}</b> <span class="font-mono text-slate-400">${escapeHTML(String(log.node_id || ''))}</span>${phone}</p>
                                    ${msg}
                                </div>`;
                        }).join('');
                    } else {
                        sosLogContent.innerHTML = '<p class="text-slate-500">The SOS log is empty.</p>';
                    }
                }
                const sosBadge = document.getElementById('sos-tab-badge');
                if (sosBadge && Array.isArray(data.active_sos_list)) {
                    const activeCount = data.active_sos_list.length;
                    sosBadge.textContent = String(activeCount);
                    sosBadge.style.display = activeCount > 0 ? '' : 'none';
                }
                {
                    const adminClearForm = document.getElementById('admin-clear-sos-form');
                    if (adminClearForm && formToSubmit !== adminClearForm) {
                        const clearButton = adminClearForm.querySelector('button');
                        const nodeIdInput = adminClearForm.querySelector('input[name="node_id"]');
                        const incident = (data.active_sos_list || [])[0];
                        const id = Number(incident && incident.incident_id);
                        adminClearForm.elements.incident_id.value = id > 0 ? id : '';
                        clearButton.textContent = id > 0 ? 'Clear SOS #' + id : 'Admin Clear Active SOS';
                        if (data.active_sos_node_id && id > 0) {
                            nodeIdInput.value = data.active_sos_node_id;
                            clearButton.disabled = false;
                            clearButton.classList.remove('btn-secondary');
                            clearButton.classList.add('btn-red');
                            clearButton.title = 'Triggers the full stand-down protocol for this SOS.';
                        } else {
                            nodeIdInput.value = '';
                            clearButton.disabled = true;
                            clearButton.classList.remove('btn-red');
                            clearButton.classList.add('btn-secondary');
                            clearButton.title = 'No active SOS detected.';
                        }
                    }
                }
                    return true;
                } catch (error) {
                    gbConn.authLost = false;  // network error: unknown login state, shown as "not updating"
                    console.error('Error updating dashboard data:', error);
                    return false;
                }
            })();
            updateDashboardInFlight = requestPromise;
            try {
                return await requestPromise;
            } finally {
                if (updateDashboardInFlight === requestPromise) {
                    updateDashboardInFlight = null;
                }
            }
        }

        // Health lights under the title (map-items/health_leds.php decides them; this only draws).
        // Phones: label each cell of a gb-stack table with its column heading (shown when rows stack).
        function gbLabelStackTable(table) {
            const heads = Array.from(table.querySelectorAll('thead tr:last-child th')).map(th => th.textContent.trim());
            table.querySelectorAll('tbody tr').forEach((tr) => {
                let col = 0;
                Array.from(tr.children).forEach((td) => {
                    const span = parseInt(td.getAttribute('colspan') || '1', 10) || 1;
                    if (span === 1 && heads[col] && !td.hasAttribute('data-label')) td.setAttribute('data-label', heads[col]);
                    col += span;
                });
            });
        }
        document.querySelectorAll('table.gb-stack').forEach((table) => {
            gbLabelStackTable(table);
            const body = table.tBodies[0];
            if (body) new MutationObserver(() => gbLabelStackTable(table)).observe(body, { childList: true });
        });

        // Active weather alerts under the lights; same markup as gb_active_weather_alerts_html().
        function gbRenderWxAlerts(wx) {
            const box = document.getElementById('gb-active-alerts');
            if (!box) return;
            const alerts = Array.isArray(wx.alerts) ? wx.alerts : [];
            box.hidden = alerts.length === 0;
            const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
            const title = el('div', 'gb-wx-title', `Active weather alerts (${alerts.length})`);
            if (wx.nws_age_min !== null && wx.nws_age_min > 20) {
                title.append(' ', el('span', 'gb-wx-stale', `NWS list last updated ${wx.nws_age_min} min ago`));
            }
            const list = el('ul');
            alerts.forEach((a) => {
                const li = el('li', 'gb-wx gb-wx-' + (['bad', 'warn', 'info'].includes(a.level) ? a.level : 'info'));
                if (a.key) { li.dataset.wxAlert = a.key; li.setAttribute('role', 'button'); li.tabIndex = 0; li.title = 'Show the full alert'; }  // wx_alert_popup.js
                li.append(el('span', 'gb-wx-event', a.event || 'Alert'));
                if (a.until) li.append(el('span', 'gb-wx-until', a.until));
                if (a.source) li.append(el('span', 'gb-wx-src', a.source));
                if (a.times) li.append(el('span', 'gb-wx-until', a.times));
                li.append(el('span', 'gb-wx-headline', a.headline));
                list.append(li);
            });
            box.replaceChildren(...(alerts.length ? [title, list] : []));
        }

        function gbRenderLeds(leds) {
            const bar = document.getElementById('gb-health-leds');
            if (!bar) return;
            const words = { ok: 'OK', warn: 'warning', bad: 'problem', off: 'not in use' };
            leds.forEach((l) => {
                let el = bar.querySelector(`[data-led="${CSS.escape(String(l.key))}"]`);
                if (!el) {
                    el = document.createElement('button');
                    el.type = 'button';
                    el.dataset.led = l.key;
                    el.innerHTML = '<span class="gb-led-label"><span class="gb-led-dot" aria-hidden="true"></span><span class="gb-led-name"><span class="gb-led-long"></span><span class="gb-led-short" aria-hidden="true"></span></span></span><span class="gb-led-value"></span><span class="gb-sr"></span>';
                    bar.appendChild(el);
                }
                const cls = 'gb-led gb-led-' + l.state;
                if (el.className !== cls) el.className = cls;
                el.dataset.tabTarget = l.tab || 'status';
                el.dataset.elTarget = l.target || '';
                el.title = l.detail || '';
                el.querySelector('.gb-led-long').textContent = l.label;
                el.querySelector('.gb-led-short').textContent = l.short || l.label;
                el.querySelector('.gb-led-value').textContent = l.value;
                el.querySelector('.gb-sr').textContent = '(' + (words[l.state] || l.state) + ')';
            });
        }
        document.getElementById('gb-health-leds')?.addEventListener('click', (e) => {
            const led = e.target.closest('.gb-led');
            if (!led) return;
            const tabBtn = document.querySelector(`.tab-button[data-tab="${CSS.escape(led.dataset.tabTarget || 'status')}"]`);
            if (tabBtn && !tabBtn.classList.contains('active')) {
                tabBtn.click();
                if (!tabBtn.classList.contains('active')) return;  // stayed: unsaved settings
            }
            const target = led.dataset.elTarget && document.getElementById(led.dataset.elTarget);
            if (target) setTimeout(() => target.scrollIntoView({ behavior: 'smooth', block: 'start' }), 60);
        });

        function gbCheckStale() {
            const banner = document.getElementById('gb-stale-banner');
            if (!banner) return;
            const since = Date.now() - gbConn.lastOk;
            const settling = Date.now() - gbConn.visibleSince < 15000;  // just came back to this tab
            const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
            let html = '';
            let amber = false;
            if (gbConn.authLost) {
                html = '⛔ <strong>Session expired: this page is NOT updating.</strong> New SOS alerts will not appear here. '
                    + '<a href="/map.php">Sign in again</a>';
            } else if (since > GB_STALE_MS && !settling) {
                const mins = Math.floor(since / 60000);
                html = `⛔ <strong>NOT UPDATING since ${clock(gbConn.lastOk)}</strong> (${mins < 1 ? 'under a minute' : mins + ' min'}). `
                    + 'Check this computer\'s network and the gateway server. What this page shows may be out of date, including SOS alerts.';
            } else if (gbConn.dash && gbConn.dash.system_health && gbConn.dash.system_health.dispatcher_active === false) {
                const age = Number(gbConn.dash.system_health.dispatcher_last_update_age_seconds);
                html = '⚠️ <strong>Gateway service is not running</strong>'
                    + (Number.isFinite(age) ? ` (no update for ${Math.max(1, Math.round(age / 60))} min)` : '')
                    + ': radio messages and new SOS alerts are not being received. (Expected for a few minutes during a radio firmware update.)';
                amber = true;
            }
            banner.classList.toggle('gb-amber', amber);
            if (banner.innerHTML !== html) banner.innerHTML = html;
            banner.hidden = !html;
            // lost contact with the server: the lights show old news, so dim them
            document.getElementById('gb-health-leds')?.classList.toggle('gb-leds-stale', !!html && !amber);
        }
        // Keep checking the server on every tab (not only Status/SOS), so the warning, the SOS badge
        // and the alert banner stay current wherever the admin is. Unchanged data costs a 304.
        setInterval(() => {
            if (document.hidden || isStatusPolling) return;
            updateDashboardData().catch(() => {});
        }, Math.max(POLLING_INTERVAL, 10000));
        setInterval(gbCheckStale, 5000);
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) {
                gbConn.visibleSince = Date.now();
                updateDashboardData().catch(() => {});
            }
        });

        // ===== panel_src/map_app/02-polling.js =====
        // --- ROBUST POLLING LOGIC ---
        function startStatusPolling() {
            if (isStatusPolling) return;
            isStatusPolling = true;
            statusBackoffMs = POLLING_INTERVAL;
            pollStatusData();
        }

        function startChatPolling() {
            if (isChatPolling) return;
            isChatPolling = true;
            chatBackoffMs = CHAT_POLLING_INTERVAL;
            if (CHAT_STREAM_ENABLED) {
                startChatStream();
            }
            pollChatData();
        }

        function stopStatusPolling() {
            isStatusPolling = false;
            if (statusPollTimer) {
                clearTimeout(statusPollTimer);
                statusPollTimer = null;
            }
        }

        function stopChatPolling() {
            isChatPolling = false;
            if (chatPollTimer) {
                clearTimeout(chatPollTimer);
                chatPollTimer = null;
            }
            stopChatStream();
        }

        function scheduleStatusPoll(delayMs) {
            const nextDelay = Math.max(POLLING_INTERVAL, Number(delayMs) || POLLING_INTERVAL);
            if (statusPollTimer) {
                clearTimeout(statusPollTimer);
            }
            statusPollTimer = setTimeout(pollStatusData, nextDelay);
        }

        function scheduleChatPoll(delayMs) {
            const nextDelay = Math.max(CHAT_POLLING_INTERVAL, Number(delayMs) || CHAT_POLLING_INTERVAL);
            if (chatPollTimer) {
                clearTimeout(chatPollTimer);
            }
            chatPollTimer = setTimeout(pollChatData, nextDelay);
        }

        async function pollStatusData() {
            if (!isPollingActive) {
                isStatusPolling = false;
                return;
            }
            if (statusPollInFlight) {
                scheduleStatusPoll(statusBackoffMs || POLLING_INTERVAL);
                return;
            }
            statusPollInFlight = true;
            let ok = false;
            try {
                const pageOk = await updatePageData();
                const dashOk = await updateDashboardData();
                ok = !!pageOk && !!dashOk;
            } catch (error) {
                console.error("Polling error:", error);
            } finally {
                statusPollInFlight = false;
                if (!isPollingActive || !isStatusPolling) {
                    return;
                }
                statusBackoffMs = ok
                    ? POLLING_INTERVAL
                    : Math.min(MAX_BACKOFF_MS, Math.max(POLLING_INTERVAL, (statusBackoffMs || POLLING_INTERVAL) * 2));
                scheduleStatusPoll(statusBackoffMs);
            }
        }

        async function pollChatData() {
            if (!isPollingActive) {
                isChatPolling = false;
                stopChatStream();
                return;
            }
            if (chatPollInFlight) {
                scheduleChatPoll(chatBackoffMs || CHAT_POLLING_INTERVAL);
                return;
            }
            chatPollInFlight = true;
            let ok = true;
            try {
                if (CHAT_STREAM_ENABLED) {
                    if (!chatStreamSource && !chatStreamRetryTimer) {
                        startChatStream();
                    }
                } else {
                    ok = await updateChat();
                }
            } catch (error) {
                console.error("Chat polling error:", error);
                ok = false;
            } finally {
                chatPollInFlight = false;
                if (!isPollingActive || !isChatPolling) {
                    return;
                }
                chatBackoffMs = ok
                    ? CHAT_POLLING_INTERVAL
                    : Math.min(MAX_BACKOFF_MS, Math.max(CHAT_POLLING_INTERVAL, (chatBackoffMs || CHAT_POLLING_INTERVAL) * 2));
                scheduleChatPoll(chatBackoffMs);
            }
        }

        // ===== panel_src/map_app/03-formatting-and-ops-notes.js =====
        // --- UTILITY FUNCTIONS ---
        function escapeHTML(str) {
            if (typeof str !== 'string') return '';
            return str.replace(/[&<>"']/g, tag => ({
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#39;'
            } [tag] || tag));
        }

        function normalizeOpsNotesValue(value) {
            if (value === null || value === undefined) return '';
            return String(value);
        }

        function getOpsNotesDraftValue(nodeId, fallbackValue) {
            const key = String(nodeId || '');
            if (key && opsNotesDraftByNode.has(key)) {
                return normalizeOpsNotesValue(opsNotesDraftByNode.get(key));
            }
            return normalizeOpsNotesValue(fallbackValue);
        }

        function renderOpsNotesEditorHtml(nodeId, currentValue) {
            const safeNode = String(nodeId || '');
            const value = getOpsNotesDraftValue(safeNode, currentValue);
            return `
                <div class="ops-notes-editor" data-node-id="${escapeHTML(safeNode)}">
                    <textarea class="ops-notes-input" rows="4" placeholder="Add or update Ops Notes...">${escapeHTML(value)}</textarea>
                    <div class="ops-notes-actions">
                        <button type="button" class="ops-notes-save-btn">Save Ops Notes</button>
                        <span class="ops-notes-status" aria-live="polite"></span>
                    </div>
                </div>
            `;
        }

        function selectorEscape(value) {
            const raw = String(value || '');
            if (typeof CSS !== 'undefined' && CSS && typeof CSS.escape === 'function') {
                return CSS.escape(raw);
            }
            return raw.replace(/[^a-zA-Z0-9_-]/g, '\\$&');
        }

        function setOpsNotesStatus(nodeId, statusClass, message) {
            const key = String(nodeId || '');
            if (!key) return;
            const selectorNode = selectorEscape(key);
            document.querySelectorAll(`.ops-notes-editor[data-node-id="${selectorNode}"] .ops-notes-status`).forEach((el) => {
                el.classList.remove('ok', 'err');
                if (statusClass) {
                    el.classList.add(statusClass);
                }
                el.textContent = message || '';
            });
        }

        function updateLocalOpsNotesCache(nodeId, value) {
            const key = String(nodeId || '');
            if (!key) return;
            const normalized = normalizeOpsNotesValue(value);
            opsNotesDraftByNode.delete(key);
            if (lastFetchedSubscribers[key] && typeof lastFetchedSubscribers[key] === 'object') {
                lastFetchedSubscribers[key].ops_notes = normalized;
            } else {
                lastFetchedSubscribers[key] = { ops_notes: normalized };
            }
            const selectorNode = selectorEscape(key);
            document.querySelectorAll(`.ops-notes-editor[data-node-id="${selectorNode}"] .ops-notes-input`).forEach((el) => {
                if (document.activeElement !== el) {
                    el.value = normalized;
                }
            });
        }

        async function saveOpsNotesForNode(nodeId, notesValue, buttonEl) {
            const key = String(nodeId || '').trim();
            if (!key) {
                return { success: false, message: 'Node ID is required.' };
            }
            const formData = new FormData();
            formData.append('ajax', 'true');
            formData.append('action', 'update_ops_notes');
            formData.append('node_id', key);
            formData.append('ops_notes', notesValue);
            formData.append('csrf_token', csrfToken);

            const originalText = buttonEl ? buttonEl.textContent : '';
            if (buttonEl) {
                buttonEl.disabled = true;
                buttonEl.textContent = 'Saving...';
            }

            try {
                const response = await fetch(window.location.href, { method: 'POST', body: formData });
                if (!response.ok) {
                    return { success: false, message: `Save failed (${response.status})` };
                }
                const payload = await response.json();
                if (!payload || !payload.success) {
                    return { success: false, message: (payload && payload.message) ? String(payload.message) : 'Save failed.' };
                }
                return {
                    success: true,
                    message: String(payload.message || 'Ops Notes saved.'),
                    ops_notes: normalizeOpsNotesValue(payload.ops_notes)
                };
            } catch (error) {
                console.error('Failed to save Ops Notes:', error);
                return { success: false, message: 'Network error while saving Ops Notes.' };
            } finally {
                if (buttonEl) {
                    buttonEl.disabled = false;
                    buttonEl.textContent = originalText || 'Save Ops Notes';
                }
            }
        }

        function formatBytes(bytes) {
            const value = Number(bytes);
            if (!Number.isFinite(value) || value <= 0) return '0 B';
            const units = ['B', 'KB', 'MB', 'GB', 'TB'];
            const idx = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
            const size = value / Math.pow(1024, idx);
            return `${size.toFixed(size >= 10 || idx === 0 ? 0 : 1)} ${units[idx]}`;
        }

        function formatTimestamp(timestamp) {
            if (!timestamp) return '<span class="text-slate-500">Unknown</span>';
            const months = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];
            // The timestamp from PHP is in seconds, JavaScript Date needs milliseconds.
            const date = new Date(timestamp * 1000);
            const hours = String(date.getHours()).padStart(2, '0');
            const minutes = String(date.getMinutes()).padStart(2, '0');
            const day = String(date.getDate()).padStart(2, '0');
            const month = months[date.getMonth()];
            const year = String(date.getFullYear()).slice(-2);
            return `${hours}:${minutes} ${day}${month}${year}`;
        }

        function formatRelativeAge(timestamp) {
            if (!timestamp) return '';
            const ts = Number(timestamp);
            if (!Number.isFinite(ts)) return '';
            const now = Math.floor(Date.now() / 1000);
            const diff = Math.max(0, now - ts);
            if (diff < 60) return `${diff}s ago`;
            if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
            if (diff < 86400) return `${Math.round(diff / 3600)}h ago`;
            return `${Math.round(diff / 86400)}d ago`;
        }

        function parseCoord(value, min, max) {
            if (value === null || value === undefined) return null;
            const raw = String(value).trim();
            if (raw === '') return null;
            const num = Number(raw);
            if (!Number.isFinite(num) || num < min || num > max) return null;
            return num;
        }

        function formatCoord(value, min, max, digits = 5) {
            const num = parseCoord(value, min, max);
            return num === null ? '—' : num.toFixed(digits);
        }

        function getPreferredCoords(node) {
            if (!node || typeof node !== 'object') return null;
            const addrLat = parseCoord(node.address_lat, -90, 90);
            const addrLon = parseCoord(node.address_lon, -180, 180);
            const addrValid = addrLat !== null && addrLon !== null;
            const useAddr = !!node.use_address_coords;
            if (useAddr && addrValid) {
                return { lat: addrLat, lon: addrLon, source: 'address' };
            }
            const meshLat = parseCoord(node.latitude, -90, 90);
            const meshLon = parseCoord(node.longitude, -180, 180);
            const meshValid = meshLat !== null && meshLon !== null;
            if (meshValid) {
                return { lat: meshLat, lon: meshLon, source: 'mesh' };
            }
            if (addrValid) {
                return { lat: addrLat, lon: addrLon, source: 'address' };
            }
            return null;
        }

        function getStaleBadge(timestamp) {
            if (!timestamp) return '<span class="last-heard-stale ml-2 text-xs text-slate-500">unknown</span>';
            const ts = Number(timestamp);
            if (!Number.isFinite(ts)) return '';
            if (STALE_NODE_SECONDS <= 0) return '';
            const now = Math.floor(Date.now() / 1000);
            const diff = Math.max(0, now - ts);
            if (diff >= STALE_NODE_SECONDS) {
                return '<span class="last-heard-stale ml-2 text-xs text-red-300">stale</span>';
            }
            return '';
        }

        function getSosRoleDisplay(node) {
            if (!node || typeof node !== 'object') {
                return { text: '', badgeClass: '' };
            }
            if (node.sos_role === 'SENDER') {
                return { text: 'Awaiting Response', badgeClass: 'bg-red-500/30 text-red-100 border border-red-400/40' };
            }
            if (node.sos_role === 'RESPONDER') {
                return { text: 'Responding', badgeClass: 'bg-green-500/30 text-green-100 border border-green-400/40' };
            }
            if (node.sos_role === 'ACKNOWLEDGER') {
                return { text: 'Acknowledged', badgeClass: 'bg-yellow-500/30 text-yellow-100 border border-yellow-300/40' };
            }
            return { text: '', badgeClass: '' };
        }

        function buildNodesSignature(nodes) {
            if (!Array.isArray(nodes)) return '';
            const parts = nodes.map(n => [
                n.node_id || '',
                n.lastHeard || '',
                n.sos || '',
                n.sos_role || '',
                n.name || '',
                n.latitude || '',
                n.longitude || '',
                n.address_lat || '',
                n.address_lon || '',
                n.use_address_coords ? 1 : 0,
                n.safety_timer ? `${n.safety_timer.due_at}:${n.safety_timer.overdue ? 1 : 0}` : ''
            ].join('|'));
            parts.sort();
            return `${subscribersMtime}|${parts.join(';')}`;
        }

        function buildPositionsSignature(nodes) {
            if (!Array.isArray(nodes)) return '';
            const parts = [];
            for (const n of nodes) {
                const coords = getPreferredCoords(n);
                if (coords) {
                    const lat = coords.lat.toFixed(5);
                    const lon = coords.lon.toFixed(5);
                    parts.push(`${n.node_id || ''}:${lat},${lon}:${n.sos ? 1 : 0}`);
                }
            }
            parts.sort();
            return parts.join('|');
        }

        function isAllNodeScope() {
            return nodeListScope === NODE_SCOPE_ALL;
        }

        function getNodesApiUrl() {
            return isAllNodeScope()
                ? '/map-items/api_get_nodes.php?include_all=1'
                : '/map-items/api_get_nodes.php';
        }

        function updateNodeScopeUi() {
            const titleEl = document.getElementById('node-list-title');
            const toggleBtn = document.getElementById('node-scope-toggle');
            if (titleEl) {
                titleEl.textContent = isAllNodeScope() ? 'All Nodes' : 'Live Nodes';
            }
            if (toggleBtn) {
                toggleBtn.textContent = isAllNodeScope() ? 'Show Live Nodes' : 'Show All Nodes';
            }
        }

        // ===== panel_src/map_app/04-map-and-live-data.js =====
        // --- MAP FUNCTIONS ---
        const TILE_RADIUS_MILES = 25;
        const EARTH_RADIUS_MILES = 3958.8;

        function getTileBounds(lat, lon, radiusMiles) {
            const latNum = Number(lat);
            const lonNum = Number(lon);
            const radiusNum = Number(radiusMiles);
            if (!Number.isFinite(latNum) || !Number.isFinite(lonNum) || !Number.isFinite(radiusNum) || radiusNum <= 0) {
                return null;
            }
            const latRad = latNum * Math.PI / 180;
            const angularRadius = radiusNum / EARTH_RADIUS_MILES;
            const latDelta = angularRadius * (180 / Math.PI);
            const lonDelta = angularRadius * (180 / Math.PI) / Math.cos(latRad);
            const south = latNum - latDelta;
            const north = latNum + latDelta;
            const west = lonNum - lonDelta;
            const east = lonNum + lonDelta;
            return L.latLngBounds([south, west], [north, east]);
        }
        const defaultIcon = new L.Icon.Default();
        const sosIcon = new L.Icon({
            iconUrl: '/map-items/marker-icon-red.png',
            shadowUrl: '/map-items/marker-shadow.png',
            iconSize: [25, 41],
            iconAnchor: [12, 41],
            popupAnchor: [1, -34],
            shadowSize: [41, 41]
        });

        // --- CORE LIVE DATA & UI UPDATE FUNCTIONS ---
        const sosBanner = document.getElementById('sos-banner');
        const sosBannerText = document.getElementById('sos-banner-text');

        async function updatePageData(forceFresh = false) {
            if (updatePageInFlight && !forceFresh) {
                return updatePageInFlight;
            }
            const requestPromise = (async () => {
                try {
                    const requestHeaders = {};
                    if (!forceFresh && nodesEtag) {
                        requestHeaders['If-None-Match'] = nodesEtag;
                    }
                    const response = await fetch(getNodesApiUrl(), { headers: requestHeaders });
                    const responseEtag = response.headers.get('ETag');
                    if (responseEtag) {
                        nodesEtag = responseEtag;
                    }
                    if (response.status === 304) {
                        return true;
                    }
                    if (!response.ok) {
                        console.error('Failed to fetch node data. Status:', response.status);
                        return false;
                    }
                    const payload = await response.json();
                    const nodes = payload && payload.nodes ? payload.nodes : payload;
                    if (!Array.isArray(nodes)) return false;
                    if (payload && typeof payload.subscribers_mtime === 'number') {
                        subscribersMtime = payload.subscribers_mtime;
                    }

                    const nodesSignature = buildNodesSignature(nodes);
                    if (nodesSignature === lastNodesSignature) {
                        if (map && Object.keys(nodeMarkers).length === 0 && nodes.length > 0) {
                            updateMapMarkers(nodes);
                        }
                        return true;
                    }
                    lastNodesSignature = nodesSignature;

                    const activeSosIds = new Set(nodes.filter(n => n.sos).map(n => n.incident_id || n.node_id));
                    acknowledgedSosNodes.forEach(nodeId => {
                        if (!activeSosIds.has(nodeId)) {
                            acknowledgedSosNodes.delete(nodeId);
                        }
                    });

                    updateNodeList(nodes);
                    updateSosBanner(nodes);
                    updateMapMarkers(nodes);
                    return true;

                } catch (error) {
                    console.error('Error fetching node data:', error);
                    return false;
                }
            })();
            updatePageInFlight = requestPromise;
            try {
                return await requestPromise;
            } finally {
                if (updatePageInFlight === requestPromise) {
                    updatePageInFlight = null;
                }
            }
        }

        function updateNodeList(nodes) {
            const mainNodeListBody = document.getElementById('node-list-body');
            const mainNodeListCount = document.getElementById('node-list-count');
            const sosNodeListBody = document.getElementById('sos-node-list-body');

            // Update main list on Status tab
            const nodesTabCount = document.getElementById('nodes-tab-count');
            if (nodesTabCount) {
                nodesTabCount.textContent = String(nodes.length);
                nodesTabCount.hidden = false;
            }
            if (mainNodeListBody && mainNodeListCount) {
                mainNodeListCount.textContent = nodes.length;
                updateNodeScopeUi();
                renderHierarchicalList(mainNodeListBody, nodes);
            }

            // Update filtered list on Actions tab
            if (sosNodeListBody) {
                const sosInvolvedNodes = nodes.filter(n => n.sos_role !== 'NONE');
                renderHierarchicalList(sosNodeListBody, sosInvolvedNodes, true);
            }
        }

        function renderHierarchicalList(tbodyElement, nodes, isSosOnly = false) {
            if (!nodes || nodes.length === 0) {
                const message = isSosOnly
                    ? 'No active SOS events or responders.'
                    : (isAllNodeScope() ? 'No node data available.' : 'No live node data available.');
                tbodyElement.innerHTML = `<tr><td colspan="7" class="p-8 text-center text-slate-500">${message}</td></tr>`;
                return;
            }

            const rows = [];
            let sosSenders = nodes.filter(n => n.sos_role === 'SENDER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
            let otherNodes = nodes.filter(n => n.sos_role !== 'SENDER');

            if (sosSenders.length === 0) {
                // No active SOS, sort normally by lastHeard
                otherNodes.sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                otherNodes.forEach(node => rows.push(generateNodeRow(node)));
            } else {
                // Active SOS exists, render hierarchically
                const participantMap = new Map();
                otherNodes.forEach(node => {
                    if (node.sos_parent) {
                        if (!participantMap.has(node.sos_parent)) {
                            participantMap.set(node.sos_parent, []);
                        }
                        participantMap.get(node.sos_parent).push(node);
                    }
                });

                sosSenders.forEach(sender => {
                    rows.push(generateNodeRow(sender));
                    if (sender.sos_message_payload) {
                        rows.push(generateMessageRow(sender.sos_message_payload));
                    }

                    const participants = participantMap.get(sender.node_id) || [];
                    const responders = participants.filter(p => p.sos_role === 'RESPONDER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                    const ackers = participants.filter(p => p.sos_role === 'ACKNOWLEDGER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));

                    responders.forEach(r => rows.push(generateNodeRow(r, 'pl-8')));
                    ackers.forEach(a => rows.push(generateNodeRow(a, 'pl-8')));
                });

                // On the main list, also show nodes not involved in any SOS
                if (!isSosOnly) {
                    const nonParticipants = otherNodes.filter(n => !n.sos_parent).sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                    if (nonParticipants.length > 0 && sosSenders.length > 0) {
                        rows.push(`<tr><td colspan="7" class="p-2 border-t-2 border-slate-700"></td></tr>`);
                    }
                    nonParticipants.forEach(node => rows.push(generateNodeRow(node)));
                }
            }
            tbodyElement.innerHTML = rows.join('');
        }

        function safetyTimerBadge(node) {
            const t = node && node.safety_timer;
            if (!t || !t.due_at) return '';
            const at = new Date(Number(t.due_at) * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
            const title = `Safety timer: ${Number(t.minutes) || '?'} min` + (t.note ? ` - ${t.note}` : '') +
                (t.overdue ? '. Ran out with no BACK: contact them.' : '. They send BACK when safe.');
            const cls = t.overdue ? 'bg-red-600 text-white' : 'bg-yellow-500/30 text-yellow-100 border border-yellow-300/40';
            return `<span class="inline-block rounded-full px-2 py-0.5 text-xs font-semibold ml-2 ${cls}" title="${escapeHTML(title)}">${escapeHTML(t.overdue ? `⏱ TIMER RAN OUT ${at}` : `⏱ back by ${at}`)}</span>`;
        }

        function generateNodeRow(node, indentClass = '') {
            let rowClass = 'hover:bg-black/20';
            if (node.sos_role === 'SENDER') rowClass = 'bg-red-900/50 font-bold';
            if (node.sos_role === 'RESPONDER') rowClass = 'bg-green-900/50';
            if (node.sos_role === 'ACKNOWLEDGER') rowClass = 'bg-yellow-900/50 text-slate-200';
            const sosRoleDisplay = getSosRoleDisplay(node);
            const sosRoleBadge = sosRoleDisplay.text
                ? `<span class="inline-block rounded-full px-2 py-0.5 text-xs font-semibold ml-2 ${sosRoleDisplay.badgeClass}">${escapeHTML(sosRoleDisplay.text)}</span>`
                : '';
            const lastHeardTs = node.lastHeard || '';
            const lastHeardAge = formatRelativeAge(lastHeardTs);
                if (lastHeardTs && STALE_NODE_SECONDS > 0) {
                    const now = Math.floor(Date.now() / 1000);
                    if ((now - Number(lastHeardTs)) >= STALE_NODE_SECONDS) {
                        rowClass += ' opacity-75';
                    }
                }
            let standDownForm = '';
            if (node.sos_role === 'SENDER') {
                standDownForm = `
                    <form method="POST" class="inline-block mr-2 stand-down-form">
                        <input type="hidden" name="csrf_token" value="${csrfToken}">
                        <input type="hidden" name="action" value="admin_clear_sos">
                        <input type="hidden" name="incident_id" value="${Number(node.incident_id) || 0}">
                        <input type="hidden" name="node_id" value="${escapeHTML(node.node_id)}">
                        <button type="submit" class="btn btn-red btn-sm" title="Clear this SOS alert.">STAND DOWN #${Number(node.incident_id) || 0}</button>
                    </form>
                `;
            }
            const sosIndicator = node.sos ? `<span class="inline-block bg-red-500 text-white font-bold rounded-full px-2 py-1 text-xs mr-2">🆘 ${escapeHTML(node.sos)}</span>` : '';
            const coords = getPreferredCoords(node);
            const hasPosition = !!coords;
            const locationButton = hasPosition ? `<button class="btn btn-secondary btn-sm location-btn" data-lat="${coords.lat}" data-lon="${coords.lon}">Map It</button>` : '';
            const position = hasPosition ? `${coords.lat.toFixed(4)}, ${coords.lon.toFixed(4)}` : '<span class="text-slate-600">N/A</span>';
            const staleBadge = getStaleBadge(lastHeardTs);
            return `
                <tr class="${rowClass}" data-last-heard="${escapeHTML(String(lastHeardTs))}">
                    <td class="p-3 font-mono ${indentClass}">${standDownForm}${sosIndicator}<button type="button" class="text-blue-400 hover:text-blue-300 open-dm-chat" data-node-id="${escapeHTML(node.node_id)}" data-node-name="${escapeHTML(node.name || node.node_id)}">${escapeHTML(node.node_id)}</button>${node.name ? `<span class="text-slate-400 font-sans ml-2">(${escapeHTML(node.name)})</span>` : ''} <button type="button" class="gb-mesh-node" data-node-id="${escapeHTML(node.node_id)}">Details</button>${sosRoleBadge}${safetyTimerBadge(node)}</td>
                    <td class="p-3 font-mono text-sm"><span class="last-heard" data-ts="${escapeHTML(String(lastHeardTs))}">${formatTimestamp(lastHeardTs)}</span><span class="last-heard-age ml-2 text-xs text-slate-400">${escapeHTML(lastHeardAge)}</span>${staleBadge}</td>
                    <td class="p-3">${escapeHTML(String(node.snr ?? ''))}</td>
                    <td class="p-3">${escapeHTML(String(node.hopsAway ?? ''))}</td>
                    <td class="p-1 font-mono text-xs rounded bg-slate-700 text-slate-300">${escapeHTML(node.role)}</td>
                    <td class="p-3 font-mono text-sm">${position}</td>
                    <td class="p-3">${locationButton}</td>
                </tr>`;
        }

        function generateMessageRow(message) {
            return `
                <tr class="bg-red-900/30">
                    <td colspan="7" class="p-3 text-red-200 text-left pl-8 text-sm border-t-2 border-red-500/50">
                        <strong>Message:</strong> ${escapeHTML(message)}
                    </td>
                </tr>`;
        }

        function updateSosBanner(nodes) {
            if (!sosBanner || !sosBannerText) return;
            activeSosNodeId = null; // Reset
            const activeSosNode = nodes.find(node => node.sos && !acknowledgedSosNodes.has(node.incident_id || node.node_id));

            if (activeSosNode) {
                activeSosNodeId = activeSosNode.incident_id || activeSosNode.node_id;
                const name = activeSosNode.full_name || activeSosNode.name || activeSosNode.node_id;
                sosBannerText.textContent = `🚨 ACTIVE ALERT #${Number(activeSosNode.incident_id)}: ${activeSosNode.sos} from ${name} 🚨 (open SOS tab)`;
                sosBanner.style.display = 'flex';
            } else {
                sosBanner.style.display = 'none';
            }
            gbKeepClearOfSosBanner();
        }
        // The red SOS banner is fixed at the top: push the page down by its height so the title
        // and the health lights stay visible (it is taller on phones, where it wraps).
        function gbKeepClearOfSosBanner() {
            const shown = sosBanner && sosBanner.style.display !== 'none';
            document.body.style.paddingTop = shown ? (sosBanner.offsetHeight + 12) + 'px' : '';
        }
        window.addEventListener('resize', gbKeepClearOfSosBanner);

        function updateMapMarkers(nodes) {
            if (!map) return;
            let nodesOnMap = new Set();
            let markersToBound = [];
            let positionsSignature = buildPositionsSignature(nodes);
            const positionsChanged = positionsSignature !== lastPositionsSignature;

            nodes.forEach(node => {
                const coords = getPreferredCoords(node);
                if (coords) {
                    const node_id = node.node_id;
                    const pos = [coords.lat, coords.lon];
                    nodesOnMap.add(node_id);
                    const sosRoleDisplay = getSosRoleDisplay(node);

                    if (autoFitEnabled) {
                        markersToBound.push(pos);
                    }

                    let addressHtml = '';
                    if (node.address && (node.address.street || node.address.city)) {
                        addressHtml = `<hr class="popup-hr"><strong>Address:</strong><br>${escapeHTML(node.address.street || '')}<br>${escapeHTML(node.address.city || '')}, ${escapeHTML(node.address.state || '')} ${escapeHTML(node.address.zip || '')}`;
                    }
                    const sosStatusHtml = sosRoleDisplay.text ? `<hr class="popup-hr"><strong>SOS Status:</strong> ${escapeHTML(sosRoleDisplay.text)}` : '';
                    const phones = [node.phone_1, node.phone_2].filter(Boolean).map(escapeHTML).join('<br>');
                    let phonesHtml = phones ? `<hr class="popup-hr"><strong>Phone:</strong><br>${phones}` : '';
                    let emailHtml = node.email ? `<hr class="popup-hr"><strong>Email:</strong> ${escapeHTML(node.email)}` : '';
                    let notesHtml = node.notes ? `<hr class="popup-hr"><strong>Notes:</strong><br><div style="max-height: 60px; overflow-y: auto;">${escapeHTML(node.notes)}</div>` : '';
                    const opsNotesHtml = `<hr class="popup-hr"><strong>Ops Notes:</strong>${renderOpsNotesEditorHtml(node.node_id, node.ops_notes)}`;

                    const popupContent = `
                        <div class="font-sans text-sm" style="max-width: 250px;">
                            <strong>${escapeHTML(node.node_id)} / ${escapeHTML(node.name || 'N/A')}</strong>
                            <hr class="popup-hr">
                            ${escapeHTML(node.full_name || 'No full name provided.')}
                            <button type="button" class="gb-mesh-node" data-node-id="${escapeHTML(node.node_id)}">Mesh details / trace</button>
                            ${sosStatusHtml}
                            ${phonesHtml}
                            ${emailHtml}
                            ${addressHtml}
                            ${notesHtml}
                            ${opsNotesHtml}
                        </div>
                    `;

                    const icon = node.sos ? sosIcon : defaultIcon;
                    const baseLabel = escapeHTML(node.name || node.node_id);
                    const labelContent = sosRoleDisplay.text ? `${baseLabel} - ${escapeHTML(sosRoleDisplay.text)}` : baseLabel;
                    const normalTooltipOptions = { permanent: true, direction: 'top', className: 'map-node-label', offset: [-15, -5] };
                    const sosTooltipOptions = { permanent: true, direction: 'top', className: 'map-node-label', offset: [2, -33] };

                    if (nodeMarkers[node_id]) {
                        const marker = nodeMarkers[node_id];
                        const meta = nodeMarkersMeta[node_id] || {};
                        const iconChanged = meta.sos !== !!node.sos;
                        const posChanged = meta.lat !== coords.lat || meta.lon !== coords.lon;
                        const labelChanged = meta.label !== labelContent;

                        if (posChanged) {
                            marker.setLatLng(pos);
                        }
                        if (iconChanged) {
                            marker.setIcon(icon);
                        }
                        if (labelChanged) {
                            marker.unbindTooltip().bindTooltip(labelContent, node.sos ? sosTooltipOptions : normalTooltipOptions);
                        }
                        marker.setPopupContent(popupContent);
                    } else {
                        nodeMarkers[node_id] = L.marker(pos, { icon: icon }).addTo(map).bindPopup(popupContent).bindTooltip(labelContent, node.sos ? sosTooltipOptions : normalTooltipOptions)
                            .on('click', (e) => { autoFitEnabled = false; map.setView(e.latlng, map.getZoom()); })
                            .on('popupclose', () => { autoFitEnabled = true; });
                    }
                    nodeMarkersMeta[node_id] = { lat: coords.lat, lon: coords.lon, sos: !!node.sos, label: labelContent };
                }
            });

            for (const node_id in nodeMarkers) {
                if (!nodesOnMap.has(node_id)) {
                    map.removeLayer(nodeMarkers[node_id]);
                    delete nodeMarkers[node_id];
                    delete nodeMarkersMeta[node_id];
                }
            }

            if (autoFitEnabled && markersToBound.length > 0 && positionsChanged) {
                map.fitBounds(markersToBound, { padding: [50, 50], maxZoom: 16, animate: false });
            }
            lastPositionsSignature = positionsSignature;
            document.dispatchEvent(new CustomEvent('gb-mesh-map', {detail: {map, nodes}}));
        }
        
        // ===== panel_src/map_app/05-chat-stream.js =====
        // --- CHAT FUNCTIONS ---
        let lastFetchedMessages = [];
        let chatMessageKeys = new Set();
        let lastFetchedSubscribers = {};
        let subscriberNameTargets = new Set();
        let localUserDirectory = Object.create(null);
        let userEditButtonsByNodeId = Object.create(null);

        function getChatMessageKey(message) {
            if (!message || typeof message !== 'object') {
                return '';
            }
            if (message._optimistic_token) {
                return `optimistic:${String(message._optimistic_token)}`;
            }
            const numericId = Number(message.id);
            if (Number.isFinite(numericId) && numericId > 0) {
                return `id:${Math.trunc(numericId)}`;
            }
            const from = String(message.from || '');
            const text = String(message.text || '');
            const timestamp = String(message.timestamp || '');
            const isDm = !!message.is_dm ? '1' : '0';
            return `fallback:${from}|${timestamp}|${isDm}|${text}`;
        }

        function applyChatPayload(data, forceRender = false) {
            if (!data || typeof data !== 'object') return false;

            let messagesChanged = false;
            let subscribersChanged = false;
            let groupsChanged = false;

            const total = typeof data.total === 'number' ? data.total : chatCursor;
            if (total < chatCursor) {
                lastFetchedMessages = [];
                chatMessageKeys = new Set();
                chatCursor = 0;
                messagesChanged = true;
            }

            const messages = Array.isArray(data.messages) ? data.messages : [];
            if (messages.length > 0) {
                const incomingGatewayTexts = new Set(
                    messages
                        .filter((msg) => msg && msg.from === 'GATEWAY')
                        .map((msg) => String(msg.text || ''))
                );
                if (incomingGatewayTexts.size > 0) {
                    const beforeCount = lastFetchedMessages.length;
                    lastFetchedMessages = lastFetchedMessages.filter((msg) => {
                        if (!msg || !msg._optimistic || msg.from !== 'GATEWAY') return true;
                        return !incomingGatewayTexts.has(String(msg.text || ''));
                    });
                    if (lastFetchedMessages.length !== beforeCount) {
                        chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
                        messagesChanged = true;
                    }
                }
                const dedupedIncoming = [];
                for (const msg of messages) {
                    const key = getChatMessageKey(msg);
                    if (key && chatMessageKeys.has(key)) {
                        continue;
                    }
                    if (key) {
                        chatMessageKeys.add(key);
                    }
                    dedupedIncoming.push(msg);
                }
                if (dedupedIncoming.length > 0) {
                    lastFetchedMessages = lastFetchedMessages.concat(dedupedIncoming);
                    if (lastFetchedMessages.length > 200) {
                        lastFetchedMessages = lastFetchedMessages.slice(-200);
                        chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
                    }
                    messagesChanged = true;
                }
                chatCursor = total;
            }

            if (data.subscribers_included) {
                if (data.subscribers && typeof data.subscribers === 'object' && !Array.isArray(data.subscribers)) {
                    lastFetchedSubscribers = data.subscribers || {};
                } else {
                    lastFetchedSubscribers = {};
                }
                subscriberNameTargets = new Set(
                    Object.values(lastFetchedSubscribers || {})
                        .map((user) => normalizeTagName(user?.name))
                        .filter(Boolean)
                );
                subscribersChanged = true;
            }

            if (typeof data.subscribers_mtime === 'number') {
                chatSubscribersMtime = data.subscribers_mtime;
            }

            if (typeof data.temp_groups_token === 'string') {
                chatTempGroupsToken = data.temp_groups_token;
            }

            const groupsPayloadIncluded = data.temp_groups_included === true || (!('temp_groups_included' in data) && Array.isArray(data.temp_groups));
            if (groupsPayloadIncluded && Array.isArray(data.temp_groups)) {
                const nextSignature = JSON.stringify(data.temp_groups.map(group => [
                    String(group.group_name || '').toUpperCase(),
                    !!group.locked
                ]));
                if (nextSignature !== chatGroupSignature || forceRender) {
                    chatGroupSignature = nextSignature;
                    lastFetchedTempGroups = data.temp_groups;
                    groupsChanged = true;
                }
            }

            const shouldRender = forceRender || messagesChanged || subscribersChanged || groupsChanged;
            if (!shouldRender) {
                return false;
            }

            if (subscribersChanged || groupsChanged || forceRender) {
                renderChatGroupTabs();
            }
            renderAllChats();
            const chatWindow = document.getElementById('chat-window');
            if (chatWindow && (chatWindow.scrollHeight - chatWindow.clientHeight <= chatWindow.scrollTop + 50)) {
                chatWindow.scrollTop = chatWindow.scrollHeight;
            }
            return true;
        }

        function scheduleChatStreamRetry(delayMs = CHAT_STREAM_RETRY_MS) {
            if (!CHAT_STREAM_ENABLED) return;
            if (!isPollingActive || !isChatPolling) return;
            if (chatStreamRetryTimer) {
                clearTimeout(chatStreamRetryTimer);
            }
            chatStreamRetryTimer = setTimeout(() => {
                chatStreamRetryTimer = null;
                startChatStream();
            }, delayMs);
        }

        function stopChatStream() {
            if (chatStreamRetryTimer) {
                clearTimeout(chatStreamRetryTimer);
                chatStreamRetryTimer = null;
            }
            if (chatStreamSource) {
                chatStreamSource.close();
                chatStreamSource = null;
            }
            chatStreamConnected = false;
        }

        function startChatStream() {
            if (!CHAT_STREAM_ENABLED) return;
            if (!isPollingActive || !isChatPolling) return;
            if (chatStreamSource) return;

            const params = new URLSearchParams({
                after: String(chatCursor),
                with_subscribers: '1',
                subscribers_mtime: String(chatSubscribersMtime),
                temp_groups_token: String(chatTempGroupsToken),
                timeout_ms: String(CHAT_STREAM_TIMEOUT_MS)
            });
            const streamUrl = `/map-items/api_get_chat_stream.php?${params.toString()}`;
            const stream = new EventSource(streamUrl);
            chatStreamSource = stream;
            chatStreamConnected = false;

            const restartStream = (delayMs) => {
                if (chatStreamSource !== stream) return;
                stream.close();
                chatStreamSource = null;
                chatStreamConnected = false;
                scheduleChatStreamRetry(delayMs);
            };

            stream.onopen = () => {
                chatStreamConnected = true;
            };
            stream.addEventListener('chat', (event) => {
                try {
                    const data = JSON.parse(event.data || '{}');
                    applyChatPayload(data);
                } catch (error) {
                    console.error('Invalid SSE chat payload:', error);
                }
                restartStream(25);
            });
            stream.addEventListener('heartbeat', () => {
                restartStream(25);
            });
            stream.onerror = () => {
                restartStream(CHAT_STREAM_RETRY_MS);
            };
        }

        async function loadChatData() {
            try {
                const params = new URLSearchParams({
                    after: chatCursor,
                    with_subscribers: '1',
                    subscribers_mtime: String(chatSubscribersMtime),
                    temp_groups_token: String(chatTempGroupsToken)
                });
                const requestHeaders = {};
                if (chatEtag) {
                    requestHeaders['If-None-Match'] = chatEtag;
                }
                const response = await fetch(`/map-items/api_get_chat.php?${params.toString()}`, { headers: requestHeaders });
                const responseEtag = response.headers.get('ETag');
                if (responseEtag) {
                    chatEtag = responseEtag;
                }
                if (response.status === 304) {
                    renderAllChats();
                    return;
                }
                if (!response.ok) {
                    console.error('Failed to fetch chat data on demand. Status:', response.status);
                    dmChatContainer.innerHTML = `<div class="text-center text-red-400 py-16"><p>Error loading messages.</p></div>`;
                    return;
                }
                const data = await response.json();
                applyChatPayload(data, true);
            } catch (error) {
                console.error('Error in loadChatData:', error);
                dmChatContainer.innerHTML = `<div class="text-center text-red-400 py-16"><p>Error loading messages.</p></div>`;
            }
        }

        async function updateChat() {
            if (updateChatInFlight) {
                return updateChatInFlight;
            }
            const requestPromise = (async () => {
                try {
                    const params = new URLSearchParams({
                        after: chatCursor,
                        with_subscribers: '1',
                        subscribers_mtime: String(chatSubscribersMtime),
                        temp_groups_token: String(chatTempGroupsToken)
                    });
                    const requestHeaders = {};
                    if (chatEtag) {
                        requestHeaders['If-None-Match'] = chatEtag;
                    }
                    const response = await fetch(`/map-items/api_get_chat.php?${params.toString()}`, { headers: requestHeaders });
                    const responseEtag = response.headers.get('ETag');
                    if (responseEtag) {
                        chatEtag = responseEtag;
                    }
                    if (response.status === 304) {
                        return true;
                    }
                    if (!response.ok) {
                        console.error('Failed to fetch chat data. Status:', response.status);
                        return false;
                    }
                    const data = await response.json();
                    return applyChatPayload(data);
                } catch (error) {
                    console.error('Error updating chat:', error);
                    return false;
                }
            })();
            updateChatInFlight = requestPromise;
            try {
                return await requestPromise;
            } finally {
                if (updateChatInFlight === requestPromise) {
                    updateChatInFlight = null;
                }
            }
        }

        // ===== panel_src/map_app/06-tabs-and-startup.js =====
        // --- "JUST IN TIME" INITIALIZATION & TAB LOGIC ---
        function initStatusTab() {
            updateNodeScopeUi();
            if (!isStatusTabInitialized) {
                isStatusTabInitialized = true;
                setInterval(refreshLastHeardAges, 30000);
            }
            isPollingActive = true;
            startStatusPolling();
        }

        // The mesh map lives on the Nodes tab: create it the first time that tab is visible.
        function gbEnsureMap() {
            const nodesTab = document.getElementById('nodes-content');
            if (!nodesTab || nodesTab.style.display === 'none') return;
            if (document.getElementById('map') && !map) {
                const tileBounds = getTileBounds(GATEWAY_LAT, GATEWAY_LON, TILE_RADIUS_MILES);
                const mapOptions = { minZoom: 10 };
                if (tileBounds) {
                    mapOptions.maxBounds = tileBounds;
                    mapOptions.maxBoundsViscosity = 1.0;
                }
                map = L.map('map', mapOptions).setView([GATEWAY_LAT, GATEWAY_LON], 13);
                const tileUrl = '/map-items/map-tiles/{z}/{x}/{y}.png';
                const errorTileUrl = '/map-items/missing_tile.png';
                const tileLayerOptions = {
                    maxZoom: 18,
                    maxNativeZoom: 16,
                    minZoom: 10,
                    attribution: '&copy; OpenStreetMap',
                    errorTileUrl: errorTileUrl
                };
                if (tileBounds) {
                    tileLayerOptions.bounds = tileBounds;
                }
                const tileLayer = L.tileLayer(tileUrl, tileLayerOptions);
                const applyBoundsMinZoom = () => {
                    if (!tileBounds) return;
                    const minBoundsZoom = map.getBoundsZoom(tileBounds, false);
                    const effectiveMinZoom = Math.max(10, minBoundsZoom);
                    map.setMinZoom(effectiveMinZoom);
                    if (map.getZoom() < effectiveMinZoom) {
                        map.setZoom(effectiveMinZoom);
                    }
                };
                applyBoundsMinZoom();
                tileLayer.on('tileerror', (e) => {
                    const src = e && e.tile ? e.tile.src : 'unknown';
                    console.warn('Map tile failed to load:', src);
                });
                tileLayer.addTo(map);
                setTimeout(() => {
                    map.invalidateSize();
                    applyBoundsMinZoom();
                    if (gbMapFocus) {
                        map.setView(gbMapFocus, 15);
                        gbMapFocus = null;
                    } else {
                        map.setView([GATEWAY_LAT, GATEWAY_LON], map.getZoom());
                    }
                }, 150);
                updatePageData(true).catch(() => {});  // place the markers now, not at the next change
            }
            if (map) setTimeout(() => map.invalidateSize(), 10);
        }

        function initChatTab() {
            if (!isChatTabInitialized) {
                isChatTabInitialized = true;
            }
            isPollingActive = true;
            renderChatGroupTabs();
            renderFilteredChat();
            void updateChat();
            startChatPolling();
        }

        // Every form says which tab it was sent from, so the page comes back to that tab.
        function gbEnsureReturnTab(form) {
            if (!form || String(form.method || '').toLowerCase() !== 'post') return;
            let input = form.querySelector('input[name="return_tab"]');
            if (!input) {
                input = document.createElement('input');
                input.type = 'hidden';
                input.name = 'return_tab';
                form.appendChild(input);
            }
            input.value = document.querySelector('.tab-button.active')?.dataset?.tab || 'status';
        }
        function gbSetReturnTab() {
            document.querySelectorAll('form').forEach(gbEnsureReturnTab);
        }
        document.addEventListener('submit', (e) => gbEnsureReturnTab(e.target), true);

        const tabs = document.querySelectorAll('.tab-button');
        const tabContents = document.querySelectorAll('.tab-content');
        tabs.forEach(tab => {
            tab.addEventListener('click', (e) => {
                e.preventDefault();
                tabs.forEach(t => t.classList.remove('active'));
                tabContents.forEach(c => c.style.display = 'none');
                
                tab.classList.add('active');
                // phones: bring the chosen tab into view inside the sideways-scrolling tab row (row only, not the page)
                const row = tab.parentElement;
                if (row && row.scrollWidth > row.clientWidth) {
                    row.scrollTo({ left: Math.max(0, tab.offsetLeft - row.offsetLeft - (row.clientWidth - tab.offsetWidth) / 2), behavior: 'smooth' });
                }
                const contentId = tab.dataset.tab + '-content';
                document.getElementById(contentId).style.display = 'block';
                gbSetReturnTab(tab.dataset.tab);
                if (window.location.hash !== '#' + tab.dataset.tab) {
                    history.replaceState(null, '', '#' + tab.dataset.tab);
                }
                if (tab.dataset.tab === 'stock' && window.GBStockView) {
                    const stockEl = document.getElementById('gb-stock-view');
                    if (!stockEl.gbStock) {
                        stockEl.gbStock = window.GBStockView.mount(stockEl, { panel: 'map', csrfToken: stockEl.dataset.csrf });
                    }
                    stockEl.gbStock.refresh();
                }

                isPollingActive = false;
                stopStatusPolling();
                stopChatPolling();
                if (tab.dataset.tab === 'status' || tab.dataset.tab === 'nodes') {
                    initStatusTab();
                    if (tab.dataset.tab === 'nodes') gbEnsureMap();
                } else if (tab.dataset.tab === 'sos') {
                    // Live incident list, history and badge come from the status poll.
                    isPollingActive = true;
                    startStatusPolling();
                } else if (tab.dataset.tab === 'chat') {
                    initChatTab();
                } else if (tab.dataset.tab === 'actions') {
                    // Fetch blocklist when the actions tab is viewed
                    fetchBlocklist();
                } else if (tab.dataset.tab === 'users') {
                    void ensureMapUsersTableLoaded(false);
                }
            });
        });

        // Settings Save bar: how many fields differ from what was loaded.
        (function gbSettingsSavebar() {
            const form = document.getElementById('save-settings-form');
            const bar = document.getElementById('settings-savebar');
            const note = document.getElementById('settings-dirty-note');
            if (!form || !bar || !note) return;
            const val = (el) => (el.type === 'checkbox' || el.type === 'radio') ? String(el.checked) : String(el.value);
            const fields = Array.from(form.elements).filter(el => el.name && el.type !== 'hidden' && el.type !== 'submit');
            const start = new Map(fields.map(el => [el, val(el)]));
            const update = () => {
                const n = fields.filter(el => start.get(el) !== val(el)).length;
                bar.classList.toggle('gb-dirty', n > 0);
                note.textContent = n === 0 ? 'No unsaved changes.' : (n === 1 ? '1 unsaved change.' : n + ' unsaved changes.');
            };
            form.addEventListener('input', update);
            form.addEventListener('change', update);
        })();

        // Settings (Settings tab) and NOAA settings (Radio tab): warn before leaving with unsaved
        // changes (another tab, reload, or closing).
        [['save-settings-form', 'settings', 'gbSettingsMarkSaved'], ['noaa-settings-form', 'radio', 'gbNoaaSettingsMarkSaved']].forEach(([formId, tab, savedHook]) => {
            const form = document.getElementById(formId);
            if (!form) return;
            let dirty = false;
            const mark = () => { dirty = true; };
            form.addEventListener('input', mark);
            form.addEventListener('change', mark);
            form.addEventListener('submit', () => { dirty = false; });
            // In case a save is ever routed through the confirm dialog (form.submit() fires no submit event).
            window[savedHook] = () => { dirty = false; };
            window.addEventListener('beforeunload', (e) => {
                if (dirty) { e.preventDefault(); e.returnValue = ''; }
            });
            document.querySelectorAll('.tab-button').forEach((btn) => {
                btn.addEventListener('click', (e) => {
                    if (!dirty || btn.dataset.tab === tab) return;
                    if (!window.confirm('You have unsaved settings changes. Leave them unsaved?')) {
                        e.preventDefault();
                        e.stopImmediatePropagation();
                    } else {
                        dirty = false;
                    }
                }, true);
            });
        });

        (function () {
            const hashTab = (window.location.hash || '').replace('#', '');
            if (window.GB_MAP_CFG.tabs.includes(hashTab)) {
                // After the rest of this start-up code has run: opening a tab (Chat above all) uses
                // elements and functions set up further down; opened too early, chat never loaded.
                setTimeout(() => {
                    const hashTabButton = document.querySelector('.tab-button[data-tab="' + hashTab + '"]');
                    if (hashTabButton && !hashTabButton.classList.contains('active')) hashTabButton.click();
                }, 0);
            }
        })();

        document.addEventListener('visibilitychange', () => {
            if (document.hidden) {
                isPollingActive = false;
                stopStatusPolling();
                stopChatPolling();
                return;
            }
            const activeTab = document.querySelector('.tab-button.active')?.dataset?.tab || '';
            if (activeTab === 'status' || activeTab === 'nodes' || activeTab === 'sos') {
                isPollingActive = true;
                startStatusPolling();
            } else if (activeTab === 'chat') {
                isPollingActive = true;
                startChatPolling();
            }
        });

        // ===== panel_src/map_app/07-blocklist-and-forms.js =====
        // --- NEW: Blocklist Management Functions ---
    const blocklistContainer = document.getElementById('blocklist-container');
    const addBlocklistForm = document.getElementById('add-to-blocklist-form');
    const newBlockedEmailInput = document.getElementById('new-blocked-email');

    async function fetchBlocklist() {
        try {
            const response = await fetch('/map-items/api_manage_blocklist.php?action=get_blocklist');
            if (!response.ok) {
                renderBlocklistError('Failed to fetch blocklist from server.');
                return;
            }
            const data = await response.json();
            if (data.success) {
                renderBlocklist(data.blocklist);
            } else {
                renderBlocklistError(data.message || 'An unknown error occurred.');
            }
        } catch (error) {
            renderBlocklistError('Error connecting to the server.');
            console.error('Fetch Blocklist Error:', error);
        }
    }

    function renderBlocklist(emails) {
        blocklistContainer.innerHTML = '';
        if (!emails || emails.length === 0) {
            blocklistContainer.innerHTML = '<p class="text-slate-500">The email blocklist is empty.</p>';
            return;
        }
        emails.forEach(email => {
            const emailEl = document.createElement('div');
            emailEl.className = 'bg-black/20 p-2 rounded text-sm flex justify-between items-center';
            emailEl.innerHTML = `
                <span class="font-mono text-slate-300">${escapeHTML(email)}</span>
                <button type="button" class="btn btn-red btn-sm remove-email-btn" data-email="${escapeHTML(email)}">Remove</button>
            `;
            blocklistContainer.appendChild(emailEl);
        });
    }

    function renderBlocklistError(message) {
        blocklistContainer.innerHTML = `<p class="text-red-400">${escapeHTML(message)}</p>`;
    }

    async function addBlockedEmail(email) {
        const formData = new FormData();
        formData.append('action', 'add_to_blocklist');
        formData.append('email', email);
        formData.append('csrf_token', csrfToken);

        try {
            const response = await fetch('/map-items/api_manage_blocklist.php', { method: 'POST', body: formData });
            const data = await response.json();
            if (!data.success) {
                alert('Error: ' + data.message);
            }
            fetchBlocklist(); // Refresh the list
        } catch (error) {
            alert('An error occurred while adding the email.');
            console.error('Add Email Error:', error);
        }
    }

    async function removeBlockedEmail(email) {
        const formData = new FormData();
        formData.append('action', 'remove_from_blocklist');
        formData.append('email', email);
        formData.append('csrf_token', csrfToken);

        try {
            const response = await fetch('/map-items/api_manage_blocklist.php', { method: 'POST', body: formData });
            const data = await response.json();
            if (!data.success) {
                alert('Error: ' + data.message);
            }
            fetchBlocklist(); // Refresh the list
        } catch (error) {
            alert('An error occurred while removing the email.');
            console.error('Remove Email Error:', error);
        }
    }

    addBlocklistForm.addEventListener('submit', function(e) {
        e.preventDefault();
        const emailToAdd = newBlockedEmailInput.value.trim();
        if (emailToAdd) {
            addBlockedEmail(emailToAdd);
            newBlockedEmailInput.value = '';
        }
    });

    blocklistContainer.addEventListener('click', function(e) {
        if (e.target.classList.contains('remove-email-btn')) {
            const emailToRemove = e.target.dataset.email;
            if (emailToRemove && confirm(`Are you sure you want to unblock "${emailToRemove}"?`)) {
                removeBlockedEmail(emailToRemove);
            }
        }
    });

        initStatusTab();

        // Settings, Dispatcher service card: while a restart runs, fetch the card every 3 s and swap it.
        (function () {
            const card = document.getElementById('dispatcher-service-card');
            if (!card || card.dataset.live !== '1') return;
            const poll = async () => {
                let data = null;
                try {
                    const resp = await fetch('/map-items/api_dispatcher_service.php', { cache: 'no-store', credentials: 'same-origin' });
                    if (resp.ok) data = await resp.json();
                } catch (e) { /* the server is busy: try again */ }
                if (data && typeof data.html === 'string') {
                    card.innerHTML = data.html;
                    card.querySelectorAll('.gb-local-time[data-ts]').forEach((el) => {
                        const ts = Number(el.dataset.ts);
                        if (ts) el.textContent = new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
                    });
                    if (!data.live) return;
                }
                setTimeout(poll, 3000);
            };
            setTimeout(poll, 3000);
        })();

        // Radio tab: fetch the tab's parts and swap in only what changed, so results, the auto-undo
        // countdown, firmware progress and settings stay current without page reloads. Every 3 s
        // while something is pending, every 20 s otherwise; only while the Radio tab is shown.
        // A part being edited (focus or typed changes) is left alone.
        (function () {
            const tab = document.getElementById('radio-content');
            if (!tab) return;
            const lastHtml = {};
            let timer = null;
            const localTimes = (root) => root.querySelectorAll('.gb-local-time[data-ts]').forEach((el) => {
                const ts = Number(el.dataset.ts);
                if (ts) el.textContent = new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
            });
            const tick = () => tab.querySelectorAll('.gb-countdown[data-deadline]').forEach((el) => {
                const left = Math.round(Number(el.dataset.deadline) - Date.now() / 1000);
                el.textContent = left > 0 ? `(in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')})` : '(now)';
            });
            tick();
            setInterval(tick, 1000);
            tab.addEventListener('input', (e) => { const f = e.target.closest('form'); if (f) f.dataset.dirty = '1'; });
            tab.addEventListener('change', (e) => { const f = e.target.closest('form'); if (f) f.dataset.dirty = '1'; });
            const busy = (part) => part.contains(document.activeElement) && document.activeElement !== document.body
                || !!part.querySelector('form[data-dirty="1"]');
            const shown = () => !document.hidden && getComputedStyle(tab).display !== 'none';
            const schedule = (live) => { clearTimeout(timer); timer = setTimeout(poll, live ? 3000 : 20000); };
            const poll = async () => {
                if (!shown()) { schedule(false); return; }
                let data = null;
                try {
                    const resp = await fetch('/map-items/api_radio_tab.php', { cache: 'no-store', credentials: 'same-origin' });
                    if (resp.ok) data = await resp.json();
                } catch (e) { /* server busy or restarting: try again */ }
                const modalOpen = getComputedStyle(document.getElementById('confirm-action-modal')).display !== 'none';
                if (data && data.parts && !modalOpen) {
                    tab.querySelectorAll('[data-radio-part]').forEach((part) => {
                        const name = part.dataset.radioPart;
                        const html = data.parts[name];
                        if (typeof html !== 'string' || html === lastHtml[name] || busy(part)) return;
                        const openDetails = [...part.querySelectorAll('details')].map((d) => d.open);
                        part.innerHTML = html;
                        part.querySelectorAll('details').forEach((d, i) => { if (openDetails[i]) d.open = true; });
                        localTimes(part);
                        lastHtml[name] = html;
                    });
                    tick();
                    const fwRow = document.getElementById('radio-summary-firmware');
                    if (fwRow && data.firmware_version) fwRow.textContent = data.firmware_version;
                }
                schedule(data ? data.live : true);
            };
            const card = document.getElementById('radio-firmware-card');
            schedule(card && card.dataset.live === '1');
            document.addEventListener('visibilitychange', () => { if (!document.hidden && shown()) { clearTimeout(timer); poll(); } });
            document.querySelectorAll('.tab-button[data-tab="radio"]').forEach((b) => b.addEventListener('click', () => { clearTimeout(timer); setTimeout(poll, 300); }));
        })();

        // Server-rendered times (PHP here runs in UTC): show them in the browser's local time.
        document.querySelectorAll('.gb-local-time[data-ts]').forEach((el) => {
            const ts = Number(el.dataset.ts);
            if (ts) el.textContent = new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
        });

        // Links that open another tab (SOS tab -> Users / Settings), and the alert banner -> SOS tab.
        document.addEventListener('click', (e) => {
            const link = e.target.closest('[data-tab-link]');
            if (!link) return;
            const btn = document.querySelector('.tab-button[data-tab="' + link.dataset.tabLink + '"]');
            if (btn) { e.preventDefault(); btn.click(); window.scrollTo(0, 0); }
        });
        if (sosBannerText) {
            sosBannerText.style.cursor = 'pointer';
            sosBannerText.setAttribute('data-tab-link', 'sos');
        }

        const sosBannerCloseBtn = document.getElementById('sos-banner-close');
        sosBannerCloseBtn?.addEventListener('click', () => {
            if (activeSosNodeId) {
                acknowledgedSosNodes.add(activeSosNodeId);
            }
            sosBanner.style.display = 'none';
            gbKeepClearOfSosBanner();
        });

        const confirmModal = document.getElementById('confirm-action-modal');
        const confirmModalText = document.getElementById('confirm-modal-text');
        const confirmBtn = document.getElementById('confirm-modal-confirm-btn');
        const cancelBtn = document.getElementById('confirm-modal-cancel-btn');
        let formToSubmit = null;
        function showConfirmModal(message, formElement) {
            formToSubmit = formElement;
            confirmModalText.innerHTML = message;
            confirmModal.style.display = 'flex';
        }
        function hideConfirmModal() {
            confirmModal.style.display = 'none';
            formToSubmit = null;
        }
        confirmBtn.addEventListener('click', () => { if (formToSubmit) { gbEnsureReturnTab(formToSubmit); if (formToSubmit.id === 'save-settings-form' && window.gbSettingsMarkSaved) { window.gbSettingsMarkSaved(); } if (formToSubmit.id === 'noaa-settings-form' && window.gbNoaaSettingsMarkSaved) { window.gbNoaaSettingsMarkSaved(); } formToSubmit.submit(); } hideConfirmModal(); });
        cancelBtn.addEventListener('click', hideConfirmModal);

        document.querySelectorAll('.collapse-toggle').forEach(btn => {
            btn.addEventListener('click', function() {
                const targetId = this.getAttribute('data-target');
                const target = document.getElementById(targetId);
                if (!target) {
                    return;
                }
                const isHidden = target.style.display === 'none';
                target.style.display = isHidden ? '' : 'none';
                this.textContent = isHidden ? 'Collapse' : 'Expand';
                this.setAttribute('aria-expanded', isHidden ? 'true' : 'false');
            });
        });
        
        // Every POST form asks for confirmation first. One listener on the document (not one per
        // form at page load), so forms in cards that live updates replace (gb_live.js) ask too.
        // Forms with their own handler below are skipped; so is a form already handled
        // (stand-down, data-confirm) or cancelled by its own inline confirm().
        const gbOwnSubmitHandler = ['broadcast-modal-delete-form', 'user-modal-delete-form', 'save-settings-form', 'export-email-quarantine-form', 'clear-sos-log-form', 'admin-clear-sos-form', 'db-maintenance-form', 'auto-backup-settings-form', 'noaa-scan-form', 'noaa-settings-form'];
        const gbConfirmById = {
            'clear-chat-history-form': (f) => `Permanently delete all ${gbN('chat', f)} chat messages? This is the message history used to review incidents. A backup copy of the database is saved first.`,
            'clear-email-queue-form': (f) => `Delete ${gbN('email_queue', f)} email(s) that have not been sent yet? They may include SOS emails and admin notices, and will never be delivered. A backup copy of the database is saved first.`,
            'clear-email-quarantine-form': (f) => `Delete ${gbN('email_quarantine', f)} quarantined (undeliverable) email(s)? A backup copy of the database is saved first.`,
            'clear-dead-letter-queue-form': (f) => `Delete all ${gbN('dead_letters', f)} failed command(s)? Each one is an action that did not happen: review them first. A backup copy of the database is saved first.`,
        };
        document.addEventListener('submit', function(e) {
            const form = e.target;
            if (!(form instanceof HTMLFormElement) || form.getAttribute('method') !== 'POST' || e.defaultPrevented) {
                return;
            }
            if (gbOwnSubmitHandler.includes(form.id)) {
                return;
            }
            {
                let confirmationMessage = 'Are you sure you want to proceed?';
                if (form.querySelector('input[name="action"][value="delete_user"]')) {
                    confirmationMessage = 'Are you sure you want to permanently delete this user?';
                } else if (form.querySelector('input[name="action"][value="delete_dead_letter_command"]')) {
                    confirmationMessage = 'Delete this dead-letter row?';
                } else if (form.dataset.confirm) {
                    confirmationMessage = form.dataset.confirm;
                } else if (form.querySelector('input[name="action"][value="requeue_dead_letter_command"]')) {
                    confirmationMessage = 'Requeue this dead-letter command for processing now?';
                }
                if (gbConfirmById[form.id]) {
                    confirmationMessage = gbConfirmById[form.id](form);
                }
                e.preventDefault();
                showConfirmModal(confirmationMessage, form);
            }
        });

        // Counts for confirmation texts: the form's own data-gb-n (kept current by live updates),
        // else the count when the page loaded.
        const gbCnt = window.GB_MAP_CFG.counts;
        const gbN = (k, form) => {
            const own = form && form.dataset ? form.dataset.gbN : undefined;
            if (own !== undefined && own !== '') return String(own);
            return (gbCnt[k] === null || gbCnt[k] === undefined) ? 'all' : String(gbCnt[k]);
        };
        const gbFormNode = (form) => escapeHTML(String(form?.querySelector('input[name="node_id"]')?.value || 'this node'));
        
        
        const clearSosForm = document.getElementById('clear-sos-log-form');
        if(clearSosForm) { clearSosForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal(`Delete ${gbN('sos_closed')} closed SOS record(s), the history of past emergencies? Active SOS (${gbN('sos_active')}) are kept. A backup copy of the database is saved first.`, this); }); }
        
        const adminClearSosForm = document.getElementById('admin-clear-sos-form');
        if(adminClearSosForm) { adminClearSosForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal(`Stand down SOS #${this.elements.incident_id.value} from ${gbFormNode(this)}? The sender and responders are told it is over and check-ins stop. Only do this once the person is confirmed safe.`, this); }); }

        const broadcastDeleteForm = document.getElementById('broadcast-modal-delete-form');
        if (broadcastDeleteForm) { broadcastDeleteForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal('Are you sure you want to permanently delete this broadcast job?', this); }); }

        const userDeleteForm = document.getElementById('user-modal-delete-form');
        if (userDeleteForm) { userDeleteForm.addEventListener('submit', function(e) { e.preventDefault(); showConfirmModal(`Permanently delete subscriber ${gbFormNode(this)}? Their name, phone, address and tags are lost, and their radio stops getting alerts until they subscribe again. A backup copy of the database is saved first.`, this); }); }

        const dbMaintenanceForm = document.getElementById('db-maintenance-form');
        const dbMaintenanceButtons = document.querySelectorAll('.db-maintenance-btn');
        if (dbMaintenanceForm && dbMaintenanceButtons.length) {
            const maintenanceActionInput = document.getElementById('maintenance_action_input');
            dbMaintenanceButtons.forEach((btn) => {
                btn.addEventListener('click', function(e) {
                    e.preventDefault();
                    const action = this.getAttribute('data-action') || '';
                    const message = this.getAttribute('data-confirm') || 'Are you sure you want to proceed?';
                    if (maintenanceActionInput) {
                        maintenanceActionInput.value = action;
                    }
                    showConfirmModal(message, dbMaintenanceForm);
                });
            });
        }

        // Forms that carry their own confirmation text (Radio tab).
        document.body.addEventListener('submit', function(e) {
            const form = e.target;
            if (form.matches && form.matches('form[data-confirm]')) {
                e.preventDefault();
                showConfirmModal(form.getAttribute('data-confirm'), form);
            }
        });

        document.body.addEventListener('submit', function(e) {
            if (e.target.matches('.stand-down-form')) {
                e.preventDefault();
                showConfirmModal('Are you sure you want to stand down this SOS alert? This will clear the alert and notify all responders.', e.target);
            }
        });
        function toggleJobFields(form) {
            if (!form) return;
            const selector = form.querySelector('.job-type-selector');
            if (!selector) return;
            const type = selector.value;
            const recurringFields = form.querySelector('.recurring-fields');
            const eventFields = form.querySelector('.event-fields');
            if (!recurringFields || !eventFields) return;
            if (type === 'recurring') {
                recurringFields.style.display = 'block'; eventFields.style.display = 'none';
                recurringFields.querySelectorAll('input, select').forEach(el => el.disabled = false);
                eventFields.querySelectorAll('input, select').forEach(el => el.disabled = true);
                recurringFields.querySelectorAll('input[type="time"]').forEach(el => el.required = true);
                eventFields.querySelectorAll('input[type="datetime-local"]').forEach(el => el.required = false);
            } else {
                recurringFields.style.display = 'none'; eventFields.style.display = 'block';
                recurringFields.querySelectorAll('input, select').forEach(el => el.disabled = true);
                eventFields.querySelectorAll('input, select').forEach(el => el.disabled = false);
                recurringFields.querySelectorAll('input[type="time"]').forEach(el => el.required = false);
                eventFields.querySelectorAll('input[type="datetime-local"]').forEach(el => el.required = true);
            }
        }
        const broadcastEditForm = document.getElementById('broadcast-edit-form');
        if (broadcastEditForm) {
            toggleJobFields(broadcastEditForm);
            const selector = broadcastEditForm.querySelector('.job-type-selector');
            if (selector) { selector.addEventListener('change', () => toggleJobFields(broadcastEditForm)); }
        }

        const serverMessagePrefixes = ['☀️', '🔮', '⚡️', '🗓️', '📧', '🤖', '☁️', '🆘'];
        const mainChatTextarea = document.getElementById('main-chat-textarea');
        const mainChatSendBtn = document.getElementById('main-chat-send-btn');
        const mainChatBellBtn = document.getElementById('main-chat-bell-btn');
        const dmModal = document.getElementById('dm-chat-modal');
        const dmChatTitle = document.getElementById('dm-chat-title');
        const dmChatWindow = document.getElementById('dm-chat-window');
        const dmChatContainer = document.getElementById('dm-chat-messages-container');
        const dmChatForm = document.getElementById('dm-chat-form');
        const dmChatTextarea = document.getElementById('dm-chat-textarea');
        const dmChatSendBtn = document.getElementById('dm-chat-send-btn');
        const dmChatBellBtn = document.getElementById('dm-chat-bell-btn');
        const dmChatUserBtn = document.getElementById('dm-chat-user-btn');
        const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
        const closeDmModalBtn = document.getElementById('close-dm-modal-btn');
        const userEditModal = document.getElementById('user-edit-modal');
        const userEditForm = document.getElementById('user-edit-form');
        const closeUserModalBtnHeader = document.getElementById('close-user-modal-btn');
        const closeUserModalBtnFooter = document.getElementById('close-user-modal-btn-footer');
        const userModalTitle = document.getElementById('user-modal-title').querySelector('span');
        const broadcastEditModal = document.getElementById('broadcast-edit-modal');
        const closeBroadcastModalBtnHeader = document.getElementById('close-broadcast-modal-btn');
        const closeBroadcastModalBtnFooter = document.getElementById('close-broadcast-modal-btn-footer');
        const clearUserPasswordForm = document.getElementById('clear-user-password-form');
        
        // ===== panel_src/map_app/08-chat-groups.js =====
        // --- EVENT LISTENERS FOR CHAT FILTERS ---
        document.getElementById('show-dms-checkbox')?.addEventListener('change', renderFilteredChat);
        document.getElementById('show-sms-checkbox')?.addEventListener('change', renderFilteredChat);
        document.getElementById('node-scope-toggle')?.addEventListener('click', () => {
            nodeListScope = isAllNodeScope() ? NODE_SCOPE_LIVE : NODE_SCOPE_ALL;
            nodesEtag = '';
            lastNodesSignature = '';
            lastPositionsSignature = '';
            updateNodeScopeUi();
            if (updatePageInFlight) {
                updatePageInFlight.finally(() => {
                    void updatePageData();
                });
                return;
            }
            void updatePageData();
        });

        function normalizeTagName(value) {
            return String(value || '').trim().toUpperCase();
        }

        function buildChatGroupList() {
            const channelGroup = [{ name: CHAT_GROUP_CHANNEL, type: 'channel', locked: false }];
            const regularTags = new Set();
            Object.values(lastFetchedSubscribers || {}).forEach((userData) => {
                const tags = Array.isArray(userData?.tags) ? userData.tags : [];
                tags.forEach((tag) => {
                    const normalized = normalizeTagName(tag);
                    if (normalized && normalized !== CHAT_GROUP_CHANNEL) {
                        regularTags.add(normalized);
                    }
                });
            });

            const regularGroups = Array.from(regularTags)
                .sort((a, b) => a.localeCompare(b))
                .map((name) => ({ name, type: 'regular', locked: false }));

            const tempSeen = new Set();
            const temporaryGroups = (Array.isArray(lastFetchedTempGroups) ? lastFetchedTempGroups : [])
                .map((group) => ({
                    name: normalizeTagName(group?.group_name),
                    type: 'temporary',
                    locked: !!group?.locked
                }))
                .filter((group) => {
                    if (!group.name || group.name === CHAT_GROUP_CHANNEL || regularTags.has(group.name) || tempSeen.has(group.name)) {
                        return false;
                    }
                    tempSeen.add(group.name);
                    return true;
                })
                .sort((a, b) => a.name.localeCompare(b.name));

            return channelGroup.concat(regularGroups, temporaryGroups);
        }

        function renderChatGroupTabs() {
            const tabsContainer = document.getElementById('chat-group-tabs');
            const caption = document.getElementById('chat-group-caption');
            if (!tabsContainer) {
                return;
            }

            const groups = buildChatGroupList();
            const unlocked = groups.filter(group => !group.locked);
            const hasSelectedUnlocked = unlocked.some(group => group.name === selectedChatGroup);
            if (!hasSelectedUnlocked) {
                selectedChatGroup = unlocked.length > 0 ? unlocked[0].name : '';
            }

            if (groups.length === 0) {
                tabsContainer.innerHTML = '<span class="text-xs text-slate-500">No tag groups available.</span>';
                if (caption) {
                    caption.textContent = 'Manual @user, @tag, or @all still works when no group tabs are available.';
                }
                if (mainChatTextarea) {
                    mainChatTextarea.placeholder = 'Type message, @user, or @all ...';
                }
                return;
            }

            tabsContainer.innerHTML = groups.map((group) => {
                const isActive = group.name === selectedChatGroup;
                const isLocked = group.locked;
                const baseClass = 'text-xs font-semibold px-3 py-1.5 rounded-full border transition';
                const activeClass = isActive ? 'bg-blue-500/20 border-blue-400 text-blue-200' : 'bg-slate-800/60 border-slate-600 text-slate-300';
                const lockedClass = isLocked ? ' opacity-50 cursor-not-allowed' : ' hover:border-blue-300 hover:text-slate-100';
                const labelBase = group.type === 'channel' ? 'Channel' : `@${group.name}`;
                const labelSuffix = group.type === 'temporary' ? ' (temp)' : '';
                const lockSuffix = isLocked ? ' [LOCKED]' : '';
                return `<button type="button" class="${baseClass} ${activeClass}${lockedClass}" data-chat-group="${escapeHTML(group.name)}" ${isLocked ? 'disabled' : ''}>${escapeHTML(labelBase)}${labelSuffix}${lockSuffix}</button>`;
            }).join('');

            tabsContainer.querySelectorAll('[data-chat-group]').forEach((button) => {
                button.addEventListener('click', () => {
                    selectedChatGroup = String(button.dataset.chatGroup || '').toUpperCase();
                    renderChatGroupTabs();
                    renderFilteredChat();
                });
            });

            if (caption) {
                if (selectedChatGroup === CHAT_GROUP_CHANNEL) {
                    caption.textContent = 'Selected target: Channel broadcast. Manual @user, @tag, or @all overrides this selection.';
                } else if (selectedChatGroup) {
                    caption.textContent = `Selected group: @${selectedChatGroup}. Manual @user, @tag, or @all overrides this selection.`;
                } else {
                    caption.textContent = 'No unlocked groups are available. Use manual @user, @tag, or @all.';
                }
            }
            if (mainChatTextarea) {
                mainChatTextarea.placeholder = (selectedChatGroup && selectedChatGroup !== CHAT_GROUP_CHANNEL)
                    ? `Message to @${selectedChatGroup} ...`
                    : 'Type channel message, @user, @tag, or @all ...';
            }
        }

        function renderAllChats() { renderFilteredChat(); renderDmChat(); }

        function refreshLastHeardAges() {
            document.querySelectorAll('.last-heard').forEach(el => {
                const ts = Number(el.dataset.ts || 0);
                const ageEl = el.parentElement?.querySelector('.last-heard-age');
                const staleEl = el.parentElement?.querySelector('.last-heard-stale');
                const ageText = formatRelativeAge(ts);
                if (ageEl) {
                    ageEl.textContent = ageText;
                }
                if (staleEl) {
                    staleEl.remove();
                }
                const staleBadge = getStaleBadge(ts);
                if (staleBadge) {
                    el.parentElement?.insertAdjacentHTML('beforeend', staleBadge);
                }

                const row = el.closest('tr');
                if (row) {
                    const now = Math.floor(Date.now() / 1000);
                    if (Number.isFinite(ts) && ts > 0 && STALE_NODE_SECONDS > 0 && (now - ts) >= STALE_NODE_SECONDS) {
                        row.classList.add('opacity-75');
                    } else {
                        row.classList.remove('opacity-75');
                    }
                }
            });
        }

        function isOutgoingDirectMessage(text) {
            const clean = String(text || '').replace(/^\x07/, '').trim();
            if (!clean.startsWith('@')) {
                return false;
            }
            const target = normalizeTagName(clean.split(/\s+/, 1)[0].slice(1));
            if (!target || target === 'ALL') {
                return false;
            }
            if (/^![A-F0-9]{8}$/i.test(target)) {
                return true;
            }
            return subscriberNameTargets.has(target);
        }

        function getMessageMentionTarget(text) {
            const clean = String(text || '').replace(/^\x07/, '').trim();
            if (!clean.startsWith('@')) {
                return '';
            }
            return normalizeTagName(clean.split(/\s+/, 1)[0].slice(1));
        }

        function getMessageBracketGroupTargets(text) {
            const clean = String(text || '').replace(/^\x07/, '').trim();
            const match = clean.match(/^\[([^\]]+)\]/);
            if (!match) {
                return [];
            }
            return String(match[1])
                .split(/[,\s]+/)
                .map((part) => normalizeTagName(part))
                .filter((part) => !!part);
        }

        function findNodeIdByMentionTarget(target) {
            const normalizedTarget = normalizeTagName(target);
            if (!normalizedTarget) {
                return '';
            }
            const allCandidates = Object.assign({}, localUserDirectory || {}, lastFetchedSubscribers || {});
            for (const [nodeId, userData] of Object.entries(allCandidates)) {
                if (normalizeTagName(nodeId) === normalizedTarget) {
                    return nodeId;
                }
                if (normalizeTagName(userData?.name) === normalizedTarget) {
                    return nodeId;
                }
            }
            return '';
        }

        function nodeBelongsToChatGroup(nodeId, groupName) {
            const normalizedGroup = normalizeTagName(groupName);
            const rawNodeId = String(nodeId || '').trim();
            if (!normalizedGroup || !rawNodeId) {
                return false;
            }
            let targetNodeId = rawNodeId;
            let userData = lastFetchedSubscribers[targetNodeId] || getLocalUserRecord(targetNodeId) || null;
            if (!userData) {
                const normalizedNodeId = normalizeTagName(rawNodeId);
                const allCandidates = Object.assign({}, localUserDirectory || {}, lastFetchedSubscribers || {});
                const matchedNodeId = Object.keys(allCandidates).find((candidateId) => normalizeTagName(candidateId) === normalizedNodeId);
                if (matchedNodeId) {
                    targetNodeId = matchedNodeId;
                    userData = allCandidates[matchedNodeId] || null;
                }
            }
            userData = userData || {};
            const userTags = Array.isArray(userData.tags) ? userData.tags : [];
            if (userTags.some((tag) => normalizeTagName(tag) === normalizedGroup)) {
                return true;
            }
            const normalizedNode = normalizeTagName(targetNodeId);
            const normalizedName = normalizeTagName(userData?.name);
            for (const group of (Array.isArray(lastFetchedTempGroups) ? lastFetchedTempGroups : [])) {
                if (normalizeTagName(group?.group_name) !== normalizedGroup) {
                    continue;
                }
                const members = Array.isArray(group?.members) ? group.members : [];
                for (const member of members) {
                    const normalizedMember = normalizeTagName(member);
                    if (!normalizedMember) {
                        continue;
                    }
                    if (normalizedMember === normalizedNode || (normalizedName && normalizedMember === normalizedName)) {
                        return true;
                    }
                }
            }
            return false;
        }

        function messageBelongsToSelectedGroup(msg, groupName) {
            const normalizedGroup = normalizeTagName(groupName);
            if (!normalizedGroup || normalizedGroup === CHAT_GROUP_CHANNEL) {
                return true;
            }
            const text = String(msg?.text || '');
            const mentionTarget = getMessageMentionTarget(text);
            const bracketTargets = getMessageBracketGroupTargets(text);
            const bracketMatch = bracketTargets.includes(normalizedGroup);
            const fromId = String(msg?.from || '').trim();

            if (fromId === 'GATEWAY') {
                if (mentionTarget === normalizedGroup || bracketMatch) {
                    return true;
                }
                if (bracketTargets.length > 0) {
                    return false;
                }
                if (!mentionTarget) {
                    return false;
                }
                const targetNodeId = findNodeIdByMentionTarget(mentionTarget);
                return targetNodeId ? nodeBelongsToChatGroup(targetNodeId, normalizedGroup) : false;
            }

            if (mentionTarget === normalizedGroup || bracketMatch) {
                return true;
            }
            if (mentionTarget || bracketTargets.length > 0) {
                return false;
            }
            return nodeBelongsToChatGroup(fromId, normalizedGroup);
        }
        
        function renderFilteredChat() {
            const chatContainerElement = document.getElementById('chat-messages-container');
            const chatWindow = document.getElementById('chat-window');
            if (!chatContainerElement || !chatWindow) return;
            const showDMs = document.getElementById('show-dms-checkbox')?.checked ?? false;
            const showSMs = document.getElementById('show-sms-checkbox')?.checked ?? false;
            const activeGroup = normalizeTagName(selectedChatGroup);
            const enforceGroupFilter = !!activeGroup && activeGroup !== CHAT_GROUP_CHANNEL;
            const isScrolledToBottom = chatWindow.scrollHeight - chatWindow.clientHeight <= chatWindow.scrollTop + 10;
            const filteredMessages = lastFetchedMessages.filter(msg => {
                const text = (msg.text || '').trim();
                let isServerMessage = false;
                for (const prefix of serverMessagePrefixes) { if (text.replace(/^\x07/, '').startsWith(prefix)) { isServerMessage = true; break; } }
                if (isServerMessage) return showSMs; // Filter for server messages
                // A DM is either flagged with `is_dm` or is an outgoing gateway message targeting a specific user.
                let isConsideredDM = msg.is_dm || (msg.from === 'GATEWAY' && isOutgoingDirectMessage(text));
                if (enforceGroupFilter && !messageBelongsToSelectedGroup(msg, activeGroup)) return false;
                if (isConsideredDM) return showDMs;
                return true;
            });
            if (filteredMessages.length > 0) {
                chatContainerElement.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, false)).join('');
            } else {
                chatContainerElement.innerHTML = `<div class="text-center text-slate-500 py-16"><p>No messages to display with current filters.</p></div>`;
            }
            if (isScrolledToBottom) { chatWindow.scrollTop = chatWindow.scrollHeight; }
        }
        
        function renderDmChat() {
            if (!dmModal || dmModal.style.display === 'none' || !dmChatContainer) return;
            const targetNodeId = dmTargetNodeIdInput.value;
            if (!targetNodeId) { dmChatContainer.innerHTML = ''; updateDmChatActionButtons(''); return; };
            updateDmChatActionButtons(targetNodeId);
            const targetName = lastFetchedSubscribers[targetNodeId]?.name || targetNodeId;
            const normalizedTargetNodeId = normalizeTagName(targetNodeId);
            const normalizedTargetName = normalizeTagName(targetName);
            const filteredMessages = lastFetchedMessages.filter(msg => {
                const mentionTarget = getMessageMentionTarget(msg.text || '');
                const fromGatewayToUser = msg.from === 'GATEWAY'
                    && mentionTarget !== ''
                    && (
                        mentionTarget === normalizedTargetNodeId
                        || (normalizedTargetName !== '' && mentionTarget === normalizedTargetName)
                    );
                // A DM from a user to the gateway is identified by the sender's ID and the `is_dm` flag.
                const fromUserToGateway = msg.from === targetNodeId && msg.is_dm;
                return fromUserToGateway || fromGatewayToUser; // Show messages from the user to the gateway, or from the gateway to the user.
            });
            const isScrolledToBottom = dmChatWindow.scrollHeight - dmChatWindow.clientHeight <= dmChatWindow.scrollTop + 10;
            if (filteredMessages.length > 0) {
                dmChatContainer.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, true)).join('');
            } else {
                dmChatContainer.innerHTML = `<div class="text-center text-slate-500 py-16"><p>No direct messages with this user yet.</p></div>`;
            }
            if (isScrolledToBottom) { dmChatWindow.scrollTop = dmChatWindow.scrollHeight; }
        }

        // ===== panel_src/map_app/09-users.js =====
        function setLocalUserRecord(nodeId, userData) {
            const targetNodeId = String(nodeId || userData?.node_id || '').trim();
            if (!targetNodeId || !userData || typeof userData !== 'object' || Array.isArray(userData)) {
                return;
            }
            localUserDirectory[targetNodeId] = { ...userData, node_id: targetNodeId };
        }

        // Users tab: search, filter and sort happen in the browser on the loaded list.
        let mapUsersLastPayload = null;
        const mapUsersSort = { key: 'node_id', dir: 1 };
        const GB_RESPONDER_TAGS = ['SOS', 'SOSM', 'SOSF', 'SOSP'];

        function gbHeardLabel(ts) {
            const t = Number(ts);
            if (!t) return 'never';
            const mins = Math.max(0, Math.round((Date.now() / 1000 - t) / 60));
            if (mins < 60) return mins + ' min ago';
            if (mins < 48 * 60) return Math.round(mins / 60) + ' h ago';
            return Math.round(mins / 1440) + ' days ago';
        }

        function gbFilterUserRows(rows) {
            const q = String(document.getElementById('users-search')?.value || '').trim().toLowerCase();
            const filter = String(document.getElementById('users-filter')?.value || '');
            const tag = String(document.getElementById('users-tag')?.value || '');
            const now = Date.now() / 1000;
            const out = rows.filter((row) => {
                const tags = Array.isArray(row?.tags) ? row.tags : [];
                if (tag && !tags.includes(tag)) return false;
                const heard = Number(row?.last_heard) || 0;
                if (filter === 'admin' && !tags.includes('ADMIN')) return false;
                if (filter === 'responder' && !tags.some((t) => GB_RESPONDER_TAGS.includes(t))) return false;
                if (filter === 'missing' && !(Array.isArray(row?.missing) && row.missing.length)) return false;
                if (filter === 'blocked' && !row?.blocked) return false;
                if (filter === 'never' && heard) return false;
                if (filter === 'silent7' && !(heard && now - heard > 7 * 86400)) return false;
                if (!q) return true;
                const hay = [row?.node_id, row?.name, row?.full_name, row?.phone_1, row?.email, tags.join(' ')]
                    .map((v) => String(v || '').toLowerCase()).join(' ');
                return hay.includes(q);
            });
            const { key, dir } = mapUsersSort;
            out.sort((a, b) => {
                if (key === 'last_heard') return ((Number(a?.last_heard) || 0) - (Number(b?.last_heard) || 0)) * dir;
                return String(a?.[key] || '').localeCompare(String(b?.[key] || ''), undefined, { sensitivity: 'base', numeric: true }) * dir;
            });
            return out;
        }

        function gbUpdateUserTagOptions(rows) {
            const select = document.getElementById('users-tag');
            if (!select) return;
            const current = select.value;
            const tags = [...new Set(rows.flatMap((row) => (Array.isArray(row?.tags) ? row.tags : [])))].sort();
            select.replaceChildren(new Option('Any tag', ''), ...tags.map((t) => new Option(t, t)));
            select.value = tags.includes(current) ? current : '';
        }

        function gbRefreshUsersView() {
            if (mapUsersLastPayload) renderMapUsersTable(mapUsersLastPayload);
        }
        ['users-search', 'users-filter', 'users-tag'].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.addEventListener(id === 'users-search' ? 'input' : 'change', gbRefreshUsersView);
        });
        document.querySelectorAll('.users-sort').forEach((th) => {
            th.addEventListener('click', () => {
                const key = th.dataset.sort;
                mapUsersSort.dir = mapUsersSort.key === key ? -mapUsersSort.dir : (key === 'last_heard' ? -1 : 1);
                mapUsersSort.key = key;
                document.querySelectorAll('.users-sort').forEach((h) => {
                    h.textContent = h.textContent.replace(/ [\u25B2\u25BC]$/, '');
                });
                th.textContent += mapUsersSort.dir === 1 ? ' \u25B2' : ' \u25BC';
                gbRefreshUsersView();
            });
        });

        function renderMapUsersTable(usersPayload) {
            const tbody = document.getElementById('map-users-table-body');
            if (!tbody) {
                return;
            }
            mapUsersLastPayload = usersPayload;
            const allRows = Array.isArray(usersPayload?.rows) ? usersPayload.rows : [];
            gbUpdateUserTagOptions(allRows);
            const rows = gbFilterUserRows(allRows);
            const countEl = document.getElementById('users-count');
            if (countEl) {
                countEl.textContent = rows.length === allRows.length ? `${allRows.length} subscriber(s)` : `${rows.length} of ${allRows.length} shown`;
            }
            if (rows.length === 0) {
                if (allRows.length) {
                    tbody.innerHTML = '<tr><td colspan="8" class="p-8 text-center text-slate-500">No subscribers match the search or filter.</td></tr>';
                    indexUserEditButtonsByNodeId();
                    return;
                }
                tbody.innerHTML = '<tr><td colspan="8" class="p-8 text-center text-slate-500">No subscribers found.</td></tr>';
                indexUserEditButtonsByNodeId();
                return;
            }
            tbody.innerHTML = rows.map((row) => {
                const nodeId = String(row?.node_id || '').trim();
                const name = String(row?.name || '');
                const fullName = String(row?.full_name || '');
                const phone1 = String(row?.phone_1 || '');
                const assignedRole = String(row?.assigned_role || '');
                const reportedRole = String(row?.reported_role || 'Not reported');
                const roleClass = !row?.reported_role
                    ? 'text-slate-300 italic'
                    : (row?.reported_role_matches ? 'text-green-400' : 'text-yellow-400');
                const tags = Array.isArray(row?.tags) ? row.tags.filter(Boolean) : [];
                const tagsHtml = tags.length
                    ? tags.map((tag) => `<span class="inline-block bg-slate-700 rounded-full px-2 py-1 font-semibold mr-1 mb-1">${escapeHTML(String(tag))}</span>`).join('')
                    : '';
                const displayName = name || nodeId;
                return `
                    <tr class="hover:bg-black/20">
                        <td class="p-4 font-mono">
                            <button type="button" class="text-blue-400 hover:text-blue-300 open-dm-chat" data-node-id="${escapeHTML(nodeId)}" data-node-name="${escapeHTML(displayName)}">${escapeHTML(nodeId)}</button>
                        </td>
                        <td class="p-4">${escapeHTML(name)}</td>
                        <td class="p-4">
                            <div class="flex items-center gap-2">
                                <span class="font-mono text-xs p-1 rounded bg-slate-700 ${roleClass}" title="This is the role being reported by the radio node right now. Green means it matches the assigned role.">${escapeHTML(reportedRole)}</span>
                                <span class="font-medium">${escapeHTML(assignedRole)}</span>
                            </div>
                        </td>
                        <td class="p-4">${escapeHTML(fullName)}</td>
                        <td class="p-4">${escapeHTML(phone1)}</td>
                        <td class="p-4 text-sm ${row?.last_heard ? 'text-slate-300' : 'text-slate-500'}" title="${row?.last_heard ? escapeHTML(new Date(Number(row.last_heard) * 1000).toLocaleString()) : ''}">${escapeHTML(gbHeardLabel(row?.last_heard))}${row?.blocked ? ' <span class="ml-1 text-xs text-red-300">blocked</span>' : ''}</td>
                        <td class="p-4 text-slate-400 text-xs">${tagsHtml}</td>
                        <td class="p-4"><button type="button" class="btn btn-secondary text-sm open-user-edit-modal" data-node-id="${escapeHTML(nodeId)}">More...</button></td>
                    </tr>
                `;
            }).join('');
            indexUserEditButtonsByNodeId();
        }

        async function fetchMapUsersTable(forceFresh = false) {
            const requestHeaders = {};
            if (!forceFresh && mapUsersTableEtag) {
                requestHeaders['If-None-Match'] = mapUsersTableEtag;
            }
            const response = await fetch('/map-items/api_get_admin_tables.php?scope=users', { headers: requestHeaders });
            const responseEtag = response.headers.get('ETag');
            if (responseEtag) {
                mapUsersTableEtag = responseEtag;
            }
            if (response.status === 304) {
                return true;
            }
            if (!response.ok) {
                const tbody = document.getElementById('map-users-table-body');
                if (tbody) {
                    tbody.innerHTML = '<tr><td colspan="8" class="p-8 text-center text-slate-500">Failed to load subscribers.</td></tr>';
                }
                return false;
            }
            const payload = await response.json();
            if (payload?.users?.directory && typeof payload.users.directory === 'object') {
                localUserDirectory = Object.assign(Object.create(null), localUserDirectory || {}, payload.users.directory || {});
            }
            renderMapUsersTable(payload?.users || null);
            return true;
        }

        function ensureMapUsersTableLoaded(forceFresh = false) {
            if (mapUsersFetchInFlight) {
                return mapUsersFetchInFlight;
            }
            const requestPromise = fetchMapUsersTable(forceFresh)
                .catch((error) => {
                    console.error('Failed to load users table:', error);
                    return false;
                })
                .finally(() => {
                    if (mapUsersFetchInFlight === requestPromise) {
                        mapUsersFetchInFlight = null;
                    }
                });
            mapUsersFetchInFlight = requestPromise;
            return requestPromise;
        }

        function getLocalUserRecord(nodeId) {
            const targetNodeId = String(nodeId || '').trim();
            if (!targetNodeId) {
                return null;
            }
            const local = localUserDirectory[targetNodeId];
            if (local && typeof local === 'object' && !Array.isArray(local)) {
                return { ...local, node_id: targetNodeId };
            }
            const button = userEditButtonsByNodeId[targetNodeId] || null;
            if (!button) {
                return null;
            }
            const serialized = String(button.dataset.userData || '').trim();
            if (!serialized) {
                return null;
            }
            try {
                const parsed = JSON.parse(serialized);
                if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                    const normalizedNodeId = String(parsed.node_id || targetNodeId).trim();
                    setLocalUserRecord(normalizedNodeId, parsed);
                    const cached = localUserDirectory[normalizedNodeId] || null;
                    if (cached && typeof cached === 'object' && !Array.isArray(cached)) {
                        return { ...cached, node_id: normalizedNodeId };
                    }
                }
            } catch (err) {
                return null;
            }
            return null;
        }

        function indexUserEditButtonsByNodeId() {
            userEditButtonsByNodeId = Object.create(null);
            document.querySelectorAll('.open-user-edit-modal').forEach((button) => {
                const nodeId = String(button.dataset.nodeId || '').trim();
                if (nodeId) {
                    userEditButtonsByNodeId[nodeId] = button;
                }
            });
        }

        function getDmSubscriberRecord(nodeId) {
            const targetNodeId = String(nodeId || '').trim();
            if (!targetNodeId) {
                return null;
            }
            const raw = lastFetchedSubscribers[targetNodeId];
            if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
                return { node_id: targetNodeId, ...raw };
            }
            return getLocalUserRecord(targetNodeId);
        }

        async function fetchUserRecord(nodeId) {
            const targetNodeId = String(nodeId || '').trim();
            if (!targetNodeId) {
                return null;
            }
            const formData = new FormData();
            formData.append('ajax', 'true');
            formData.append('action', 'get_user');
            formData.append('node_id', targetNodeId);
            formData.append('csrf_token', csrfToken);
            try {
                const response = await fetch(window.location.href, { method: 'POST', body: formData });
                if (!response.ok) {
                    return null;
                }
                const payload = await response.json();
                if (!payload || !payload.success || !payload.exists || !payload.user || typeof payload.user !== 'object') {
                    return null;
                }
                setLocalUserRecord(targetNodeId, payload.user);
                return getLocalUserRecord(targetNodeId);
            } catch (error) {
                console.error('Failed to load user record:', error);
                return null;
            }
        }

        async function ensureUserRecord(nodeId) {
            const targetNodeId = String(nodeId || '').trim();
            if (!targetNodeId) {
                return null;
            }
            const localRecord = getDmSubscriberRecord(targetNodeId);
            if (localRecord) {
                return localRecord;
            }
            return fetchUserRecord(targetNodeId);
        }

        function updateDmChatActionButtons(nodeId) {
            const targetNodeId = String(nodeId || '').trim();
            const hasTarget = targetNodeId !== '';
            const localRecord = getLocalUserRecord(targetNodeId);
            const fallbackName = String(
                lastFetchedSubscribers[targetNodeId]?.name ||
                localRecord?.name ||
                dmChatUserBtn?.dataset?.nodeName ||
                targetNodeId
            );

            if (dmChatUserBtn) {
                dmChatUserBtn.dataset.nodeId = hasTarget ? targetNodeId : '';
                dmChatUserBtn.dataset.nodeName = hasTarget ? fallbackName : '';
                dmChatUserBtn.disabled = !hasTarget;
            }
        }

        function openCreateUserFromDmTarget(nodeId) {
            const targetNodeId = String(nodeId || '').trim();
            if (!targetNodeId) {
                return;
            }
            const localRecord = getLocalUserRecord(targetNodeId);
            const targetName = String(
                lastFetchedSubscribers[targetNodeId]?.name ||
                localRecord?.name ||
                dmChatUserBtn?.dataset?.nodeName ||
                targetNodeId
            );
            const usersTabButton = document.querySelector('.tab-button[data-tab="users"]');
            usersTabButton?.click();
            const newNodeIdInput = document.getElementById('new_node_id');
            const newNameInput = document.getElementById('new_name');
            const newPasswordInput = document.getElementById('new_password');
            if (newNodeIdInput) {
                newNodeIdInput.value = targetNodeId;
            }
            if (newNameInput && !String(newNameInput.value || '').trim()) {
                newNameInput.value = targetName;
            }
            setTimeout(() => {
                if (newPasswordInput) {
                    newPasswordInput.focus();
                } else if (newNameInput) {
                    newNameInput.focus();
                } else if (newNodeIdInput) {
                    newNodeIdInput.focus();
                }
            }, 50);
        }

        // ===== panel_src/map_app/10-messages-and-dm.js =====
        function formatOptimisticChatTimestamp() {
            const now = new Date();
            const hh = String(now.getHours()).padStart(2, '0');
            const mm = String(now.getMinutes()).padStart(2, '0');
            const month = String(now.getMonth() + 1).padStart(2, '0');
            const day = String(now.getDate()).padStart(2, '0');
            return `${hh}:${mm} ${month}/${day}`;
        }

        function addOptimisticGatewayMessage(messageText) {
            const text = String(messageText || '');
            if (!text.trim()) return '';
            const optimisticToken = `gw-${Date.now()}-${Math.random().toString(16).slice(2)}`;
            const optimisticMessage = {
                from: 'GATEWAY',
                text,
                timestamp: formatOptimisticChatTimestamp(),
                is_dm: false,
                _optimistic: true,
                _optimistic_token: optimisticToken
            };
            const key = getChatMessageKey(optimisticMessage);
            if (key) {
                chatMessageKeys.add(key);
            }
            lastFetchedMessages = lastFetchedMessages.concat(optimisticMessage);
            if (lastFetchedMessages.length > 200) {
                lastFetchedMessages = lastFetchedMessages.slice(-200);
                chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
            }
            renderAllChats();
            return optimisticToken;
        }

        function removeOptimisticGatewayMessage(optimisticToken) {
            const token = String(optimisticToken || '').trim();
            if (!token) return;
            const beforeCount = lastFetchedMessages.length;
            lastFetchedMessages = lastFetchedMessages.filter((msg) => String(msg?._optimistic_token || '') !== token);
            if (lastFetchedMessages.length !== beforeCount) {
                chatMessageKeys = new Set(lastFetchedMessages.map(getChatMessageKey).filter(Boolean));
                renderAllChats();
            }
        }
        
        function escapeRegExp(string) { return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
        
        function createMessageHTML(msg, subscribers, isDmContext = false) {
            const fromId = msg.from || 'Unknown';
            let text = (msg.text || '').trim();
            let messageType = '', fromName = 'Unknown', hasBell = false;
            let isSystemMessage = false;
            for (const prefix of serverMessagePrefixes) { if (text.replace(/^\x07/, '').startsWith(prefix)) { isSystemMessage = true; break; } }
            if (isSystemMessage) { messageType = 'system'; } 
            else if (fromId === 'GATEWAY') { messageType = 'outgoing'; fromName = 'You (Gateway)'; } 
            else { fromName = (subscribers[fromId] && subscribers[fromId].name) ? subscribers[fromId].name : fromId; messageType = 'incoming'; }
            if (messageType === 'outgoing' && isDmContext) { 
                const parts = text.split(/ (.*)/s); 
                if (parts.length > 1 && parts[0].startsWith('@')) { text = parts[1]; }
            }
            if (text.startsWith("\x07")) { hasBell = true; text = text.substring(1); }
            if (messageType === 'system') { return `<div class="message message-system"><div class="message-content">${escapeHTML(text)}</div></div>`; }
            const dmPrefix = (msg.is_dm && messageType === 'incoming' && !isDmContext) ? '<span class="font-bold text-yellow-400/80">DM: </span>' : '';
            const bellIndicator = hasBell ? '<span class="text-red-400 font-bold" title="Sent with Bell">🔔 </span>' : '';
            return `<div class="message message-${messageType}"><div class="message-username">${escapeHTML(fromName)}</div><div class="message-content">${bellIndicator}${dmPrefix}${escapeHTML(text)}</div><div class="message-meta"><span class="timestamp">${escapeHTML(msg.timestamp || '')}</span></div></div>`;
        }
        
        function sendAjaxMessage(text, button, isBell = false) {
            if (!text.trim() || button.disabled) return;
            const originalButtonText = button.textContent;
            let allButtons = [mainChatSendBtn, mainChatBellBtn, dmChatSendBtn, dmChatBellBtn].filter(b => b);
            allButtons.forEach(b => { b.disabled = true; });
            button.textContent = '...';
            const isDmContext = !!button.closest('#dm-chat-form');
            let routedText = text;
            const trimmed = text.trim();
            let forcedTargetGroup = '';
            if (!isDmContext && !trimmed.startsWith('@')) {
                if (selectedChatGroup && selectedChatGroup !== CHAT_GROUP_CHANNEL) {
                    forcedTargetGroup = normalizeTagName(selectedChatGroup);
                    routedText = `@${selectedChatGroup} ${trimmed}`;
                } else {
                    routedText = trimmed;
                }
            }
            const routedTrimmed = routedText.trim();
            if (routedTrimmed.toLowerCase().startsWith('@all ') || routedTrimmed.toLowerCase() === '@all') {
                const confirmed = confirm('Send this message to ALL subscribers? This may take time on large networks.');
                if (!confirmed) {
                    allButtons.forEach(b => { b.disabled = false; });
                    button.textContent = originalButtonText;
                    return;
                }
            }
            let messageToSend = routedText;
            if (isBell) {
                if (routedTrimmed.startsWith('@')) {
                    const parts = routedTrimmed.split(/ (.*)/s);
                    messageToSend = `${parts[0]} \x07${parts[1] || ''}`;
                } else {
                    messageToSend = `\x07${routedTrimmed}`;
                }
            }
            const optimisticToken = addOptimisticGatewayMessage(messageToSend);
            
            const csrfToken = document.querySelector('input[name="csrf_token"]').value;
            const formData = new FormData();
            formData.append('ajax', 'true');
            formData.append('action', 'send_broadcast');
            formData.append('broadcast_text', messageToSend);
            if (forcedTargetGroup) {
                formData.append('target_group', forcedTargetGroup);
            }
            formData.append('csrf_token', csrfToken);

            fetch(window.location.href, { method: 'POST', body: formData })
            .then(response => response.json())
            .then(data => {
                if (data.success) { 
                    if (button.closest('#dm-chat-form')) dmChatTextarea.value = ''; 
                    else mainChatTextarea.value = ''; 
                    void updateChat();
                } else {
                    removeOptimisticGatewayMessage(optimisticToken);
                    alert('Failed to send message: ' + data.message);
                }
            })
            .catch(error => {
                removeOptimisticGatewayMessage(optimisticToken);
                console.error('Error sending message:', error);
                alert('An error occurred while sending the message.');
            })
            .finally(() => { allButtons.forEach(b => { b.disabled = false; }); button.textContent = originalButtonText; });
        }

        document.body.addEventListener('input', (event) => {
            const inputEl = event.target && event.target.closest ? event.target.closest('.ops-notes-input') : null;
            if (!inputEl) return;
            const editorEl = inputEl.closest('.ops-notes-editor');
            const nodeId = String(editorEl?.dataset?.nodeId || '').trim();
            if (!nodeId) return;
            opsNotesDraftByNode.set(nodeId, inputEl.value);
            setOpsNotesStatus(nodeId, '', '');
        });

        document.body.addEventListener('click', async (event) => {
            const saveBtn = event.target && event.target.closest ? event.target.closest('.ops-notes-save-btn') : null;
            if (!saveBtn) return;
            event.preventDefault();
            const editorEl = saveBtn.closest('.ops-notes-editor');
            const nodeId = String(editorEl?.dataset?.nodeId || '').trim();
            const inputEl = editorEl ? editorEl.querySelector('.ops-notes-input') : null;
            const nextNotes = inputEl ? normalizeOpsNotesValue(inputEl.value) : '';
            if (!nodeId) {
                alert('Unable to save Ops Notes: missing Node ID.');
                return;
            }
            setOpsNotesStatus(nodeId, '', 'Saving...');
            const result = await saveOpsNotesForNode(nodeId, nextNotes, saveBtn);
            if (result.success) {
                updateLocalOpsNotesCache(nodeId, result.ops_notes);
                setOpsNotesStatus(nodeId, 'ok', result.message || 'Saved.');
            } else {
                setOpsNotesStatus(nodeId, 'err', result.message || 'Save failed.');
            }
        });
        
        mainChatSendBtn?.addEventListener('click', function() { sendAjaxMessage(mainChatTextarea.value, this, false); });
        mainChatBellBtn?.addEventListener('click', function() { sendAjaxMessage(mainChatTextarea.value, this, true); });
        mainChatTextarea?.addEventListener('keydown', function(event) { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); mainChatSendBtn.click(); } });
        renderChatGroupTabs();
        
        async function openDmChat(nodeId, nodeName) {
            if (!dmModal) return;
            dmChatTitle.querySelector('span').textContent = `${nodeId} / ${nodeName}`;
            dmTargetNodeIdInput.value = nodeId;
            if (dmChatUserBtn) {
                dmChatUserBtn.dataset.nodeName = String(nodeName || nodeId || '');
            }
            updateDmChatActionButtons(nodeId);
            dmChatContainer.innerHTML = `<div class="text-center text-slate-500 py-16"><p>Loading messages...</p></div>`;
            dmModal.style.display = 'flex';
            document.body.style.overflow = 'hidden';
            if (!isPollingActive) {
                isPollingActive = true;
            }
            if (!isChatPolling) {
                startChatPolling();
            }
            renderDmChat();
            setTimeout(() => {
                if (dmChatWindow) dmChatWindow.scrollTop = dmChatWindow.scrollHeight;
                if (dmChatTextarea) dmChatTextarea.focus();
            }, 100);
        }
        
        function closeDmChat() {
            if (!dmModal) return;
            dmModal.style.display = 'none';
            document.body.style.overflow = '';
            const activeTab = document.querySelector('.tab-button.active')?.dataset?.tab || '';
            if (activeTab !== 'chat') {
                stopChatPolling();
                if (activeTab === 'status' || activeTab === 'nodes') {
                    isPollingActive = true;
                    startStatusPolling();
                } else {
                    isPollingActive = false;
                    stopStatusPolling();
                }
            }
            dmTargetNodeIdInput.value = '';
            updateDmChatActionButtons('');
        }
        
        document.body.addEventListener('click', function(event) {
            if (event.target.matches('.open-dm-chat')) {
                openDmChat(event.target.dataset.nodeId, event.target.dataset.nodeName);
            }
            if (event.target.matches('.location-btn')) {
                // "Map It" (Nodes and SOS tabs): show the map on the Nodes tab, centred on this node.
                const lat = parseFloat(event.target.dataset.lat);
                const lon = parseFloat(event.target.dataset.lon);
                if (!Number.isFinite(lat) || !Number.isFinite(lon)) return;
                autoFitEnabled = false;  // keep the view on this node; closing a marker popup turns auto-fit back on
                const hadMap = !!map;  // a map made by this click centres itself on gbMapFocus when it is ready
                const nodesBtn = document.querySelector('.tab-button[data-tab="nodes"]');
                if (nodesBtn && !nodesBtn.classList.contains('active')) {
                    gbMapFocus = [lat, lon];
                    nodesBtn.click();  // creates the map the first time; it centres on gbMapFocus
                    if (!nodesBtn.classList.contains('active')) { gbMapFocus = null; return; }
                }
                if (hadMap) {
                    gbMapFocus = null;
                    setTimeout(() => { map.invalidateSize(); map.setView([lat, lon], 15); }, 30);
                }
                document.getElementById('map')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
        });
        
        closeDmModalBtn?.addEventListener('click', closeDmChat);
        
        dmChatForm?.addEventListener('submit', function(e) { 
            e.preventDefault(); 
            const text = dmChatTextarea.value.trim();
            const target = String(dmTargetNodeIdInput.value || '').trim();
            const fullMessage = `@${target} ${text}`;
            sendAjaxMessage(fullMessage, dmChatSendBtn, false); 
        });
        
        dmChatBellBtn?.addEventListener('click', function() { 
            const text = dmChatTextarea.value.trim(); 
            const target = String(dmTargetNodeIdInput.value || '').trim();
            const fullMessage = `@${target} ${text}`;
            sendAjaxMessage(fullMessage, this, true);
        });

        dmChatUserBtn?.addEventListener('click', async function() {
            const nodeId = dmChatUserBtn.dataset.nodeId || dmTargetNodeIdInput.value || '';
            const userRecord = await ensureUserRecord(nodeId);
            closeDmChat();
            if (userRecord) {
                openUserEditModal(userRecord);
                return;
            }
            openCreateUserFromDmTarget(nodeId);
        });
        
        dmChatTextarea?.addEventListener('keydown', function(event) { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); dmChatSendBtn.click(); } });
        
        function updateAddressCoordToggle() {
            const form = document.getElementById('user-edit-form');
            if (!form) return;
            const latInput = form.querySelector('input[name="address_lat"]');
            const lonInput = form.querySelector('input[name="address_lon"]');
            const toggle = form.querySelector('input[name="use_address_coords"]');
            const warning = document.getElementById('address-coords-warning');
            if (!latInput || !lonInput || !toggle) return;
            const lat = parseCoord(latInput.value, -90, 90);
            const lon = parseCoord(lonInput.value, -180, 180);
            const valid = lat !== null && lon !== null;
            toggle.disabled = !valid;
            if (!valid) {
                toggle.checked = false;
            }
            if (warning) {
                warning.style.display = valid ? 'none' : 'block';
            }
        }

        function openUserEditModal(userData) {
            const userEditForm = document.getElementById('user-edit-form');
            if (!userEditModal || !userEditForm) return;
            setLocalUserRecord(userData?.node_id, userData);
            userModalTitle.textContent = `${userData.node_id} / ${userData.name}`;
            userEditForm.querySelector('input[name="node_id"]').value = userData.node_id;
            document.getElementById('user-modal-delete-form').querySelector('input[name="node_id"]').value = userData.node_id;
            userEditForm.querySelector('input[name="name"]').value = userData.name || '';
            userEditForm.querySelector('input[name="full_name"]').value = userData.full_name || '';
            userEditForm.querySelector('select[name="role"]').value = userData.role || '';
            userEditForm.querySelector('input[name="email"]').value = userData.email || '';
            userEditForm.querySelector('input[name="phone_1"]').value = userData.phone_1 || '';
            userEditForm.querySelector('input[name="phone_2"]').value = userData.phone_2 || '';
            userEditForm.querySelector('input[name="address_street"]').value = userData.address?.street || '';
            userEditForm.querySelector('input[name="address_city"]').value = userData.address?.city || '';
            userEditForm.querySelector('input[name="address_state"]').value = userData.address?.state || '';
            userEditForm.querySelector('input[name="address_zip"]').value = userData.address?.zip || '';
            userEditForm.querySelector('input[name="address_lat"]').value = userData.address_lat ?? '';
            userEditForm.querySelector('input[name="address_lon"]').value = userData.address_lon ?? '';
            userEditForm.querySelector('input[name="use_address_coords"]').checked = !!userData.use_address_coords;
            userEditForm.querySelector('textarea[name="notes"]').value = userData.notes || '';
            userEditForm.querySelector('textarea[name="ops_notes"]').value = userData.ops_notes || '';
            userEditForm.querySelector('input[name="tags"]').value = (userData.tags || []).join(', ');
            userEditForm.querySelector('textarea[name="poc_info"]').value = userData.poc_info || '';
            userEditForm.querySelector('input[name="sos_notify"]').value = userData.sos_notify || '';
            userEditForm.querySelector('input[name="alerts"]').checked = userData.alerts || false;
            userEditForm.querySelector('input[name="weather"]').checked = userData.weather || false;
            userEditForm.querySelector('input[name="scheduled_daily_forecast"]').checked = userData.scheduled_daily_forecast || false;
            userEditForm.querySelector('input[name="email_send"]').checked = userData.email_send || false;
            userEditForm.querySelector('input[name="email_receive"]').checked = userData.email_receive || false;
            userEditForm.querySelector('input[name="emailbroadcast"]').checked = userData.emailbroadcast || false;
            userEditForm.querySelector('input[name="node_tag_send"]').checked = userData.node_tag_send || false;
            userEditForm.querySelector('input[name="blocked"]').checked = userData.blocked || false;
            userEditForm.querySelector('input[name="password"]').value = '';
            userEditForm.querySelector('input[name="password_confirm"]').value = '';
            updateAddressCoordToggle();
            const clearForm = document.getElementById('clear-user-password-form');
            if (clearForm) {
                clearForm.querySelector('input[name="node_id"]').value = userData.node_id;
            }
            userEditModal.style.display = 'flex';
            document.body.style.overflow = 'hidden';
        }
        
        function closeUserEditModal() { if (!userEditModal) return; userEditModal.style.display = 'none'; document.body.style.overflow = ''; }
        
        indexUserEditButtonsByNodeId();
        document.body.addEventListener('click', async (event) => {
            const button = event.target.closest('.open-user-edit-modal');
            if (!button) return;
            const nodeId = String(button.dataset.nodeId || '').trim();
            if (!nodeId) {
                return;
            }
            let userData = getLocalUserRecord(nodeId);
            if (!userData) {
                userData = await fetchUserRecord(nodeId);
            }
            if (!userData) {
                alert(`Unable to load user profile for ${nodeId}.`);
                return;
            }
            openUserEditModal(userData);
        });
        document.getElementById('address_lat')?.addEventListener('input', updateAddressCoordToggle);
        document.getElementById('address_lon')?.addEventListener('input', updateAddressCoordToggle);
        closeUserModalBtnHeader?.addEventListener('click', closeUserEditModal);
        closeUserModalBtnFooter?.addEventListener('click', closeUserEditModal);
        clearUserPasswordForm?.addEventListener('submit', (event) => {
            event.preventDefault();
            if (!confirm('Clear the login password for this user?')) return;
            clearUserPasswordForm.submit();
        });
        
        function openBroadcastEditModal(jobData) {
            const broadcastEditForm = document.getElementById('broadcast-edit-form');
            if (!broadcastEditModal || !broadcastEditForm) return;
            broadcastEditModal.querySelector('#broadcast-modal-title span').textContent = `Edit: ${jobData.name || 'Untitled Job'}`;
            broadcastEditForm.querySelector('input[name="job_index"]').value = jobData.job_index;
            document.getElementById('broadcast-modal-delete-form').querySelector('input[name="job_index"]').value = jobData.job_index;
            broadcastEditForm.querySelector('input[name="name"]').value = jobData.name || '';
            let content = jobData.content || '';
            const bellCheckbox = broadcastEditForm.querySelector('input[name="with_bell"]');
            if (content.startsWith("\x07")) { bellCheckbox.checked = true; content = content.substring(1); } else { bellCheckbox.checked = false; }
            broadcastEditForm.querySelector('textarea[name="content"]').value = content;
            broadcastEditForm.querySelector('input[name="enabled"]').checked = jobData.enabled || false;
            broadcastEditForm.querySelector('input[name="interval_mins"]').value = jobData.interval_mins || 60;
            const jobTypeSelector = broadcastEditForm.querySelector('.job-type-selector');
            if (jobData.days) {
                jobTypeSelector.value = 'recurring';
                broadcastEditForm.querySelectorAll('input[name="days[]"]').forEach(cb => { cb.checked = (jobData.days || []).includes(cb.value); });
                broadcastEditForm.querySelector('input[name="start_time"]').value = jobData.start_time || '';
                broadcastEditForm.querySelector('input[name="stop_time"]').value = jobData.stop_time || '';
            } else {
                jobTypeSelector.value = 'event';
                const formatForInput = (dt) => dt ? dt.replace(' ', 'T') : '';
                broadcastEditForm.querySelector('input[name="start_datetime"]').value = formatForInput(jobData.start_datetime);
                broadcastEditForm.querySelector('input[name="stop_datetime"]').value = formatForInput(jobData.stop_datetime);
            }
            toggleJobFields(broadcastEditForm);
            broadcastEditModal.style.display = 'flex';
            document.body.style.overflow = 'hidden';
        }
        
        function closeBroadcastEditModal() { if (!broadcastEditModal) return; broadcastEditModal.style.display = 'none'; document.body.style.overflow = ''; }
        
        // Delegated, so Edit buttons in a broadcast list replaced by live updates still work.
        document.addEventListener('click', (e) => {
            const button = e.target.closest && e.target.closest('.open-broadcast-edit-modal');
            if (button) openBroadcastEditModal(JSON.parse(button.dataset.jobData));
        });
        document.getElementById('close-broadcast-modal-btn')?.addEventListener('click', closeBroadcastEditModal);
        document.getElementById('close-broadcast-modal-btn-footer')?.addEventListener('click', closeBroadcastEditModal);
    });
