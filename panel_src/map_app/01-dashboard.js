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

