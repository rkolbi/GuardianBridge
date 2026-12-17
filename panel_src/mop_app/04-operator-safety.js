            // ===== panel_src/mop_app/04-operator-safety.js =====
            // ===== Operator safety: frozen-screen banner, sound unlock, SOS attention, readiness, welfare =====
            const gbOps = {
                lastOkPoll: Date.now(),
                authLost: false,
                dashboard: null,
                baseTitle: document.title,
                titleTimer: null,
                titleOn: false,
                notifiedKeys: new Set(),
                wakeLock: null,
            };
            const GB_STALE_MS = Math.max(30000, 3 * POLLING_INTERVAL);

            function gbNoteApiResponse(response) {
                if (!response) return;
                if (response.status === 401 || response.status === 403) {
                    gbOps.authLost = true;
                } else if (response.ok || response.status === 304) {
                    gbOps.authLost = false;
                }
                gbCheckStale();
            }

            function gbNotePollOk() {
                gbOps.lastOkPoll = Date.now();
                gbCheckStale();
            }

            function gbFormatClock(ms) {
                return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            }

            function gbSetBanner(id, html) {
                const el = document.getElementById(id);
                if (!el) return;
                if (html) {
                    el.innerHTML = html;
                    el.hidden = false;
                } else {
                    el.hidden = true;
                    el.innerHTML = '';
                }
            }

            function gbCheckStale() {
                const sinceMs = Date.now() - gbOps.lastOkPoll;
                let html = '';
                let planned = false;
                if (gbOps.authLost) {
                    html = '⛔ <strong>Session expired: this screen is NOT updating.</strong> New SOS alerts will not appear. '
                        + '<a href="mop.php" class="gb-banner-link">Log in again</a>';
                } else if (sinceMs > GB_STALE_MS) {
                    const mins = Math.floor(sinceMs / 60000);
                    html = `⛔ <strong>NOT UPDATING since ${escapeHTML(gbFormatClock(gbOps.lastOkPoll))}</strong>`
                        + ` (${mins < 1 ? 'under a minute' : mins + ' min'}). Check this device's network and the gateway server. `
                        + 'New SOS alerts will not appear until this clears.';
                } else if (gbOps.dashboard && gbOps.dashboard.system_health && gbOps.dashboard.system_health.gateway_maintenance) {
                    // planned: a radio firmware update or a restart an administrator asked for
                    const m = gbOps.dashboard.system_health.gateway_maintenance;
                    planned = true;
                    html = `🛠 <strong>${escapeHTML(String(m.text || 'Gateway maintenance'))}</strong>`
                        + (m.by ? ` (by ${escapeHTML(String(m.by))})` : '')
                        + `: radio messages and new SOS alerts pause, ${escapeHTML(String(m.expect || 'back soon'))}. `
                        + 'This is planned; no need to report it. Messages sent meanwhile go out afterwards.';
                } else if (gbOps.dashboard && gbOps.dashboard.system_health && gbOps.dashboard.system_health.dispatcher_active === false) {
                    const age = Number(gbOps.dashboard.system_health.dispatcher_last_update_age_seconds);
                    html = '⛔ <strong>Gateway service is not running</strong>'
                        + (Number.isFinite(age) ? ` (no update for ${Math.round(age / 60)} min)` : '')
                        + ': radio messages and new SOS alerts are not being received.';
                }
                const staleBanner = document.getElementById('gb-banner-stale');
                if (staleBanner) {
                    staleBanner.classList.toggle('gb-banner-amber', planned);
                    staleBanner.classList.toggle('gb-banner-red', !planned);
                }
                gbSetBanner('gb-banner-stale', html);
            }

            // --- SOS alarm sound ---
            function gbPlayTone() {
                if (!sosAudioContext) return;
                const oscillator = sosAudioContext.createOscillator();
                const gain = sosAudioContext.createGain();
                oscillator.type = 'sine';
                oscillator.frequency.value = 880;
                gain.gain.value = 0.08;
                oscillator.connect(gain);
                gain.connect(sosAudioContext.destination);
                oscillator.start();
                oscillator.stop(sosAudioContext.currentTime + 0.4);
                oscillator.onended = () => {
                    oscillator.disconnect();
                    gain.disconnect();
                };
            }

            function gbSoundState() {
                if (!sosAudioEnabled) return 'off';
                if (!sosAudioContext || sosAudioContext.state !== 'running') return 'blocked';
                return 'ok';
            }

            function gbUpdateSoundBanner() {
                const state = gbSoundState();
                let html = '';
                if (state === 'off') {
                    html = '🔇 <strong>SOS alarm sound is turned OFF.</strong> '
                        + '<button type="button" class="gb-banner-btn" data-gb-action="sound-on">Turn sound on</button>';
                } else if (state === 'blocked') {
                    html = '🔇 <strong>SOS alarm sound is blocked by the browser</strong> until you click this page. '
                        + '<button type="button" class="gb-banner-btn" data-gb-action="sound-unlock">Enable sound</button>';
                }
                gbSetBanner('gb-banner-sound', html);
                const testBtn = document.getElementById('gb-test-alarm');
                if (testBtn) testBtn.textContent = state === 'ok' ? 'Test SOS alarm' : 'Test SOS alarm (enables sound)';
            }

            function gbUnlockSound() {
                ensureSosAudioContext();
                if (sosAudioContext && sosAudioContext.state !== 'running') {
                    sosAudioContext.resume().then(gbUpdateSoundBanner).catch(gbUpdateSoundBanner);
                }
                gbUpdateSoundBanner();
            }

            function gbTestAlarm() {
                if (!sosAudioEnabled) {
                    sosAudioEnabled = true;
                    updateSosButtons();
                }
                gbUnlockSound();
                const play = () => {
                    gbPlayTone();
                    setTimeout(gbPlayTone, 700);
                    setTimeout(gbPlayTone, 1400);
                    gbUpdateSoundBanner();
                };
                if (sosAudioContext && sosAudioContext.state !== 'running') {
                    sosAudioContext.resume().then(play).catch(play);
                } else {
                    play();
                }
            }

            // --- Attention when the tab is in the background or the screen is elsewhere ---
            function gbUpdateAttention(sosNode) {
                if (gbOps.titleTimer) {
                    clearInterval(gbOps.titleTimer);
                    gbOps.titleTimer = null;
                }
                if (!sosNode) {
                    document.title = gbOps.baseTitle;
                    return;
                }
                const name = sosNode.full_name || sosNode.name || sosNode.node_id;
                const label = `${sosNode.sos_drill ? '[TEST] ' : ''}🆘 ${sosNode.sos || 'SOS'}: ${name}`;
                gbOps.titleOn = true;
                document.title = label;
                gbOps.titleTimer = setInterval(() => {
                    gbOps.titleOn = !gbOps.titleOn;
                    document.title = gbOps.titleOn ? label : `⚠️ ${gbOps.baseTitle}`;
                }, 1000);
                gbNotify(sosNode, label);
            }

            function gbNotificationsSupported() {
                return 'Notification' in window && window.isSecureContext;
            }

            function gbNotify(sosNode, label) {
                if (!gbNotificationsSupported() || Notification.permission !== 'granted') return;
                const key = buildSosEventKey(sosNode);
                if (gbOps.notifiedKeys.has(key)) return;
                gbOps.notifiedKeys.add(key);
                try {
                    const n = new Notification(label, {
                        body: (sosNode.sos_message_payload || '').trim() || 'Open the operator panel.',
                        tag: key,
                        requireInteraction: true,
                    });
                    n.onclick = () => { window.focus(); n.close(); };
                } catch (e) {
                    console.error('Notification failed', e);
                }
            }

            async function gbKeepScreenAwake() {
                if (!('wakeLock' in navigator) || document.visibilityState !== 'visible') return;
                try {
                    gbOps.wakeLock = await navigator.wakeLock.request('screen');
                    gbOps.wakeLock.addEventListener('release', () => { gbOps.wakeLock = null; gbRenderDeviceLine(); });
                } catch (e) {
                    gbOps.wakeLock = null;
                }
                gbRenderDeviceLine();
            }

            function gbRenderDeviceLine() {
                const el = document.getElementById('gb-device-line');
                if (!el) return;
                const parts = [];
                if (gbOps.wakeLock) {
                    parts.push('Screen kept awake.');
                } else {
                    parts.push('Set this device to never sleep while it is the incident screen'
                        + (window.isSecureContext ? '.' : ' (automatic only over HTTPS).'));
                }
                if (gbNotificationsSupported()) {
                    if (Notification.permission === 'default') {
                        parts.push('<button type="button" class="gb-link-btn" data-gb-action="notify">Enable desktop SOS alerts</button>');
                    } else if (Notification.permission === 'granted') {
                        parts.push('Desktop SOS alerts on.');
                    }
                }
                el.innerHTML = parts.join(' ');
            }

            // --- Readiness and welfare (view-only) ---
            function gbPill(ok) {
                return `<span class="status-pill ${ok === true ? 'ok' : (ok === false ? 'fail' : 'warn')}"></span>`;
            }

            function gbAgeText(seconds) {
                if (seconds === null || seconds === undefined || !Number.isFinite(Number(seconds))) return 'not yet';
                const s = Number(seconds);
                if (s < 90) return 'just now';
                if (s < 5400) return `${Math.round(s / 60)} min ago`;
                return `${Math.round(s / 3600)} h ago`;
            }

            function gbRenderOpsDashboard(data) {
                gbOps.dashboard = data || null;
                gbCheckStale();
                const r = (data && data.readiness) || null;
                const rEl = document.getElementById('gb-readiness-body');
                if (rEl) {
                    const details = r && r.details;
                    const summary = details ? (details.issues.length
                        ? '<div class="gb-count-help" role="alert">DEGRADED · ' + escapeHTML(details.issues.join(' · ')) + '</div>' : '')
                        + details.lines.map(line => '<div class="status-line">' + escapeHTML(line) + '</div>').join('') : '';
                    if (!r || !r.available) {
                        rEl.innerHTML = summary + '<div class="status-muted">' + (r && r.stale
                            ? 'Not known while the dispatcher is not running (its last readings are out of date).'
                            : 'No readiness data yet.') + '</div>';
                    } else {
                        const cov = r.responder_coverage || {};
                        const covParts = Object.keys(cov).filter(k => Number(cov[k].responders) > 0)
                            .map(k => `${escapeHTML(k)} ${Number(cov[k].reachable)}/${Number(cov[k].responders)}`);
                        const covOk = covParts.length > 0 && Object.values(cov).every(c => !Number(c.responders) || Number(c.reachable) > 0);
                        const net = String(r.internet || 'unknown');
                        rEl.innerHTML = summary + `
                            <div class="status-line">${gbPill(net === 'up')} Internet ${escapeHTML(net.toUpperCase())}${net === 'down' ? ' <span class="status-muted">(SOS and mesh still work)</span>' : ''}</div>
                            <div class="status-line">${gbPill(r.radio_rx_alert ? false : (r.radio_last_rx_age_seconds !== null ? true : null))} Radio heard others ${escapeHTML(gbAgeText(r.radio_last_rx_age_seconds))}${r.radio_rx_alert ? ' <strong>check antenna</strong>' : ''}</div>
                            <div class="status-line">${gbPill(covOk ? true : false)} Responders reachable (last ${Number(r.responder_stale_hours)} h): ${covParts.length ? covParts.join(', ') : 'none tagged'}</div>
                            <div class="status-line">${gbPill(r.noaa_state === 'listening' && !r.noaa_no_station ? true : null)} NOAA radio ${r.noaa_no_station ? 'listening, <strong>no station heard (check antenna)</strong>' : escapeHTML(r.noaa_state)}</div>
                            <div class="status-line">${gbPill(!r.email_configured ? null : !r.email_failing)} Email ${!r.email_configured ? 'not set up' : (r.email_failing ? 'FAILING' : 'OK')}</div>
                            ${Number(r.unsent_messages) > 0 ? `<div class="status-line">${gbPill(null)} ${Number(r.unsent_messages)} radio message(s) waiting</div>` : ''}
                        `;
                    }
                }
                const w = (data && data.welfare) || null;
                const wSection = document.getElementById('gb-welfare-section');
                const wEl = document.getElementById('gb-welfare-body');
                if (wSection && wEl) {
                    if (!w) {
                        wSection.hidden = true;
                    } else {
                        wSection.hidden = false;
                        const c = w.counts || {};
                        const rows = (w.people || []).slice(0, 40).map(p => {
                            const hasPos = p.latitude !== null && p.longitude !== null && Number.isFinite(Number(p.latitude));
                            const pos = hasPos ? `<button type="button" class="gb-link-btn" data-gb-action="zoom" data-lat="${Number(p.latitude)}" data-lon="${Number(p.longitude)}">map</button>` : '<span class="status-muted">no location</span>';
                            return `<div class="gb-welfare-row ${p.status === 'help' ? 'gb-help' : ''}">
                                <span>${p.status === 'help' ? '🆘 HELP' : '… no answer'}</span>
                                <span>${escapeHTML(p.name)}</span>
                                <span class="status-muted">${p.phone ? escapeHTML(p.phone) + ' · ' : ''}heard ${escapeHTML(formatRelativeAge(p.last_heard))}</span>
                                ${pos}
                            </div>`;
                        }).join('');
                        wEl.innerHTML = `
                            <div class="status-line">#${Number(w.id)} ${w.open ? '<strong>open</strong>' : '(closed)'} ·
                                <span class="gb-count-help">${Number(c.help || 0)} need help</span> ·
                                <span class="gb-count-pending">${Number(c.pending || 0)} no answer</span> ·
                                <span class="gb-count-ok">${Number(c.ok || 0)} OK</span> · ${Number(c.resolved || 0)} resolved</div>
                            ${rows || '<div class="status-muted">No outstanding welfare responses.</div>'}
                        `;
                    }
                }
            }

            function gbInitOps() {
                const bar = document.getElementById('gb-ops-banners');
                bar?.addEventListener('click', (ev) => {
                    const action = ev.target?.dataset?.gbAction;
                    if (action === 'sound-on') {
                        sosAudioEnabled = true;
                        updateSosButtons();
                        gbUnlockSound();
                        updateSosAudioState();
                    } else if (action === 'sound-unlock') {
                        gbUnlockSound();
                    }
                });
                document.getElementById('status-panel')?.addEventListener('click', (ev) => {
                    const t = ev.target;
                    const action = t?.dataset?.gbAction;
                    if (t?.id === 'gb-test-alarm') {
                        gbTestAlarm();
                    } else if (action === 'notify' && gbNotificationsSupported()) {
                        Notification.requestPermission().then(gbRenderDeviceLine);
                    } else if (action === 'zoom' && typeof map !== 'undefined' && map) {
                        map.setView([Number(t.dataset.lat), Number(t.dataset.lon)], Math.max(map.getZoom(), 15));
                    }
                });
                // Any interaction unlocks the browser's audio, so the alarm can sound later.
                ['pointerdown', 'keydown', 'touchstart'].forEach((evt) => {
                    document.addEventListener(evt, () => {
                        if (gbSoundState() === 'blocked') gbUnlockSound();
                    }, { passive: true });
                });
                document.addEventListener('visibilitychange', () => {
                    if (document.visibilityState === 'visible') {
                        if (!gbOps.wakeLock) gbKeepScreenAwake();
                        gbCheckStale();
                    }
                });
                window.addEventListener('online', gbCheckStale);
                window.addEventListener('offline', gbCheckStale);
                ensureSosAudioContext();
                gbUpdateSoundBanner();
                gbRenderDeviceLine();
                gbKeepScreenAwake();
                setInterval(gbCheckStale, 5000);
                // Re-render SOS cards so "no ACK for N min" warnings stay current between data changes.
                setInterval(() => {
                    const nodes = Object.values(lastFetchedNodesById || {});
                    if (nodes.some(n => n && n.sos)) updateSosPopup(nodes);
                }, 30000);
            }

