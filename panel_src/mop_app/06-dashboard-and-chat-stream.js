            // ===== panel_src/mop_app/06-dashboard-and-chat-stream.js =====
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
                        gbNoteApiResponse(response);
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
                    gbRenderOpsDashboard(data);
                    const health = data.system_health || {};
                    const weather = data.weather_info || {};

                    const healthContainer = document.getElementById('system-health-body');
                    if (healthContainer) {
                        const dispatcherOk = !!health.dispatcher_active;
                        const radioOk = health.radio_connected === null || health.radio_connected === undefined ? null : !!health.radio_connected;
                        const weatherOk = !!health.weather_fetcher_ok;
                        const emailOk = !!health.email_processor_ok;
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
                            <div class="status-line"><span class="status-pill ${restartCount > 0 ? 'warn' : 'ok'}"></span> Restarts ${escapeHTML(String(restartCount))} / result ${escapeHTML(serviceResult)} / substate ${escapeHTML(subState)}</div>
                            <div class="status-line"><span class="status-pill ${execCode === '0' ? 'ok' : 'warn'}"></span> Exec code ${escapeHTML(execCode)} status ${escapeHTML(execStatus)}</div>
                        ` : '';
                        const lastException = String(health.dispatcher_last_exception || '');
                        const exceptionSource = String(health.dispatcher_last_exception_source || '');
                        const exceptionTime = String(health.dispatcher_last_exception_time || '');
                        const exceptionMeta = [exceptionSource, exceptionTime].filter(Boolean).join(' @ ');
                        const alerts = Array.isArray(health.alerts) ? health.alerts : [];
                        const alertsHtml = alerts.length
                            ? `<div class="status-muted" style="margin-top:4px;">${alerts.map((alert) => {
                                const level = String((alert && alert.level) || 'warn').toLowerCase();
                                const levelTag = level === 'critical' ? 'CRIT' : (level === 'warn' ? 'WARN' : 'INFO');
                                const msg = escapeHTML(String((alert && alert.message) || ''));
                                return `<div>[${levelTag}] ${msg}</div>`;
                            }).join('')}</div>`
                            : '<div class="status-muted">No active dispatcher alerts.</div>';
                        healthContainer.innerHTML = `
                            <div class="status-line"><span class="status-pill ${dispatcherOk ? 'ok' : 'fail'}"></span> Dispatcher ${dispatcherOk ? 'active' : 'inactive'}</div>
                            ${serviceMetaHtml}
                            <div class="status-line"><span class="status-pill ${radioOk === null ? '' : (radioOk ? 'ok' : 'fail')}"></span> Radio ${radioOk === null ? 'not known (dispatcher not running)' : (radioOk ? 'connected' : 'disconnected')}</div>
                            <div class="status-line"><span class="status-pill ${weatherOk ? 'ok' : 'warn'}"></span> Weather ${escapeHTML(String(health.weather_fetcher_last_run || 'n/a'))}</div>
                            <div class="status-line"><span class="status-pill ${emailOk ? 'ok' : 'warn'}"></span> Email ${escapeHTML(String(health.email_processor_last_run || 'n/a'))}</div>
                            <div class="status-muted">Last exception: ${lastException ? escapeHTML(lastException) : 'none'}${exceptionMeta ? ` (${escapeHTML(exceptionMeta)})` : ''}</div>
                            ${alertsHtml}
                        `;
                    }

                    const weatherContainer = document.getElementById('weather-body');
                    if (weatherContainer) {
                        const staleLabel = weather.stale ? 'stale' : 'current';
                        const alertText = weather.active_alert || 'No active alerts.';
                        // Each active alert opens its full text (wx_alert_popup.js).
                        const wxList = data.weather_alerts_active && Array.isArray(data.weather_alerts_active.alerts) ? data.weather_alerts_active.alerts : null;
                        const wxAlertsHtml = wxList && wxList.length
                            ? wxList.map((a) => `<div class="mop-wx-alert mop-wx-${['bad', 'warn'].includes(a.level) ? a.level : 'info'}" data-wx-alert="${escapeHTML(String(a.key || ''))}" role="button" tabindex="0" title="Show the full alert">${escapeHTML(String(a.event || 'Alert'))} · ${escapeHTML([a.source, a.times].filter(Boolean).join(' · '))}${a.until ? ` <span class="status-muted">${escapeHTML(String(a.until))}</span>` : ''}</div>`).join('')
                            : `<div>${escapeHTML(String(alertText))}</div>`;
                        const forecastText = weather.forecast_summary || 'No forecast data available.';
                        const stationLabel = weather.station_id ? `Station ${weather.station_id}` : '';
                        weatherContainer.innerHTML = `
                            <div>Temp ${escapeHTML(String(weather.temperature_f ?? 'n/a'))} F, Humidity ${escapeHTML(String(weather.humidity ?? 'n/a'))}%</div>
                            <div class="status-muted">Updated ${escapeHTML(String(weather.last_update || 'n/a'))} ${escapeHTML(String(stationLabel))} (${staleLabel})</div>
                            <div class="status-muted">Forecast ${escapeHTML(String(forecastText))}</div>
                            ${wxAlertsHtml}
                        `;
                    }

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
                            clearButton.classList.add('btn-green');
                            clearButton.title = 'Triggers the full stand-down protocol for this SOS.';
                        } else {
                            nodeIdInput.value = '';
                            clearButton.disabled = true;
                            clearButton.classList.remove('btn-green');
                            clearButton.classList.add('btn-secondary');
                            clearButton.title = 'No active SOS detected.';
                        }
                    }
                        positionSosPopup();
                        return true;
                    } catch (error) {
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
                return true;
            }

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

            function scheduleChatStreamRetry(delayMs = CHAT_STREAM_RETRY_MS) {
                if (!CHAT_STREAM_ENABLED) return;
                if (!isChatPolling || isPollingPaused) return;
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
                if (!isChatPolling || isPollingPaused) return;
                if (chatStreamSource) return;

                const params = new URLSearchParams({
                    after: String(chatCursor),
                    with_subscribers: '1',
                    subscribers_mtime: String(chatSubscribersMtime),
                    temp_groups_token: String(chatTempGroupsToken),
                    timeout_ms: String(CHAT_STREAM_TIMEOUT_MS)
                });
                const stream = new EventSource(`/map-items/api_get_chat_stream.php?${params.toString()}`);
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

