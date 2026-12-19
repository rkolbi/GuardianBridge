            // ===== panel_src/mop_app/03-sos-popup.js =====
            function updateSosBanner(nodes) {
                const sosBanner = document.getElementById('sos-banner');
                const sosBannerTitle = document.getElementById('sos-banner-title');
                const sosBannerDetails = document.getElementById('sos-banner-details');
                const sosBannerText = document.getElementById('sos-banner-text');
                if (!sosBanner || (!sosBannerTitle || !sosBannerDetails) && !sosBannerText) return;
                activeSosNodeId = null;
                const activeSosNode = nodes.find(node => node.sos && !acknowledgedSosNodes.has(node.incident_id || node.node_id));
                if (activeSosNode) {
                    activeSosNodeId = activeSosNode.incident_id || activeSosNode.node_id;
                    const name = activeSosNode.full_name || activeSosNode.name || activeSosNode.node_id;
                    const msg = (activeSosNode.sos_message_payload || '').trim();
                    const msgText = msg ? msg : 'none';
                    const timeText = formatSosTimestamp(activeSosNode.sos_timestamp);
                    const drillPrefix = activeSosNode.sos_drill ? '[TEST DRILL] ' : '';
                    sosBanner.classList.toggle('sos-banner-drill', !!activeSosNode.sos_drill);
                    if (sosBannerTitle && sosBannerDetails) {
                        sosBannerTitle.textContent = `${drillPrefix}🚨 ACTIVE SOS #${Number(activeSosNode.incident_id)}: ${activeSosNode.sos} from ${name}`;
                        sosBannerDetails.textContent = `Msg: ${msgText} • Time: ${timeText}`;
                    }
                    if (sosBannerText) {
                        sosBannerText.textContent = `${drillPrefix}🚨 ACTIVE ALERT #${Number(activeSosNode.incident_id)}: ${activeSosNode.sos} from ${name} • Msg: ${msgText} • Time: ${timeText}`;
                    }
                    sosBanner.style.display = 'flex';
                } else {
                    sosBanner.style.display = 'none';
                }
                gbUpdateAttention(activeSosNode || null);
                updateSosAudioState();
                updateSosButtons();
            }

            function buildSosEventKey(node) {
                return [
                    node.node_id || '', node.incident_id,
                    node.sos || '',
                    node.sos_timestamp || '',
                    node.sos_message_payload || ''
                ].join('|');
            }

            function getSosDisplayName(node) {
                return node.full_name || node.name || node.node_id || 'Unknown';
            }

            // Space taken at the top by the flashing SOS banner (the cards must stay below it).
            function sosTopReserve() {
                const banner = document.getElementById('sos-banner');
                return banner && banner.style.display !== 'none' ? banner.offsetHeight : 0;
            }

            // SOS cards sit above the status panel when there is room for them; on a shorter screen
            // they cover the status panel instead, so every card's title row (MAP, +/-, close) stays
            // on screen. An SOS matters more than the status summary.
            function positionSosPopup() {
                if (!sosPopupContainer) return;
                const statusPanel = document.getElementById('status-panel');
                const viewportHeight = window.innerHeight || document.documentElement.clientHeight || 800;
                const panels = Array.from(sosPopupContainer.querySelectorAll('.sos-popup'));
                const needed = panels.length * 52 + (panels.some(p => p.dataset.minimized !== '1') ? 260 : 0);
                const above = statusPanel ? (statusPanel.offsetHeight || 0) + 24 : 12;
                const roomAbove = viewportHeight - above - 8 - sosTopReserve();
                sosPopupContainer.style.bottom = statusPanel && roomAbove >= needed ? `${above}px` : '12px';
                layoutSosPopupPanels();
            }

            function setSosPanelMinimized(panelEl, minimized) {
                if (!panelEl) return;
                const isMinimized = !!minimized;
                panelEl.classList.toggle('minimized', isMinimized);
                panelEl.dataset.minimized = isMinimized ? '1' : '0';
                const minimizeBtn = panelEl.querySelector('.sos-popup-minimize');
                if (minimizeBtn) {
                    minimizeBtn.textContent = isMinimized ? '+' : '-';
                    minimizeBtn.setAttribute('aria-label', isMinimized ? 'Expand SOS panel' : 'Minimize SOS panel');
                    minimizeBtn.title = isMinimized ? 'Expand' : 'Minimize';
                }
            }

            function layoutSosPopupPanels() {
                if (!sosPopupContainer) return;
                const panels = Array.from(sosPopupContainer.querySelectorAll('.sos-popup'));
                if (panels.length === 0) return;

                const bottomPx = parseInt(String(sosPopupContainer.style.bottom || '12'), 10) || 12;
                const viewportHeight = window.innerHeight || document.documentElement.clientHeight || 800;
                const topMargin = 8 + sosTopReserve();
                const gap = 8;

                let minimizedHeightTotal = 0;
                let expandedPanel = null;
                panels.forEach((panelEl) => {
                    if (panelEl.dataset.minimized === '1') {
                        panelEl.style.maxHeight = 'none';
                        minimizedHeightTotal += panelEl.offsetHeight;
                    } else if (!expandedPanel) {
                        expandedPanel = panelEl;
                    }
                });
                if (!expandedPanel) return;

                // Never more than fits: a card taller than the space left would push the cards above
                // it (and its own title row) off the top of the screen. Its body scrolls instead.
                const available = Math.max(120, viewportHeight - bottomPx - topMargin - minimizedHeightTotal - (gap * Math.max(0, panels.length - 1)));
                expandedPanel.style.maxHeight = `${available}px`;
            }

            function applySosPanelPresentation() {
                if (!sosPopupContainer) return;
                const preferredOrder = (Array.isArray(sosPopupOrderKeys) && sosPopupOrderKeys.length > 0)
                    ? sosPopupOrderKeys
                    : Array.from(sosPopupPanels.keys());
                const orderedKeys = [];

                if (sosPopupExpandedKey && sosPopupPanels.has(sosPopupExpandedKey)) {
                    preferredOrder.forEach((key) => {
                        if (key !== sosPopupExpandedKey && sosPopupPanels.has(key)) {
                            orderedKeys.push(key);
                        }
                    });
                    orderedKeys.push(sosPopupExpandedKey);
                } else {
                    preferredOrder.forEach((key) => {
                        if (sosPopupPanels.has(key)) {
                            orderedKeys.push(key);
                        }
                    });
                }

                orderedKeys.forEach((key) => {
                    const entry = sosPopupPanels.get(key);
                    if (!entry || !entry.element) return;
                    const isExpanded = !!(sosPopupExpandedKey && key === sosPopupExpandedKey);
                    setSosPanelMinimized(entry.element, !isExpanded);
                    sosPopupContainer.appendChild(entry.element);
                });

                layoutSosPopupPanels();
            }

            function createSosPopupPanel(key) {
                if (!sosPopupContainer) return null;
                const panel = document.createElement('div');
                panel.className = 'sos-popup minimized';
                panel.dataset.key = key;
                panel.dataset.minimized = '1';
                panel.innerHTML = `
                    <div class="sos-popup-header">
                        <span class="sos-popup-title">SOS Received</span>
                        <div class="sos-popup-actions">
                            <button type="button" class="sos-popup-map" disabled>Map</button>
                            <button type="button" class="sos-popup-close sos-popup-minimize" aria-label="Expand SOS panel" title="Expand">+</button>
                        </div>
                    </div>
                    <div class="sos-popup-body">
                        <div class="sos-popup-summary"></div>
                        <div class="sos-popup-section">Person Information</div>
                        <div class="sos-popup-info"></div>
                        <div class="sos-popup-section">Ops Notes</div>
                        <div class="sos-popup-ops-notes"></div>
                    </div>
                `;

                const headerEl = panel.querySelector('.sos-popup-header');
                const mapBtn = panel.querySelector('.sos-popup-map');
                const minimizeBtn = panel.querySelector('.sos-popup-minimize');

                headerEl?.addEventListener('click', (event) => {
                    if (event.target && event.target.closest('.sos-popup-map, .sos-popup-minimize')) {
                        return;
                    }
                    sosPopupExpandedKey = key;
                    applySosPanelPresentation();
                });

                minimizeBtn?.addEventListener('click', (event) => {
                    event.preventDefault();
                    event.stopPropagation();
                    const currentlyMinimized = panel.dataset.minimized === '1';
                    if (currentlyMinimized) {
                        sosPopupExpandedKey = key;
                        applySosPanelPresentation();
                    } else {
                        sosPopupExpandedKey = null;
                        applySosPanelPresentation();
                    }
                });

                mapBtn?.addEventListener('click', (event) => {
                    event.preventDefault();
                    event.stopPropagation();
                    if (!mapBtn || mapBtn.disabled) return;
                    const lat = Number(mapBtn.dataset.lat);
                    const lon = Number(mapBtn.dataset.lon);
                    if (map && Number.isFinite(lat) && Number.isFinite(lon)) {
                        map.setView([lat, lon], Math.max(map.getZoom(), 15));
                        autoFitEnabled = false;
                    }
                });

                return panel;
            }

            function renderSosPopup(panelEl, node) {
                if (!panelEl) return;
                const titleEl = panelEl.querySelector('.sos-popup-title');
                const summaryEl = panelEl.querySelector('.sos-popup-summary');
                const infoEl = panelEl.querySelector('.sos-popup-info');
                const opsNotesEl = panelEl.querySelector('.sos-popup-ops-notes');
                const mapBtn = panelEl.querySelector('.sos-popup-map');
                if (!summaryEl || !infoEl || !opsNotesEl) return;
                const subscriber = lastFetchedSubscribers[node.node_id] || {};
                const user = { ...subscriber, ...node };
                const displayName = getSosDisplayName(user);
                const msg = (user.sos_message_payload || '').trim();
                const msgText = msg ? msg : '—';
                const timeText = formatSosTimestamp(user.sos_timestamp);
                if (titleEl) {
                    const sosType = String(user.sos || 'SOS').trim().toUpperCase();
                    const titleNodeId = String(user.node_id || 'Unknown');
                    const titleUsername = String(user.name || user.full_name || 'Unknown');
                    titleEl.textContent = `${user.sos_drill ? '[TEST DRILL] ' : ''}${sosType} #${Number(user.incident_id)}: ${titleNodeId}/${titleUsername}`;
                }
                panelEl.classList.toggle('sos-popup-drill', !!user.sos_drill);

                const ackNames = Array.isArray(user.sos_acknowledged_names) ? user.sos_acknowledged_names : [];
                const respNames = Array.isArray(user.sos_responding_names) ? user.sos_responding_names : [];
                const summaryRows = [
                    ['Type', (user.sos_drill ? 'TEST DRILL: ' : '') + (user.sos || 'SOS')],
                    ['From', `${displayName} (${user.node_id || 'Unknown'})`],
                    ['Phone', [user.phone_1, user.phone_2].filter(Boolean).join(' / ') || 'not on file'],
                    ['Address', formatAddress(user.address) || 'not on file'],
                    ['Time', timeText],
                    ['Last heard', user.lastHeard ? formatRelativeAge(user.lastHeard) : 'unknown'],
                    ['Message', msgText],
                    ['Acknowledged', ackNames.length ? ackNames.join(', ') : 'nobody yet'],
                    ['Responding', respNames.length ? respNames.join(', ') : 'nobody yet']
                ];

                const ackTimeoutMins = Number(gbOps.dashboard?.readiness?.sos_ack_timeout_mins) || 5;
                const sosAgeMins = (Date.now() - getSosTimestampMs(user.sos_timestamp)) / 60000;
                let warningHtml = '';
                if (!ackNames.length && !respNames.length && Number.isFinite(sosAgeMins) && sosAgeMins >= ackTimeoutMins) {
                    warningHtml = `<div class="gb-sos-warning">⚠️ No responder has acknowledged after ${Math.floor(sosAgeMins)} min.`
                        + (user.sos_escalated_no_ack ? ' The gateway has alerted everyone on the network.' : '')
                        + ' Consider contacting responders directly.</div>';
                }

                summaryEl.innerHTML = warningHtml + summaryRows.map(([label, value]) => `
                    <div class="user-info-row">
                        <div class="user-info-label">${escapeHTML(label)}</div>
                        <div class="user-info-value">${escapeHTML(formatValue(value))}</div>
                    </div>
                `).join('');

                const meshLat = formatCoord(user.latitude, -90, 90);
                const meshLon = formatCoord(user.longitude, -180, 180);
                const addrLat = formatCoord(user.address_lat, -90, 90);
                const addrLon = formatCoord(user.address_lon, -180, 180);
                const preferredCoords = getPreferredCoords(user);
                if (mapBtn) {
                    if (preferredCoords) {
                        mapBtn.disabled = false;
                        mapBtn.dataset.lat = String(preferredCoords.lat);
                        mapBtn.dataset.lon = String(preferredCoords.lon);
                    } else {
                        mapBtn.disabled = true;
                        mapBtn.dataset.lat = '';
                        mapBtn.dataset.lon = '';
                    }
                }

                const infoRows = [
                    ['Node ID', user.node_id],
                    ['Username', user.name],
                    ['Full Name', user.full_name],
                    ['Role', user.role],
                    ['Email', user.email],
                    ['Phone 1', user.phone_1],
                    ['Phone 2', user.phone_2],
                    ['Address', formatAddress(user.address)],
                    ['Mesh Lat', meshLat],
                    ['Mesh Lon', meshLon],
                    ['Address Lat', addrLat],
                    ['Address Lon', addrLon],
                    ['Use Address Coords', user.use_address_coords],
                    ['Tags', user.tags],
                    ['SOS Notify', user.sos_notify],
                    ['POC / NOK', user.poc_info],
                    ['Notes', user.notes]
                ];

                infoEl.innerHTML = infoRows.map(([label, value]) => `
                    <div class="user-info-row">
                        <div class="user-info-label">${escapeHTML(label)}</div>
                        <div class="user-info-value">${escapeHTML(formatValue(value))}</div>
                    </div>
                `).join('');
                opsNotesEl.innerHTML = renderOpsNotesEditorHtml(user.node_id, user.ops_notes, 'sos');
            }

            function updateSosPopup(nodes) {
                if (!sosPopupContainer || !Array.isArray(nodes)) return;
                const activeSosSenders = nodes.filter(node => node.sos && (!node.sos_role || node.sos_role === 'SENDER' || node.sos_role === 'NONE'));
                if (activeSosSenders.length === 0) {
                    sosPopupPanels.forEach((entry) => {
                        if (entry?.element) entry.element.remove();
                    });
                    sosPopupPanels.clear();
                    sosPopupExpandedKey = null;
                    sosPopupOrderKeys = [];
                    sosPopupContainer.style.display = 'none';
                    return;
                }

                activeSosSenders.sort((a, b) => getSosTimestampMs(b.sos_timestamp) - getSosTimestampMs(a.sos_timestamp));
                sosPopupOrderKeys = activeSosSenders.map((node) => buildSosEventKey(node));
                const activeKeys = new Set(activeSosSenders.map((node) => buildSosEventKey(node)));

                Array.from(sosPopupPanels.keys()).forEach((key) => {
                    if (!activeKeys.has(key)) {
                        const entry = sosPopupPanels.get(key);
                        if (entry?.element) {
                            entry.element.remove();
                        }
                        sosPopupPanels.delete(key);
                        if (sosPopupExpandedKey === key) {
                            sosPopupExpandedKey = null;
                        }
                    }
                });

                activeSosSenders.forEach((node) => {
                    const key = buildSosEventKey(node);
                    let entry = sosPopupPanels.get(key);
                    if (!entry || !entry.element) {
                        const panelEl = createSosPopupPanel(key);
                        if (!panelEl) return;
                        entry = { element: panelEl };
                        sosPopupPanels.set(key, entry);
                    }
                    renderSosPopup(entry.element, node);
                });

                sosPopupContainer.style.display = 'flex';
                if (!(sosPopupExpandedKey && sosPopupPanels.has(sosPopupExpandedKey))) {
                    sosPopupExpandedKey = null;
                }
                applySosPanelPresentation();

                positionSosPopup();
            }

