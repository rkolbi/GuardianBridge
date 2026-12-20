            // ===== panel_src/mop_app/02-map-and-node-list.js =====
            function initMap() {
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
                map.on('dragstart', () => { autoFitEnabled = false; });
                map.on('zoomstart', () => { autoFitEnabled = false; });
                setTimeout(() => {
                    map.invalidateSize();
                    applyBoundsMinZoom();
                    map.setView([GATEWAY_LAT, GATEWAY_LON], map.getZoom());
                }, 150);
            }
            async function updatePageData() {
                if (updatePageInFlight) {
                    return updatePageInFlight;
                }
                const requestPromise = (async () => {
                    try {
                        const requestHeaders = {};
                        if (nodesEtag) {
                            requestHeaders['If-None-Match'] = nodesEtag;
                        }
                        const response = await fetch(getNodesApiUrl(), { headers: requestHeaders });
                        gbNoteApiResponse(response);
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
                            return true;
                        }
                        lastNodesSignature = nodesSignature;

                        lastNodePositions = {};
                        lastFetchedNodesById = {};
                        nodes.forEach(node => {
                            if (node.node_id) {
                                lastFetchedNodesById[node.node_id] = node;
                            }
                            const coords = getPreferredCoords(node);
                            if (coords && node.node_id) {
                                lastNodePositions[node.node_id] = { lat: coords.lat, lon: coords.lon };
                            }
                        });

                        const activeSosIds = new Set(nodes.filter(n => n.sos).map(n => n.incident_id || n.node_id));
                        acknowledgedSosNodes.forEach(nodeId => {
                            if (!activeSosIds.has(nodeId)) {
                                acknowledgedSosNodes.delete(nodeId);
                            }
                        });

                        updateNodeList(nodes);
                        updateAdminSosList(nodes);
                        updateSosBanner(nodes);
                        updateSosPopup(nodes);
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

            function safetyTimerBadge(node, overdueClass, runningClass) {
                const t = node && node.safety_timer;
                if (!t || !t.due_at) return '';
                const at = new Date(Number(t.due_at) * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
                const text = t.overdue ? `⏱ TIMER RAN OUT ${at}` : `⏱ back by ${at}`;
                const title = `Safety timer: ${Number(t.minutes) || '?'} min` + (t.note ? ` - ${t.note}` : '') +
                    (t.overdue ? '. Ran out with no BACK: contact them.' : '. They send BACK when safe.');
                return `<span class="${t.overdue ? overdueClass : runningClass}" title="${escapeHTML(title)}">${escapeHTML(text)}</span>`;
            }

            function getNodeListSosRole(node) {
                if (node.sos_role === 'SENDER') return { text: 'Awaiting Response', textClass: 'node-role-sender', itemClass: 'node-item-sender' };
                if (node.sos_role === 'RESPONDER') return { text: 'Responding', textClass: 'node-role-responder', itemClass: 'node-item-responder' };
                if (node.sos_role === 'ACKNOWLEDGER') return { text: 'Acknowledged', textClass: 'node-role-ack', itemClass: 'node-item-ack' };
                return { text: '', textClass: '', itemClass: '' };
            }

            function generateNodeListItem(node, isIndented = false) {
                const name = node.name || node.node_id || 'Unknown';
                const nodeId = node.node_id || '';
                const lastHeard = formatRelativeAge(node.lastHeard);
                const statusClass = getStatusClass(node);
                const coords = getPreferredCoords(node);
                const latAttr = coords ? String(coords.lat) : '';
                const lonAttr = coords ? String(coords.lon) : '';
                const sosBadge = node.sos ? '<span class="node-meta" style="color: var(--danger);">SOS</span>' : '';
                const roleMeta = getNodeListSosRole(node);
                const roleBadge = roleMeta.text ? `<span class="node-meta ${roleMeta.textClass}">${escapeHTML(roleMeta.text)}</span>` : '';
                const itemClasses = ['node-item'];
                if (roleMeta.itemClass) itemClasses.push(roleMeta.itemClass);
                if (isIndented) itemClasses.push('node-item-indent');

                return `
                    <div class="${itemClasses.join(' ')}" data-node-id="${escapeHTML(nodeId)}" data-node-name="${escapeHTML(name)}" data-lat="${escapeHTML(latAttr)}" data-lon="${escapeHTML(lonAttr)}" data-last-heard="${escapeHTML(String(node.lastHeard || ''))}">
                        <span class="status-dot ${statusClass}"></span>
                        <div class="node-text">
                            <div class="node-name">${escapeHTML(name)}${nodeId && name !== nodeId ? `<span class="node-id">${escapeHTML(nodeId)}</span>` : ''}</div>
                            <div class="node-meta">Last heard: <span class="node-age">${escapeHTML(lastHeard)}</span> ${sosBadge} ${roleBadge} ${safetyTimerBadge(node, 'node-meta pill-timer-overdue', 'node-meta pill-timer')}</div>
                        </div>
                    </div>
                `;
            }

            function generateNodeListMessageItem(message) {
                return `
                    <div class="node-sos-message"><strong>Message:</strong> ${escapeHTML(message)}</div>
                `;
            }

            function updateNodeList(nodes) {
                const nodeList = document.getElementById('node-list');
                const nodeCount = document.getElementById('node-count');
                if (!nodeList) return;
                if (nodeCount) nodeCount.textContent = nodes.length;

                if (!nodes || nodes.length === 0) {
                    nodeList.innerHTML = isAllNodeScope()
                        ? '<div class="placeholder">No node data available.</div>'
                        : '<div class="placeholder">No live node data available.</div>';
                    return;
                }

                const rows = [];
                const sosSenders = nodes.filter(n => n.sos_role === 'SENDER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                const otherNodes = nodes.filter(n => n.sos_role !== 'SENDER');

                if (sosSenders.length === 0) {
                    const sorted = [...nodes].sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                    sorted.forEach(node => rows.push(generateNodeListItem(node)));
                } else {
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
                        rows.push(generateNodeListItem(sender));
                        if (sender.sos_message_payload) {
                            rows.push(generateNodeListMessageItem(sender.sos_message_payload));
                        }

                        const participants = participantMap.get(sender.node_id) || [];
                        const responders = participants.filter(p => p.sos_role === 'RESPONDER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                        const ackers = participants.filter(p => p.sos_role === 'ACKNOWLEDGER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));

                        responders.forEach(r => rows.push(generateNodeListItem(r, true)));
                        ackers.forEach(a => rows.push(generateNodeListItem(a, true)));
                    });

                    const nonParticipants = otherNodes.filter(n => !n.sos_parent).sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                    if (nonParticipants.length > 0) {
                        rows.push(`<div class="node-list-divider">${isAllNodeScope() ? 'Other Nodes' : 'Other Active Nodes'}</div>`);
                        nonParticipants.forEach(node => rows.push(generateNodeListItem(node)));
                    }
                }

                nodeList.innerHTML = rows.join('');
            }

            function generateAdminNodeRow(node, indentClass = '') {
                let rowClass = '';
                if (node.sos_role === 'SENDER') rowClass = 'row-sos-sender';
                if (node.sos_role === 'RESPONDER') rowClass = 'row-sos-responder';
                if (node.sos_role === 'ACKNOWLEDGER') rowClass = 'row-sos-ack';

                const lastHeardTs = node.lastHeard || '';
                const lastHeardAge = formatRelativeAge(lastHeardTs);
                const staleBadge = getStaleBadge(lastHeardTs);
                const coords = getPreferredCoords(node);
                const hasPosition = !!coords;
                const locationButton = hasPosition ? `<button class="btn btn-secondary btn-sm location-btn" data-lat="${coords.lat}" data-lon="${coords.lon}">Map It</button>` : '';
                const position = hasPosition ? `${coords.lat.toFixed(4)}, ${coords.lon.toFixed(4)}` : '<span class="status-muted">N/A</span>';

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

                const sosIndicator = node.sos ? `<span class="pill-sos">SOS ${escapeHTML(node.sos)}</span>` : '';
                return `
                    <tr class="${rowClass}" data-last-heard="${escapeHTML(String(lastHeardTs))}">
                        <td class="${indentClass}">
                            ${standDownForm}
                            ${sosIndicator}
                            ${safetyTimerBadge(node, 'pill-timer-overdue', 'pill-timer')}
                            <button type="button" class="open-dm-chat" data-node-id="${escapeHTML(node.node_id)}" data-node-name="${escapeHTML(node.name || node.node_id)}">${escapeHTML(node.node_id)}</button>
                            ${node.name ? `<span class="status-muted"> (${escapeHTML(node.name)})</span>` : ''}
                        </td>
                        <td>
                            <span class="last-heard" data-ts="${escapeHTML(String(lastHeardTs))}">${formatTimestamp(lastHeardTs)}</span>
                            <span class="last-heard-age status-muted">${escapeHTML(lastHeardAge)}</span>
                            ${staleBadge}
                        </td>
                        <td>${escapeHTML(String(node.snr ?? ''))}</td>
                        <td>${escapeHTML(String(node.hopsAway ?? ''))}</td>
                        <td>${escapeHTML(String(node.role ?? ''))}</td>
                        <td>${position}</td>
                        <td>${locationButton}</td>
                    </tr>
                `;
            }

            function generateAdminMessageRow(message) {
                return `
                    <tr class="row-sos-message">
                        <td colspan="7"><strong>Message:</strong> ${escapeHTML(message)}</td>
                    </tr>
                `;
            }

            function updateAdminSosList(nodes) {
                const tbody = document.getElementById('admin-sos-node-list-body');
                if (!tbody) return;
                if (!nodes || nodes.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="7" class="status-muted">No live node data available.</td></tr>';
                    return;
                }

                const rows = [];
                const isSosNode = (n) => n.sos || (n.sos_role && n.sos_role !== 'NONE');
                const sosSenders = nodes.filter(n => n.sos_role === 'SENDER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                const otherNodes = nodes.filter(n => n.sos_role !== 'SENDER');

                if (sosSenders.length === 0) {
                    const sosNodes = nodes.filter(isSosNode);
                    sosNodes.sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                    if (sosNodes.length === 0) {
                        tbody.innerHTML = '<tr><td colspan="7" class="status-muted">No active SOS events.</td></tr>';
                        return;
                    }
                    sosNodes.forEach(node => rows.push(generateAdminNodeRow(node)));
                } else {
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
                        rows.push(generateAdminNodeRow(sender));
                        if (sender.sos_message_payload) {
                            rows.push(generateAdminMessageRow(sender.sos_message_payload));
                        }

                        const participants = participantMap.get(sender.node_id) || [];
                        const responders = participants.filter(p => p.sos_role === 'RESPONDER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));
                        const ackers = participants.filter(p => p.sos_role === 'ACKNOWLEDGER').sort((a, b) => (b.lastHeard || 0) - (a.lastHeard || 0));

                        responders.forEach(r => rows.push(generateAdminNodeRow(r, 'indent')));
                        ackers.forEach(a => rows.push(generateAdminNodeRow(a, 'indent')));
                    });
                }

                tbody.innerHTML = rows.join('');
            }

