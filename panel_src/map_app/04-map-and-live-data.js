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
        
