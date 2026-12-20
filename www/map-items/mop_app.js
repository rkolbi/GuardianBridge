// GuardianBridge MOP page script. Values from the server come from window.GB_MOP_CFG,
// set by mop_script.php just before this file loads. Served as a static file so browsers cache it.
// BUILT FILE: edit the parts in panel_src/mop_app/, then run python3 scripts/build_panel_js.py.
        document.addEventListener('DOMContentLoaded', function() {
            // --- GLOBAL STATE & CONFIG ---
            let map;
            let nodeMarkers = {};
            let nodeMarkersMeta = {};
            let lastNodesSignature = '';
            let lastPositionsSignature = '';
            let autoFitEnabled = true;
            let chatCursor = 0;
            let subscribersMtime = 0;
            let chatSubscribersMtime = 0;
            let nodesEtag = '';
            let dashboardEtag = '';
            let chatEtag = '';
            let chatTempGroupsToken = '';
            let lastFetchedMessages = [];
            let chatMessageKeys = new Set();
            let lastFetchedSubscribers = {};
            let subscriberNameTargets = new Set();
            let localUserDirectory = Object.create(null);
            let userEditButtonsByNodeId = Object.create(null);
            let lastFetchedTempGroups = [];
            const CHAT_GROUP_CHANNEL = '__CHANNEL__';
            let selectedChatGroup = '';
            let chatGroupSignature = '';
            let lastFetchedNodesById = {};
            let lastNodePositions = {};
            const sosPopupPanels = new Map();
            let sosPopupExpandedKey = null;
            let sosPopupOrderKeys = [];
            const opsNotesDraftByNode = new Map();
            let userInfoPopupMinimized = false;
            const acknowledgedSosNodes = new Set();
            let activeSosNodeId = null;
            let sosAudioEnabled = true;
            let sosMutedUntil = 0;
            let sosAudioInterval = null;
            let sosMuteCountdownTimer = null;
            let sosAudioContext = null;
            let isStatusPolling = false;
            let isChatPolling = false;
            let statusBackoffMs = 0;
            let chatBackoffMs = 0;
            let statusPollTimer = null;
            let chatPollTimer = null;
            let statusPollInFlight = false;
            let chatPollInFlight = false;
            let updatePageInFlight = null;
            let updateDashboardInFlight = null;
            let updateChatInFlight = null;
            let adminUsersTableEtag = '';
            let adminBroadcastsTableEtag = '';
            let adminUsersFetchInFlight = null;
            let adminBroadcastsFetchInFlight = null;
            let isPollingPaused = document.hidden;
            let chatStreamSource = null;
            let chatStreamRetryTimer = null;
            let chatStreamConnected = false;
            const MAX_BACKOFF_MS = 60000;
            const CHAT_STREAM_ENABLED = false;
            const CHAT_STREAM_TIMEOUT_MS = 20000;
            const CHAT_STREAM_RETRY_MS = 1500;
            const serverMessagePrefixes = [
                '\u2600\uFE0F',
                '\uD83D\uDD2E',
                '\u26A1\uFE0F',
                '\uD83D\uDDD3\uFE0F',
                '\uD83D\uDCE7',
                '\uD83E\uDD16',
                '\u2601\uFE0F',
                '\uD83C\uDD98'
            ];

            const POLLING_INTERVAL = window.GB_MOP_CFG.pollingInterval;
            const CHAT_POLLING_INTERVAL = window.GB_MOP_CFG.chatPollingInterval;
            const STALE_NODE_MINUTES = window.GB_MOP_CFG.staleNodeMinutes;
            const STALE_NODE_SECONDS = Math.max(0, Number(STALE_NODE_MINUTES)) * 60;
            const NODE_SCOPE_LIVE = 'live';
            const NODE_SCOPE_ALL = 'all';
            const GATEWAY_LAT = window.GB_MOP_CFG.gatewayLat;
            const GATEWAY_LON = window.GB_MOP_CFG.gatewayLon;
            const csrfToken = document.getElementById('csrf-token').value;
            let nodeListScope = NODE_SCOPE_LIVE;
            L.Icon.Default.imagePath = '/map-items/';

            const TILE_RADIUS_MILES = 25;
            const EARTH_RADIUS_MILES = 3958.8;

            // ===== panel_src/mop_app/01-formatting.js =====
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

            const sosIcon = new L.Icon({
                iconUrl: '/map-items/marker-icon-red.png',
                shadowUrl: '/map-items/marker-shadow.png',
                iconSize: [25, 41],
                iconAnchor: [12, 41],
                popupAnchor: [1, -34],
                shadowSize: [41, 41]
            });

            function escapeHTML(str) {
                if (str === null || str === undefined) return '';
                return String(str)
                    .replace(/&/g, '&amp;')
                    .replace(/</g, '&lt;')
                    .replace(/>/g, '&gt;')
                    .replace(/"/g, '&quot;')
                    .replace(/'/g, '&#39;');
            }

            function formatRelativeAge(timestamp) {
                if (!timestamp) return 'unknown';
                const ts = Number(timestamp);
                if (!Number.isFinite(ts)) return 'unknown';
                const now = Math.floor(Date.now() / 1000);
                const diff = Math.max(0, now - ts);
                if (diff < 60) return `${diff}s ago`;
                if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
                if (diff < 86400) return `${Math.round(diff / 3600)}h ago`;
                return `${Math.round(diff / 86400)}d ago`;
            }

            function formatTimestamp(timestamp) {
                if (!timestamp) return 'Unknown';
                const months = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];
                const date = new Date(Number(timestamp) * 1000);
                if (Number.isNaN(date.getTime())) return 'Unknown';
                const hours = String(date.getHours()).padStart(2, '0');
                const minutes = String(date.getMinutes()).padStart(2, '0');
                const day = String(date.getDate()).padStart(2, '0');
                const month = months[date.getMonth()];
                const year = String(date.getFullYear()).slice(-2);
                return `${hours}:${minutes} ${day}${month}${year}`;
            }

            function formatSosTimestamp(value) {
                if (!value) return 'Unknown';
                const num = Number(value);
                let date = null;
                if (Number.isFinite(num)) {
                    const ms = num > 1e12 ? num : num * 1000;
                    date = new Date(ms);
                } else {
                    const parsed = Date.parse(value);
                    if (!Number.isNaN(parsed)) {
                        date = new Date(parsed);
                    }
                }
                if (!date || Number.isNaN(date.getTime())) return 'Unknown';
                const options = { year: '2-digit', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' };
                return date.toLocaleString(undefined, options);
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

            function getSosTimestampMs(value) {
                if (!value) return 0;
                const num = Number(value);
                if (Number.isFinite(num)) {
                    return num > 1e12 ? num : num * 1000;
                }
                const parsed = Date.parse(value);
                return Number.isNaN(parsed) ? 0 : parsed;
            }

            function getStaleBadge(timestamp) {
                if (!timestamp) return '<span class="status-muted">unknown</span>';
                const ts = Number(timestamp);
                if (!Number.isFinite(ts)) return '';
                if (STALE_NODE_SECONDS <= 0) return '';
                const now = Math.floor(Date.now() / 1000);
                const diff = Math.max(0, now - ts);
                if (diff >= STALE_NODE_SECONDS) {
                    return '<span class="status-fail">stale</span>';
                }
                return '';
            }

            function getStatusClass(node) {
                if (node.sos) return 'status-sos';
                const ts = Number(node.lastHeard);
                if (!Number.isFinite(ts)) return 'status-warn';
                if (STALE_NODE_SECONDS > 0 && (Math.floor(Date.now() / 1000) - ts) >= STALE_NODE_SECONDS) {
                    return 'status-stale';
                }
                return 'status-ok';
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

            function buildNodesSignature(nodes) {
                if (!Array.isArray(nodes)) return '';
                const parts = nodes.map(n => [
                    n.node_id || '',
                    n.lastHeard || '',
                    n.sos || '',
                    n.sos_timestamp || '',
                    n.sos_role || '',
                    n.sos_parent || '',
                    n.sos_message_payload || '',
                    n.incident_id, n.sos_drill ? 1 : 0,
                    (n.sos_acknowledged_names || []).join(','),
                    (n.sos_responding_names || []).join(','),
                    n.sos_escalated_no_ack ? 1 : 0,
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
                        parts.push(`${n.node_id || ''}:${coords.lat.toFixed(5)},${coords.lon.toFixed(5)}`);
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
                    toggleBtn.textContent = isAllNodeScope() ? 'Show Live' : 'Show All';
                }
            }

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

            // ===== panel_src/mop_app/05-sos-sound-and-markers.js =====
            function ensureSosAudioContext() {
                if (!sosAudioContext) {
                    const AudioCtx = window.AudioContext || window.webkitAudioContext;
                    if (AudioCtx) {
                        sosAudioContext = new AudioCtx();
                        sosAudioContext.onstatechange = gbUpdateSoundBanner;
                    }
                }
                if (sosAudioContext && sosAudioContext.state === 'suspended') {
                    sosAudioContext.resume().catch(() => {});
                }
            }

            function playSosBeep() {
                if (!activeSosNodeId || !sosAudioEnabled || Date.now() < sosMutedUntil) return;
                ensureSosAudioContext();
                gbPlayTone();
            }

            function startSosAudioLoop() {
                if (sosAudioInterval) return;
                playSosBeep();
                sosAudioInterval = setInterval(playSosBeep, 5000);
            }

            function stopSosAudioLoop() {
                if (!sosAudioInterval) return;
                clearInterval(sosAudioInterval);
                sosAudioInterval = null;
            }

            function updateSosAudioState() {
                if (!activeSosNodeId || !sosAudioEnabled || Date.now() < sosMutedUntil) {
                    stopSosAudioLoop();
                } else {
                    startSosAudioLoop();
                }
            }

            function updateSosButtons() {
                const muteBtn = document.getElementById('sos-banner-mute-btn');
                const soundBtn = document.getElementById('sos-banner-sound-btn');
                if (soundBtn) {
                    soundBtn.textContent = sosAudioEnabled ? 'Sound On' : 'Sound Off';
                }
                if (muteBtn) {
                    if (Date.now() < sosMutedUntil) {
                        const remainingMs = Math.max(0, sosMutedUntil - Date.now());
                        const mins = Math.max(1, Math.ceil(remainingMs / 60000));
                        muteBtn.textContent = `Muted ${mins}m`;
                    } else {
                        muteBtn.textContent = 'Mute 5m';
                    }
                }
            }

            function scheduleMuteCountdown() {
                if (sosMuteCountdownTimer) {
                    clearInterval(sosMuteCountdownTimer);
                    sosMuteCountdownTimer = null;
                }
                if (Date.now() < sosMutedUntil) {
                    sosMuteCountdownTimer = setInterval(() => {
                        if (Date.now() >= sosMutedUntil) {
                            clearInterval(sosMuteCountdownTimer);
                            sosMuteCountdownTimer = null;
                            updateSosButtons();
                            updateSosAudioState();
                            return;
                        }
                        updateSosButtons();
                    }, 1000);
                }
            }

            function refreshNodeAges() {
                document.querySelectorAll('.node-item').forEach(item => {
                    const ts = Number(item.dataset.lastHeard || 0);
                    const ageEl = item.querySelector('.node-age');
                    if (ageEl) {
                        ageEl.textContent = formatRelativeAge(ts);
                    }
                });
                document.querySelectorAll('.last-heard').forEach(el => {
                    const ts = Number(el.dataset.ts || 0);
                    const ageEl = el.parentElement?.querySelector('.last-heard-age');
                    if (ageEl) {
                        ageEl.textContent = formatRelativeAge(ts);
                    }
                });
            }

            function updateMapMarkers(nodes) {
                if (!map) return;
                const nodesOnMap = new Set();
                const markersToBound = [];
                const positionsSignature = buildPositionsSignature(nodes);
                const positionsChanged = positionsSignature !== lastPositionsSignature;

                nodes.forEach(node => {
                    const coords = getPreferredCoords(node);
                    if (!coords) return;

                    const node_id = node.node_id;
                    const pos = [coords.lat, coords.lon];
                    nodesOnMap.add(node_id);
                    if (autoFitEnabled) {
                        markersToBound.push(pos);
                    }

                    const labelName = node.name || node.node_id || 'Node';
                    const popupContent = `
                        <div style="font-size: 0.8rem; line-height: 1.3;">
                            <strong>${escapeHTML(node.node_id || 'Unknown')}</strong><br>
                            ${escapeHTML(node.name || 'N/A')}<br>
                            <span style="color: #9ca3af;">Last heard: ${escapeHTML(formatRelativeAge(node.lastHeard))}</span>
                        </div>
                    `;

                    const icon = node.sos ? sosIcon : new L.Icon.Default();
                    if (nodeMarkers[node_id]) {
                        const marker = nodeMarkers[node_id];
                        marker.setLatLng(pos);
                        marker.setPopupContent(popupContent);
                        marker.setTooltipContent(labelName);
                        marker.setIcon(icon);
                    } else {
                        nodeMarkers[node_id] = L.marker(pos, { icon: icon })
                            .addTo(map)
                            .bindPopup(popupContent)
                            .bindTooltip(labelName, { direction: 'top', offset: [0, -10] })
                            .on('click', () => {
                                openDmChat(node_id, labelName);
                                map.setView(pos, Math.max(map.getZoom(), 15));
                            });
                    }
                    nodeMarkersMeta[node_id] = { lat: coords.lat, lon: coords.lon, name: labelName };
                });

                for (const node_id in nodeMarkers) {
                    if (!nodesOnMap.has(node_id)) {
                        map.removeLayer(nodeMarkers[node_id]);
                        delete nodeMarkers[node_id];
                        delete nodeMarkersMeta[node_id];
                    }
                }

                if (autoFitEnabled && markersToBound.length > 0 && positionsChanged) {
                    map.fitBounds(markersToBound, { padding: [40, 40], maxZoom: 16, animate: false });
                }
                lastPositionsSignature = positionsSignature;
            }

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

            // ===== panel_src/mop_app/07-blocklist-and-user-records.js =====
            // --- Blocklist Management (Admin Actions) ---
            const blocklistContainer = document.getElementById('blocklist-container');
            const addBlocklistForm = document.getElementById('add-to-blocklist-form');
            const newBlockedEmailInput = document.getElementById('new-blocked-email');

            async function fetchBlocklist() {
                if (!blocklistContainer) return;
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
                if (!blocklistContainer) return;
                blocklistContainer.innerHTML = '';
                if (!emails || emails.length === 0) {
                    blocklistContainer.innerHTML = '<div class="status-muted">The email blocklist is empty.</div>';
                    return;
                }
                emails.forEach(email => {
                    const emailEl = document.createElement('div');
                    emailEl.className = 'list-item row-between';
                    emailEl.innerHTML = `
                        <span class="font-mono">${escapeHTML(email)}</span>
                        <button type="button" class="btn btn-red btn-sm remove-email-btn" data-email="${escapeHTML(email)}">Remove</button>
                    `;
                    blocklistContainer.appendChild(emailEl);
                });
            }

            function renderBlocklistError(message) {
                if (!blocklistContainer) return;
                blocklistContainer.innerHTML = `<div class="status-fail">${escapeHTML(message)}</div>`;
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
                    fetchBlocklist();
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
                    fetchBlocklist();
                } catch (error) {
                    alert('An error occurred while removing the email.');
                    console.error('Remove Email Error:', error);
                }
            }

            addBlocklistForm?.addEventListener('submit', function(e) {
                e.preventDefault();
                const emailToAdd = newBlockedEmailInput.value.trim();
                if (emailToAdd) {
                    addBlockedEmail(emailToAdd);
                    newBlockedEmailInput.value = '';
                }
            });

            blocklistContainer?.addEventListener('click', function(e) {
                const target = e.target;
                if (target.classList.contains('remove-email-btn')) {
                    const emailToRemove = target.dataset.email;
                    if (emailToRemove && confirm(`Are you sure you want to unblock "${emailToRemove}"?`)) {
                        removeBlockedEmail(emailToRemove);
                    }
                }
            });

            function createMessageHTML(msg, subscribers, isDmContext = false) {
                const fromId = msg.from || 'Unknown';
                let text = (msg.text || '').trim();
                let messageType = '';
                let fromName = 'Unknown';
                let hasBell = false;
                let isSystemMessage = false;
                for (const prefix of serverMessagePrefixes) {
                    if (text.replace(/^\x07/, '').startsWith(prefix)) {
                        isSystemMessage = true;
                        break;
                    }
                }
                if (isSystemMessage) {
                    messageType = 'system';
                } else if (fromId === 'GATEWAY') {
                    messageType = 'outgoing';
                    fromName = 'You (Gateway)';
                } else {
                    messageType = 'incoming';
                    fromName = (subscribers[fromId] && subscribers[fromId].name ? subscribers[fromId].name : fromId);
                }

                if (messageType === 'outgoing' && isDmContext) {
                    const parts = text.split(/ (.*)/s);
                    if (parts.length > 1 && parts[0].startsWith('@')) {
                        text = parts[1];
                    }
                }

                if (text.startsWith("\x07")) {
                    hasBell = true;
                    text = text.substring(1);
                }

                if (messageType === 'system') {
                    return `
                        <div class="message message-system">
                            <div class="message-content">${escapeHTML(text)}</div>
                        </div>
                    `;
                }

                const dmPrefix = (msg.is_dm && messageType === 'incoming' && !isDmContext) ? '<span class="dm-prefix">DM:</span>' : '';
                const bellIndicator = hasBell ? '<span class="bell-indicator">BELL</span>' : '';
                const userData = subscribers[fromId] || null;
                const canShowProfile = messageType === 'incoming' && fromId && fromId !== 'Unknown' && hasUserInfo(userData);
                const usernameHtml = canShowProfile
                    ? `<button type="button" class="message-username chat-username" data-node-id="${escapeHTML(fromId)}" title="View details">${escapeHTML(fromName)}</button>`
                    : `<div class="message-username">${escapeHTML(fromName)}</div>`;

                return `
                    <div class="message message-${messageType}">
                        ${usernameHtml}
                        <div class="message-content">${bellIndicator}${dmPrefix}${escapeHTML(text)}</div>
                        <div class="message-meta">${escapeHTML(msg.timestamp || '')}</div>
                    </div>
                `;
            }

            function hasUserInfo(userData) {
                if (!userData || typeof userData !== 'object') return false;
                if (userData.name || userData.full_name || userData.role || userData.email || userData.phone_1 || userData.phone_2) return true;
                if (userData.notes || userData.ops_notes || userData.poc_info || userData.sos_notify) return true;
                if (userData.address_lat || userData.address_lon || userData.use_address_coords) return true;
                if (Array.isArray(userData.tags) && userData.tags.length > 0) return true;
                if (userData.blocked) return true;
                if (userData.alerts || userData.weather || userData.scheduled_daily_forecast || userData.email_send || userData.email_receive || userData.emailbroadcast || userData.node_tag_send) return true;
                const address = userData.address || {};
                if (address.street || address.city || address.state || address.zip) return true;
                return false;
            }

            function setLocalUserRecord(nodeId, userData) {
                const targetNodeId = String(nodeId || userData?.node_id || '').trim();
                if (!targetNodeId || !userData || typeof userData !== 'object' || Array.isArray(userData)) return;
                localUserDirectory[targetNodeId] = { ...userData, node_id: targetNodeId };
            }

            function getLocalUserRecord(nodeId) {
                const targetNodeId = String(nodeId || '').trim();
                if (!targetNodeId) return null;
                const local = localUserDirectory[targetNodeId];
                if (local && typeof local === 'object' && !Array.isArray(local)) return { ...local, node_id: targetNodeId };
                const button = userEditButtonsByNodeId[targetNodeId] || null;
                if (!button) return null;
                const serialized = String(button.dataset.userData || '').trim();
                if (!serialized) return null;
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

            function getSubscriberUserRecord(nodeId) {
                const targetNodeId = String(nodeId || '').trim();
                if (!targetNodeId) return null;
                const raw = lastFetchedSubscribers[targetNodeId];
                if (raw && typeof raw === 'object' && !Array.isArray(raw)) return { node_id: targetNodeId, ...raw };
                return getLocalUserRecord(targetNodeId);
            }

            async function fetchUserRecord(nodeId) {
                const targetNodeId = String(nodeId || '').trim();
                if (!targetNodeId) return null;
                const formData = new FormData();
                formData.append('ajax', 'true');
                formData.append('action', 'get_user');
                formData.append('node_id', targetNodeId);
                formData.append('csrf_token', csrfToken);
                try {
                    const response = await fetch(window.location.href, { method: 'POST', body: formData });
                    if (!response.ok) return null;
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
                if (!targetNodeId) return null;
                const localRecord = getSubscriberUserRecord(targetNodeId);
                if (localRecord) return localRecord;
                return fetchUserRecord(targetNodeId);
            }

            function openCreateUserFromDmTarget(nodeId) {
                const targetNodeId = String(nodeId || '').trim();
                if (!targetNodeId) return;
                const localRecord = getLocalUserRecord(targetNodeId);
                const targetName = String(
                    lastFetchedSubscribers[targetNodeId]?.name ||
                    localRecord?.name ||
                    lastFetchedNodesById[targetNodeId]?.name ||
                    dmChatUserBtn?.dataset?.nodeName ||
                    targetNodeId
                );
                openAdminPanel('users');
                const newNodeIdInput = document.getElementById('new_node_id');
                const newNameInput = document.getElementById('new_name');
                if (newNodeIdInput) {
                    newNodeIdInput.value = targetNodeId;
                }
                if (newNameInput && !String(newNameInput.value || '').trim()) {
                    newNameInput.value = targetName;
                }
                setTimeout(() => {
                    if (newNameInput) {
                        newNameInput.focus();
                    } else if (newNodeIdInput) {
                        newNodeIdInput.focus();
                    }
                }, 50);
            }

            // ===== panel_src/mop_app/08-chat-groups-and-dm.js =====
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
                if (!tabsContainer) return;

                const groups = buildChatGroupList();
                const unlocked = groups.filter(group => !group.locked);
                const hasSelectedUnlocked = unlocked.some(group => group.name === selectedChatGroup);
                if (!hasSelectedUnlocked) {
                    selectedChatGroup = unlocked.length > 0 ? unlocked[0].name : '';
                }

                if (groups.length === 0) {
                    tabsContainer.innerHTML = '<span class="status-muted">No tag groups available.</span>';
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
                    const activeClass = isActive ? ' active' : '';
                    const lockedClass = isLocked ? ' locked' : '';
                    const labelBase = group.type === 'channel' ? 'Channel' : `@${group.name}`;
                    const tempSuffix = group.type === 'temporary' ? ' (temp)' : '';
                    const lockSuffix = isLocked ? ' [LOCKED]' : '';
                    return `<button type="button" class="chat-group-tab${activeClass}${lockedClass}" data-chat-group="${escapeHTML(group.name)}" ${isLocked ? 'disabled' : ''}>${escapeHTML(labelBase)}${tempSuffix}${lockSuffix}</button>`;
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
                    for (const prefix of serverMessagePrefixes) {
                        if (text.replace(/^\x07/, '').startsWith(prefix)) {
                            isServerMessage = true;
                            break;
                        }
                    }
                    if (isServerMessage) return showSMs;
                    const isConsideredDM = msg.is_dm || (msg.from === 'GATEWAY' && isOutgoingDirectMessage(text));
                    if (enforceGroupFilter && !messageBelongsToSelectedGroup(msg, activeGroup)) return false;
                    if (isConsideredDM) return showDMs;
                    return true;
                });

                if (filteredMessages.length > 0) {
                    chatContainerElement.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, false)).join('');
                } else {
                    chatContainerElement.innerHTML = '<div class="placeholder">No messages to display with current filters.</div>';
                }
                if (isScrolledToBottom) {
                    chatWindow.scrollTop = chatWindow.scrollHeight;
                }
            }

            function renderDmChat() {
                const dmModal = document.getElementById('dm-chat-modal');
                const dmChatContainer = document.getElementById('dm-chat-messages-container');
                const dmChatWindow = document.getElementById('dm-chat-window');
                const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
                const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
                if (!dmModal || dmModal.style.display === 'none' || !dmChatContainer || !dmTargetNodeIdInput) return;
                const targetNodeId = dmTargetNodeIdInput.value;
                if (!targetNodeId) {
                    dmChatContainer.innerHTML = '';
                    if (dmChatInfoBtn) {
                        dmChatInfoBtn.dataset.nodeId = '';
                        dmChatInfoBtn.disabled = true;
                    }
                    if (dmChatUserBtn) {
                        dmChatUserBtn.dataset.nodeId = '';
                        dmChatUserBtn.disabled = true;
                    }
                    return;
                }
                if (dmChatTitleBtn) {
                    const userData = lastFetchedSubscribers[targetNodeId] || null;
                    if (hasUserInfo(userData)) {
                        dmChatTitleBtn.dataset.nodeId = targetNodeId;
                        dmChatTitleBtn.disabled = false;
                    } else {
                        dmChatTitleBtn.dataset.nodeId = '';
                        dmChatTitleBtn.disabled = true;
                    }
                }
                if (dmChatMapBtn) {
                    const pos = lastNodePositions[targetNodeId];
                    if (pos && Number.isFinite(pos.lat) && Number.isFinite(pos.lon)) {
                        dmChatMapBtn.dataset.lat = String(pos.lat);
                        dmChatMapBtn.dataset.lon = String(pos.lon);
                        dmChatMapBtn.disabled = false;
                    } else {
                        dmChatMapBtn.dataset.lat = '';
                        dmChatMapBtn.dataset.lon = '';
                        dmChatMapBtn.disabled = true;
                    }
                }
                if (dmChatInfoBtn) {
                    dmChatInfoBtn.dataset.nodeId = targetNodeId;
                    dmChatInfoBtn.disabled = false;
                }
                if (dmChatUserBtn) {
                    const fallbackName = String(
                        lastFetchedSubscribers[targetNodeId]?.name ||
                        lastFetchedNodesById[targetNodeId]?.name ||
                        targetNodeId
                    );
                    dmChatUserBtn.dataset.nodeId = targetNodeId;
                    dmChatUserBtn.dataset.nodeName = fallbackName;
                    dmChatUserBtn.disabled = false;
                }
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
                    const fromUserToGateway = msg.from === targetNodeId && msg.is_dm;
                    return fromUserToGateway || fromGatewayToUser;
                });
                const isScrolledToBottom = dmChatWindow.scrollHeight - dmChatWindow.clientHeight <= dmChatWindow.scrollTop + 10;
                if (filteredMessages.length > 0) {
                    dmChatContainer.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, true)).join('');
                } else {
                    dmChatContainer.innerHTML = '<div class="placeholder">No direct messages with this user yet.</div>';
                }
                if (isScrolledToBottom) {
                    dmChatWindow.scrollTop = dmChatWindow.scrollHeight;
                }
            }

            function renderAllChats() {
                renderFilteredChat();
                renderDmChat();
            }

            function escapeRegExp(string) { return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

            function openDmChat(nodeId, nodeName) {
                const dmModal = document.getElementById('dm-chat-modal');
                const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
                const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
                const dmChatTextarea = document.getElementById('dm-chat-textarea');
                if (!dmModal || !dmChatTitleBtn || !dmTargetNodeIdInput) return;
                dmChatTitleBtn.textContent = `${nodeId} / ${nodeName}`;
                const userData = lastFetchedSubscribers[nodeId] || null;
                if (hasUserInfo(userData)) {
                    dmChatTitleBtn.dataset.nodeId = nodeId;
                    dmChatTitleBtn.disabled = false;
                } else {
                    dmChatTitleBtn.dataset.nodeId = '';
                    dmChatTitleBtn.disabled = true;
                }
                if (dmChatMapBtn) {
                    const pos = lastNodePositions[nodeId];
                    if (pos && Number.isFinite(pos.lat) && Number.isFinite(pos.lon)) {
                        dmChatMapBtn.dataset.lat = String(pos.lat);
                        dmChatMapBtn.dataset.lon = String(pos.lon);
                        dmChatMapBtn.disabled = false;
                    } else {
                        dmChatMapBtn.dataset.lat = '';
                        dmChatMapBtn.dataset.lon = '';
                        dmChatMapBtn.disabled = true;
                    }
                }
                if (dmChatInfoBtn) {
                    dmChatInfoBtn.dataset.nodeId = nodeId;
                    dmChatInfoBtn.disabled = false;
                }
                if (dmChatUserBtn) {
                    const fallbackName = String(
                        lastFetchedSubscribers[nodeId]?.name ||
                        lastFetchedNodesById[nodeId]?.name ||
                        nodeName ||
                        nodeId
                    );
                    dmChatUserBtn.dataset.nodeId = nodeId;
                    dmChatUserBtn.dataset.nodeName = fallbackName;
                    dmChatUserBtn.disabled = false;
                }
                dmTargetNodeIdInput.value = nodeId;
                dmModal.style.display = 'flex';
                document.body.style.overflow = 'hidden';
                if (!isChatPolling) {
                    startChatPolling();
                }
                updateChat();
                renderDmChat();
                setTimeout(() => {
                    if (dmChatTextarea) dmChatTextarea.focus();
                }, 100);
            }

            function closeDmChat() {
                const dmModal = document.getElementById('dm-chat-modal');
                const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
                const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
                if (!dmModal) return;
                dmModal.style.display = 'none';
                restoreBodyOverflow();
                if (dmTargetNodeIdInput) dmTargetNodeIdInput.value = '';
                if (dmChatTitleBtn) {
                    dmChatTitleBtn.dataset.nodeId = '';
                    dmChatTitleBtn.disabled = true;
                }
                if (dmChatMapBtn) {
                    dmChatMapBtn.dataset.lat = '';
                    dmChatMapBtn.dataset.lon = '';
                    dmChatMapBtn.disabled = true;
                }
                if (dmChatInfoBtn) {
                    dmChatInfoBtn.dataset.nodeId = '';
                    dmChatInfoBtn.disabled = true;
                }
                if (dmChatUserBtn) {
                    dmChatUserBtn.dataset.nodeId = '';
                    dmChatUserBtn.dataset.nodeName = '';
                    dmChatUserBtn.disabled = true;
                }
            }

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

            function sendAjaxMessage(text, button, isBell = false) {
                if (!text.trim() || button.disabled) return;
                const originalButtonText = button.textContent;
                const allButtons = [mainChatSendBtn, mainChatBellBtn, dmChatSendBtn, dmChatBellBtn].filter(b => b);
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
                            if (button.closest('#dm-chat-form')) {
                                dmChatTextarea.value = '';
                            } else {
                                mainChatTextarea.value = '';
                            }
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
                    .finally(() => {
                        allButtons.forEach(b => { b.disabled = false; });
                        button.textContent = originalButtonText;
                    });
            }

            // ===== panel_src/mop_app/09-user-info-and-ops-notes.js =====
            function toggleJobFields(form) {
                if (!form) return;
                const typeSelector = form.querySelector('.job-type-selector');
                const type = typeSelector ? typeSelector.value : 'recurring';
                const recurringFields = form.querySelector('.recurring-fields');
                const eventFields = form.querySelector('.event-fields');
                if (recurringFields && eventFields) {
                    if (type === 'event') {
                        recurringFields.style.display = 'none';
                        eventFields.style.display = '';
                    } else {
                        recurringFields.style.display = '';
                        eventFields.style.display = 'none';
                    }
                }
            }

            function formatAddress(address) {
                if (!address || typeof address !== 'object') return '—';
                const parts = [address.street, address.city, address.state, address.zip].filter(Boolean);
                return parts.length > 0 ? parts.join(', ') : '—';
            }

            function formatValue(value) {
                if (value === null || value === undefined || value === '') return '—';
                if (Array.isArray(value)) return value.length ? value.join(', ') : '—';
                if (typeof value === 'boolean') return value ? 'Yes' : 'No';
                return String(value);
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

            function renderOpsNotesEditorHtml(nodeId, currentValue, contextLabel = '') {
                const safeNode = String(nodeId || '');
                const safeContext = String(contextLabel || '');
                const value = getOpsNotesDraftValue(safeNode, currentValue);
                return `
                    <div class="ops-notes-editor" data-node-id="${escapeHTML(safeNode)}" data-context="${escapeHTML(safeContext)}">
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
                if (lastFetchedNodesById[key] && typeof lastFetchedNodesById[key] === 'object') {
                    lastFetchedNodesById[key].ops_notes = normalized;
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

            function updateAddressCoordToggle() {
                if (!addressLatInput || !addressLonInput || !useAddressCoordsInput) return;
                const lat = parseCoord(addressLatInput.value, -90, 90);
                const lon = parseCoord(addressLonInput.value, -180, 180);
                const valid = lat !== null && lon !== null;
                useAddressCoordsInput.disabled = !valid;
                if (!valid) {
                    useAddressCoordsInput.checked = false;
                }
                if (addressCoordsWarning) {
                    addressCoordsWarning.style.display = valid ? 'none' : 'block';
                }
            }

            function setUserInfoPopupMinimized(minimized) {
                if (!userInfoPopup) return;
                userInfoPopupMinimized = !!minimized;
                userInfoPopup.classList.toggle('minimized', userInfoPopupMinimized);
                if (userInfoMinimizeBtn) {
                    userInfoMinimizeBtn.textContent = userInfoPopupMinimized ? '+' : '-';
                    userInfoMinimizeBtn.setAttribute('aria-label', userInfoPopupMinimized ? 'Expand Info panel' : 'Minimize Info panel');
                    userInfoMinimizeBtn.title = userInfoPopupMinimized ? 'Expand' : 'Minimize';
                }
            }

            function openUserInfoPopup(nodeId) {
                if (!nodeId) return;
                if (!userInfoPopup || !userInfoBody || !userInfoTitle) return;
                const user = lastFetchedSubscribers[nodeId] || {};
                const nodeData = lastFetchedNodesById[nodeId] || {};
                const merged = { ...user, ...nodeData };
                const displayName = merged.name || merged.full_name || nodeId;
                userInfoTitle.textContent = `INFO: ${nodeId}/${displayName}`;
                const meshLat = formatCoord(nodeData.latitude, -90, 90);
                const meshLon = formatCoord(nodeData.longitude, -180, 180);
                const addrLat = formatCoord(merged.address_lat, -90, 90);
                const addrLon = formatCoord(merged.address_lon, -180, 180);
                const lastHeard = formatRelativeAge(nodeData.lastHeard);

                const rows = [
                    ['Node ID', nodeId],
                    ['Username', merged.name],
                    ['Full Name', merged.full_name],
                    ['Role', merged.role],
                    ['Last Heard', lastHeard],
                    ['SOS', merged.sos],
                    ['Email', merged.email],
                    ['Phone 1', merged.phone_1],
                    ['Phone 2', merged.phone_2],
                    ['Address', formatAddress(merged.address)],
                    ['Mesh Lat', meshLat],
                    ['Mesh Lon', meshLon],
                    ['Address Lat', addrLat],
                    ['Address Lon', addrLon],
                    ['Use Address Coords', merged.use_address_coords],
                    ['Tags', merged.tags],
                    ['SOS Notify', merged.sos_notify],
                    ['Notes', merged.notes],
                    ['POC / NOK', merged.poc_info],
                    ['Alerts', merged.alerts],
                    ['Weather', merged.weather],
                    ['Daily Forecast', merged.scheduled_daily_forecast],
                    ['Email Send', merged.email_send],
                    ['Email Receive', merged.email_receive],
                    ['Email Broadcast', merged.emailbroadcast],
                    ['Node Tag Send', merged.node_tag_send],
                    ['Blocked', merged.blocked]
                ];

                userInfoBody.innerHTML = rows.map(([label, value]) => `
                    <div class="user-info-row">
                        <div class="user-info-label">${escapeHTML(label)}</div>
                        <div class="user-info-value">${escapeHTML(formatValue(value))}</div>
                    </div>
                `).join('') + `
                    <div class="sos-popup-section">Ops Notes</div>
                    ${renderOpsNotesEditorHtml(nodeId, merged.ops_notes, 'info')}
                `;

                setUserInfoPopupMinimized(false);
                userInfoPopup.style.display = 'flex';
            }

            function closeUserInfoPopup() {
                if (!userInfoPopup) return;
                userInfoPopup.style.display = 'none';
                setUserInfoPopupMinimized(false);
            }

            const dmModal = document.getElementById('dm-chat-modal');
            const dmChatTitleBtn = document.getElementById('dm-chat-title-btn');
            const dmChatWindow = document.getElementById('dm-chat-window');
            const dmChatContainer = document.getElementById('dm-chat-messages-container');
            const dmChatForm = document.getElementById('dm-chat-form');
            const dmChatTextarea = document.getElementById('dm-chat-textarea');
            const dmChatSendBtn = document.getElementById('dm-chat-send-btn');
            const dmChatBellBtn = document.getElementById('dm-chat-bell-btn');
            const dmChatMapBtn = document.getElementById('dm-chat-map-btn');
            const dmChatInfoBtn = document.getElementById('dm-chat-info-btn');
            const dmChatUserBtn = document.getElementById('dm-chat-user-btn');
            const mainChatTextarea = document.getElementById('main-chat-textarea');
            const mainChatSendBtn = document.getElementById('main-chat-send-btn');
            const mainChatBellBtn = document.getElementById('main-chat-bell-btn');
            const dmTargetNodeIdInput = document.getElementById('dm-target-node-id-input');
            const userInfoPopup = document.getElementById('user-info-popup');
            const userInfoTitle = document.getElementById('user-info-title');
            const userInfoBody = document.getElementById('user-info-body');
            const userInfoMinimizeBtn = document.getElementById('user-info-minimize');
            const userInfoCloseBtn = document.getElementById('user-info-close');
            const sosPopupContainer = document.getElementById('sos-popup-container');
            const userEditModal = document.getElementById('user-edit-modal');
            const userEditForm = document.getElementById('user-edit-form');
            const addressLatInput = userEditForm?.querySelector('input[name="address_lat"]');
            const addressLonInput = userEditForm?.querySelector('input[name="address_lon"]');
            const useAddressCoordsInput = userEditForm?.querySelector('input[name="use_address_coords"]');
            const addressCoordsWarning = document.getElementById('address-coords-warning');
            const closeUserModalBtnHeader = document.getElementById('close-user-modal-btn');
            const closeUserModalBtnFooter = document.getElementById('close-user-modal-btn-footer');
            const userModalTitle = document.getElementById('user-modal-title')?.querySelector('span');
            const broadcastEditModal = document.getElementById('broadcast-edit-modal');
            const closeBroadcastModalBtnHeader = document.getElementById('close-broadcast-modal-btn');
            const closeBroadcastModalBtnFooter = document.getElementById('close-broadcast-modal-btn-footer');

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

            function openUserEditModal(userData) {
                if (!userEditModal || !userEditForm) return;
                setLocalUserRecord(userData?.node_id, userData);
                if (userModalTitle) userModalTitle.textContent = `${userData.node_id} / ${userData.name || userData.node_id}`;
                userEditForm.querySelector('input[name="node_id"]').value = userData.node_id;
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
                userEditForm.querySelector('textarea[name="poc_info"]').value = userData.poc_info || '';
                userEditForm.querySelector('input[name="tags"]').value = (userData.tags || []).join(', ');
                userEditForm.querySelector('input[name="sos_notify"]').value = userData.sos_notify || '';
                userEditForm.querySelector('input[name="alerts"]').checked = userData.alerts || false;
                userEditForm.querySelector('input[name="weather"]').checked = userData.weather || false;
                userEditForm.querySelector('input[name="scheduled_daily_forecast"]').checked = userData.scheduled_daily_forecast || false;
                userEditForm.querySelector('input[name="email_send"]').checked = userData.email_send || false;
                userEditForm.querySelector('input[name="email_receive"]').checked = userData.email_receive || false;
                userEditForm.querySelector('input[name="emailbroadcast"]').checked = userData.emailbroadcast || false;
                userEditForm.querySelector('input[name="node_tag_send"]').checked = userData.node_tag_send || false;
                userEditForm.querySelector('input[name="blocked"]').checked = userData.blocked || false;
                updateAddressCoordToggle();
                userEditModal.style.display = 'flex';
                document.body.style.overflow = 'hidden';
            }

            function closeUserEditModal() {
                if (!userEditModal) return;
                userEditModal.style.display = 'none';
                restoreBodyOverflow();
            }

            function openBroadcastEditModal(jobData) {
                const broadcastEditForm = document.getElementById('broadcast-edit-form');
                if (!broadcastEditModal || !broadcastEditForm) return;
                broadcastEditModal.querySelector('#broadcast-modal-title span').textContent = `Edit: ${jobData.name || 'Untitled Job'}`;
                broadcastEditForm.querySelector('input[name="job_index"]').value = jobData.job_index;
                document.getElementById('broadcast-modal-delete-form').querySelector('input[name="job_index"]').value = jobData.job_index;
                broadcastEditForm.querySelector('input[name="name"]').value = jobData.name || '';
                let content = jobData.content || '';
                const bellCheckbox = broadcastEditForm.querySelector('input[name="with_bell"]');
                if (content.startsWith("\x07")) {
                    bellCheckbox.checked = true;
                    content = content.substring(1);
                } else {
                    bellCheckbox.checked = false;
                }
                broadcastEditForm.querySelector('textarea[name="content"]').value = content;
                broadcastEditForm.querySelector('input[name="enabled"]').checked = jobData.enabled || false;
                broadcastEditForm.querySelector('input[name="interval_mins"]').value = jobData.interval_mins || 60;
                const jobTypeSelector = broadcastEditForm.querySelector('.job-type-selector');
                if (jobData.days) {
                    jobTypeSelector.value = 'recurring';
                    broadcastEditForm.querySelectorAll('input[name="days[]"]').forEach(cb => {
                        cb.checked = (jobData.days || []).includes(cb.value);
                    });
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

            function closeBroadcastEditModal() {
                if (!broadcastEditModal) return;
                broadcastEditModal.style.display = 'none';
                restoreBodyOverflow();
            }

            document.querySelectorAll('.job-type-selector').forEach(select => {
                select.addEventListener('change', function() {
                    toggleJobFields(this.closest('form'));
                });
            });
            toggleJobFields(document.getElementById('broadcast-edit-form'));

            // ===== panel_src/mop_app/10-modals-and-admin-tables.js =====
            // --- Confirm Modal ---
            const confirmModal = document.getElementById('confirm-action-modal');
            const confirmModalText = document.getElementById('confirm-modal-text');
            const confirmBtn = document.getElementById('confirm-modal-confirm-btn');
            const cancelBtn = document.getElementById('confirm-modal-cancel-btn');
            const confirmCloseBtn = document.getElementById('confirm-modal-close-btn');
            let formToSubmit = null;

            function showConfirmModal(message, formElement) {
                formToSubmit = formElement;
                confirmModalText.textContent = message;
                confirmModal.style.display = 'flex';
                document.body.style.overflow = 'hidden';
            }

            function hideConfirmModal() {
                confirmModal.style.display = 'none';
                formToSubmit = null;
                restoreBodyOverflow();
            }

            // Remember which panel a form was in, so the page reopens it with the result.
            function gbEnsureReturnPanel(form) {
                if (!form || !form.matches || !form.matches('form') || (form.method || '').toLowerCase() !== 'post') return;
                const overlay = form.closest('.modal-overlay');
                const id = overlay ? ({ 'user-edit-modal': 'modal-users', 'broadcast-edit-modal': 'modal-broadcasts' }[overlay.id] || overlay.id) : '';
                let field = form.querySelector('input[name="return_panel"]');
                if (!field) {
                    field = document.createElement('input');
                    field.type = 'hidden';
                    field.name = 'return_panel';
                    form.appendChild(field);
                }
                field.value = id;
            }
            document.addEventListener('submit', (e) => gbEnsureReturnPanel(e.target), true);

            confirmBtn?.addEventListener('click', () => {
                if (formToSubmit) {
                    gbEnsureReturnPanel(formToSubmit);
                    formToSubmit.submit();
                }
                hideConfirmModal();
            });
            cancelBtn?.addEventListener('click', hideConfirmModal);
            confirmCloseBtn?.addEventListener('click', hideConfirmModal);

            document.body.addEventListener('submit', function(event) {
                const form = event.target;
                if (form && form.classList && form.classList.contains('stand-down-form')) {
                    event.preventDefault();
                    showConfirmModal(`Stand down the SOS from ${gbFormNode(form)}? The sender and responders are told it is over and check-ins stop. Only do this once the person is confirmed safe.`, form);
                }
            });
            function closeAllModals() {
                document.querySelectorAll('.modal-overlay.active').forEach(modal => {
                    modal.classList.remove('active');
                });
                restoreBodyOverflow();
            }

            function openModal(modalId) {
                closeAllModals();
                const modal = document.getElementById(modalId);
                if (!modal) return;
                modal.classList.add('active');
                document.body.style.overflow = 'hidden';
            }

            function restoreBodyOverflow() {
                const hasActive = document.querySelector('.modal-overlay.active');
                const hasVisible =
                    (userEditModal && userEditModal.style.display === 'flex') ||
                    (broadcastEditModal && broadcastEditModal.style.display === 'flex') ||
                    (confirmModal && confirmModal.style.display === 'flex') ||
                    (dmModal && dmModal.style.display === 'flex');
                if (!hasActive && !hasVisible) {
                    document.body.style.overflow = '';
                }
            }

            function renderMopUsersTable(usersPayload) {
                const tbody = document.getElementById('mop-users-table-body');
                if (!tbody) return;
                const rows = Array.isArray(usersPayload?.rows) ? usersPayload.rows : [];
                if (rows.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="7" class="status-muted">No subscribers found.</td></tr>';
                    indexUserEditButtonsByNodeId();
                    return;
                }
                tbody.innerHTML = rows.map((row) => {
                    const nodeId = String(row?.node_id || '').trim();
                    const name = String(row?.name || '');
                    const fullName = String(row?.full_name || '');
                    const phone1 = String(row?.phone_1 || '');
                    const assignedRole = String(row?.assigned_role || '');
                    const reportedRole = String(row?.reported_role || 'Unknown');
                    const roleClass = reportedRole === 'Unknown'
                        ? 'status-muted'
                        : (row?.reported_role_matches ? 'status-ok' : 'status-warn');
                    const tags = Array.isArray(row?.tags) ? row.tags.filter(Boolean).join(', ') : '';
                    const displayName = name || nodeId;
                    return `
                        <tr>
                            <td class="font-mono">
                                <button type="button" class="open-dm-chat" data-node-id="${escapeHTML(nodeId)}" data-node-name="${escapeHTML(displayName)}">${escapeHTML(nodeId)}</button>
                            </td>
                            <td>${escapeHTML(name)}</td>
                            <td>
                                <div class="role-pill ${roleClass}">${escapeHTML(reportedRole)}</div>
                                <div>${escapeHTML(assignedRole)}</div>
                            </td>
                            <td>${escapeHTML(fullName)}</td>
                            <td>${escapeHTML(phone1)}</td>
                            <td class="status-muted">${escapeHTML(tags || '\u2014')}</td>
                            <td><button type="button" class="btn btn-secondary open-user-edit-modal" data-node-id="${escapeHTML(nodeId)}">More...</button></td>
                        </tr>
                    `;
                }).join('');
                indexUserEditButtonsByNodeId();
            }

            function renderMopBroadcastsTable(broadcastPayload) {
                const tbody = document.getElementById('mop-broadcasts-table-body');
                if (!tbody) return;
                const jobs = Array.isArray(broadcastPayload?.jobs) ? broadcastPayload.jobs : [];
                if (jobs.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="6" class="status-muted">No custom broadcast jobs found.</td></tr>';
                    return;
                }
                const dayOrder = ['MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN'];
                tbody.innerHTML = jobs.map((job) => {
                    const enabled = !!job?.enabled;
                    const name = String(job?.name || 'N/A');
                    const intervalMins = String(job?.interval_mins ?? 'N/A');
                    const days = Array.isArray(job?.days) ? job.days.map((d) => String(d || '').toUpperCase()) : null;
                    const daysHtml = Array.isArray(days)
                        ? dayOrder.map((day) => {
                            const isActive = days.includes(day);
                            return `<span style="color:${isActive ? '#60a5fa' : '#52525b'};">${day.slice(0, 1)}</span>`;
                        }).join(' ')
                        : '<span class="status-muted">Event</span>';
                    const windowText = (job?.start_datetime || job?.stop_datetime)
                        ? `${String(job?.start_datetime || '')} to ${String(job?.stop_datetime || '')}`
                        : `${String(job?.start_time || 'N/A')} - ${String(job?.stop_time || 'N/A')}`;
                    const serialized = escapeHTML(JSON.stringify(job || {}));
                    return `
                        <tr>
                            <td>${enabled ? 'Enabled' : 'Disabled'}</td>
                            <td>${escapeHTML(name)}</td>
                            <td>${daysHtml}</td>
                            <td>${escapeHTML(intervalMins)} mins</td>
                            <td>${escapeHTML(windowText)}</td>
                            <td><button type="button" class="btn btn-secondary open-broadcast-edit-modal" data-job-data="${serialized}">More...</button></td>
                        </tr>
                    `;
                }).join('');
            }

            async function fetchMopAdminTables(scope, forceFresh = false) {
                const normalizedScope = String(scope || '').trim().toLowerCase();
                if (normalizedScope !== 'users' && normalizedScope !== 'broadcasts') {
                    return false;
                }
                const etagRef = normalizedScope === 'users' ? adminUsersTableEtag : adminBroadcastsTableEtag;
                const requestHeaders = {};
                if (!forceFresh && etagRef) {
                    requestHeaders['If-None-Match'] = etagRef;
                }
                const response = await fetch(`/map-items/api_get_admin_tables.php?scope=${encodeURIComponent(normalizedScope)}`, { headers: requestHeaders });
                const responseEtag = response.headers.get('ETag');
                if (responseEtag) {
                    if (normalizedScope === 'users') {
                        adminUsersTableEtag = responseEtag;
                    } else {
                        adminBroadcastsTableEtag = responseEtag;
                    }
                }
                if (response.status === 304) {
                    return true;
                }
                if (!response.ok) {
                    if (normalizedScope === 'users') {
                        const tbody = document.getElementById('mop-users-table-body');
                        if (tbody) {
                            tbody.innerHTML = '<tr><td colspan="7" class="status-muted">Failed to load subscribers.</td></tr>';
                        }
                    } else {
                        const tbody = document.getElementById('mop-broadcasts-table-body');
                        if (tbody) {
                            tbody.innerHTML = '<tr><td colspan="6" class="status-muted">Failed to load broadcasts.</td></tr>';
                        }
                    }
                    return false;
                }
                const payload = await response.json();
                if (normalizedScope === 'users') {
                    if (payload?.users?.directory && typeof payload.users.directory === 'object') {
                        localUserDirectory = Object.assign(Object.create(null), localUserDirectory || {}, payload.users.directory || {});
                    }
                    renderMopUsersTable(payload?.users || null);
                } else {
                    renderMopBroadcastsTable(payload?.broadcasts || null);
                }
                return true;
            }

            function ensureMopUsersTableLoaded(forceFresh = false) {
                if (adminUsersFetchInFlight) {
                    return adminUsersFetchInFlight;
                }
                const requestPromise = fetchMopAdminTables('users', forceFresh)
                    .catch((error) => {
                        console.error('Failed to load users table:', error);
                        return false;
                    })
                    .finally(() => {
                        if (adminUsersFetchInFlight === requestPromise) {
                            adminUsersFetchInFlight = null;
                        }
                    });
                adminUsersFetchInFlight = requestPromise;
                return requestPromise;
            }

            function ensureMopBroadcastsTableLoaded(forceFresh = false) {
                if (adminBroadcastsFetchInFlight) {
                    return adminBroadcastsFetchInFlight;
                }
                const requestPromise = fetchMopAdminTables('broadcasts', forceFresh)
                    .catch((error) => {
                        console.error('Failed to load broadcasts table:', error);
                        return false;
                    })
                    .finally(() => {
                        if (adminBroadcastsFetchInFlight === requestPromise) {
                            adminBroadcastsFetchInFlight = null;
                        }
                    });
                adminBroadcastsFetchInFlight = requestPromise;
                return requestPromise;
            }

            function openAdminPanel(tab) {
                const modalMap = {
                    chat: 'modal-chat',
                    actions: 'modal-actions',
                    broadcasts: 'modal-broadcasts',
                    users: 'modal-users',
                    stock: 'modal-stock'
                };
                const modalId = modalMap[tab] || 'modal-actions';
                openModal(modalId);
                if (tab === 'chat') {
                    if (!isChatPolling) {
                        startChatPolling();
                    }
                    renderChatGroupTabs();
                    renderFilteredChat();
                    updateChat();
                }
                if (tab === 'actions') {
                    fetchBlocklist();
                }
                if (tab === 'users') {
                    void ensureMopUsersTableLoaded(false);
                }
                if (tab === 'broadcasts') {
                    void ensureMopBroadcastsTableLoaded(false);
                }
                if (tab === 'stock' && window.GBStockView) {
                    const stockEl = document.getElementById('gb-stock-view');
                    if (!stockEl.gbStock) {
                        stockEl.gbStock = window.GBStockView.mount(stockEl, {
                            panel: 'mop',
                            csrfToken,
                            onData: (data) => window.GBStockView.renderSummary(document.getElementById('gb-stock-summary'), data),
                        });
                    }
                    stockEl.gbStock.refresh();
                }
            }

            function initModals() {
                document.querySelectorAll('.panel-btn').forEach(button => {
                    button.addEventListener('click', () => {
                        const tab = button.dataset.adminTab || '';
                        openAdminPanel(tab);
                    });
                });

                document.querySelectorAll('[data-close]').forEach(button => {
                    button.addEventListener('click', closeAllModals);
                });

                document.querySelectorAll('.modal-overlay').forEach(modal => {
                    modal.addEventListener('click', (event) => {
                        if (event.target !== modal) return;
                        if (modal.id === 'confirm-action-modal') {
                            hideConfirmModal();
                            return;
                        }
                        if (modal.id === 'user-edit-modal') {
                            closeUserEditModal();
                            return;
                        }
                        if (modal.id === 'broadcast-edit-modal') {
                            closeBroadcastEditModal();
                            return;
                        }
                        closeAllModals();
                    });
                });

                document.addEventListener('keydown', (event) => {
                    if (event.key !== 'Escape') return;
                    if (confirmModal && confirmModal.style.display === 'flex') {
                        hideConfirmModal();
                        return;
                    }
                    if (userEditModal && userEditModal.style.display === 'flex') {
                        closeUserEditModal();
                        return;
                    }
                    if (broadcastEditModal && broadcastEditModal.style.display === 'flex') {
                        closeBroadcastEditModal();
                        return;
                    }
                    closeAllModals();
                });

            }

            // ===== panel_src/mop_app/11-polling-and-startup.js =====
            function startStatusPolling() {
                if (isStatusPolling) return;
                isStatusPolling = true;
                statusBackoffMs = POLLING_INTERVAL;
                runStatusPoll();
            }

            function startChatPolling() {
                if (isChatPolling) return;
                isChatPolling = true;
                chatBackoffMs = CHAT_POLLING_INTERVAL;
                if (CHAT_STREAM_ENABLED && !isPollingPaused) {
                    startChatStream();
                }
                runChatPoll();
            }

            function scheduleStatusPoll(delay) {
                if (statusPollTimer) clearTimeout(statusPollTimer);
                statusPollTimer = setTimeout(runStatusPoll, delay);
            }

            function scheduleChatPoll(delay) {
                if (chatPollTimer) clearTimeout(chatPollTimer);
                chatPollTimer = setTimeout(runChatPoll, delay);
            }

            async function runStatusPoll() {
                if (!isStatusPolling) return;
                if (isPollingPaused) {
                    scheduleStatusPoll(POLLING_INTERVAL);
                    return;
                }
                if (statusPollInFlight) {
                    scheduleStatusPoll(statusBackoffMs || POLLING_INTERVAL);
                    return;
                }
                statusPollInFlight = true;
                let okNodes = false;
                let okDash = false;
                try {
                    okNodes = await updatePageData();
                    okDash = await updateDashboardData();
                } finally {
                    statusPollInFlight = false;
                }
                if (okNodes && okDash) {
                    gbNotePollOk();
                    statusBackoffMs = POLLING_INTERVAL;
                } else {
                    statusBackoffMs = Math.min(MAX_BACKOFF_MS, Math.max(POLLING_INTERVAL, statusBackoffMs * 2));
                }
                if (!isStatusPolling) {
                    return;
                }
                scheduleStatusPoll(statusBackoffMs);
            }

            async function runChatPoll() {
                if (!isChatPolling) return;
                if (isPollingPaused) {
                    stopChatStream();
                    scheduleChatPoll(CHAT_POLLING_INTERVAL);
                    return;
                }
                if (chatPollInFlight) {
                    scheduleChatPoll(chatBackoffMs || CHAT_POLLING_INTERVAL);
                    return;
                }
                chatPollInFlight = true;
                let okChat = true;
                try {
                    if (CHAT_STREAM_ENABLED) {
                        if (!chatStreamSource && !chatStreamRetryTimer) {
                            startChatStream();
                        }
                        okChat = true;
                    } else {
                        okChat = await updateChat();
                    }
                } finally {
                    chatPollInFlight = false;
                }
                if (okChat) {
                    chatBackoffMs = CHAT_POLLING_INTERVAL;
                } else {
                    chatBackoffMs = Math.min(MAX_BACKOFF_MS, Math.max(CHAT_POLLING_INTERVAL, chatBackoffMs * 2));
                }
                if (!isChatPolling) {
                    return;
                }
                scheduleChatPoll(chatBackoffMs);
            }

            document.getElementById('node-list').addEventListener('click', function(event) {
                const item = event.target.closest('.node-item');
                if (!item) return;
                const nodeId = item.dataset.nodeId;
                const nodeName = item.dataset.nodeName || nodeId;
                openDmChat(nodeId, nodeName);
            });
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

            document.body.addEventListener('click', function(event) {
                const button = event.target.closest('.open-dm-chat');
                if (!button) return;
                const nodeId = button.dataset.nodeId;
                const nodeName = button.dataset.nodeName || nodeId;
                closeAllModals();
                closeUserEditModal();
                closeBroadcastEditModal();
                hideConfirmModal();
                openDmChat(nodeId, nodeName);
            });

            document.body.addEventListener('click', function(event) {
                const usernameButton = event.target.closest('.chat-username');
                if (!usernameButton) return;
                const nodeId = usernameButton.dataset.nodeId;
                if (!nodeId) return;
                openUserInfoPopup(nodeId);
            });

            document.body.addEventListener('click', function(event) {
                if (event.target.matches('.location-btn')) {
                    const { lat, lon } = event.target.dataset;
                    if (map && lat && lon) {
                        map.setView([lat, lon], Math.max(map.getZoom(), 15));
                        autoFitEnabled = false;
                    }
                }
            });

            indexUserEditButtonsByNodeId();
            document.body.addEventListener('click', async (event) => {
                const button = event.target.closest('.open-user-edit-modal');
                if (!button) return;
                const nodeId = String(button.dataset.nodeId || '').trim();
                if (!nodeId) return;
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
            addressLatInput?.addEventListener('input', updateAddressCoordToggle);
            addressLonInput?.addEventListener('input', updateAddressCoordToggle);
            closeUserModalBtnHeader?.addEventListener('click', closeUserEditModal);
            closeUserModalBtnFooter?.addEventListener('click', closeUserEditModal);

            document.body.addEventListener('click', (event) => {
                const button = event.target.closest('.open-broadcast-edit-modal');
                if (!button) return;
                try {
                    const jobData = JSON.parse(String(button.dataset.jobData || '{}'));
                    openBroadcastEditModal(jobData);
                } catch (error) {
                    console.error('Invalid broadcast job payload:', error);
                }
            });
            closeBroadcastModalBtnHeader?.addEventListener('click', closeBroadcastEditModal);
            closeBroadcastModalBtnFooter?.addEventListener('click', closeBroadcastEditModal);

            document.getElementById('show-dms-checkbox')?.addEventListener('change', renderFilteredChat);
            document.getElementById('show-sms-checkbox')?.addEventListener('change', renderFilteredChat);

            if (userInfoMinimizeBtn) {
                userInfoMinimizeBtn.textContent = '-';
                userInfoMinimizeBtn.setAttribute('aria-label', 'Minimize Info panel');
                userInfoMinimizeBtn.title = 'Minimize';
            }
            userInfoMinimizeBtn?.addEventListener('click', () => {
                setUserInfoPopupMinimized(!userInfoPopupMinimized);
            });
            userInfoCloseBtn?.addEventListener('click', closeUserInfoPopup);
            dmChatInfoBtn?.addEventListener('click', () => {
                const nodeId = dmChatInfoBtn.dataset.nodeId || dmTargetNodeIdInput?.value || '';
                if (!nodeId) return;
                openUserInfoPopup(nodeId);
            });
            dmChatUserBtn?.addEventListener('click', async () => {
                const nodeId = dmChatUserBtn.dataset.nodeId || dmTargetNodeIdInput?.value || '';
                const userRecord = await ensureUserRecord(nodeId);
                closeDmChat();
                if (userRecord) {
                    openUserEditModal(userRecord);
                    return;
                }
                openCreateUserFromDmTarget(nodeId);
            });

            // Counts for confirmation texts: the form's own data-gb-n (kept current by live
            // updates), else the count when the page loaded.
            const gbCnt = window.GB_MOP_CFG.counts;
            const gbN = (k, form) => {
                const own = form && form.dataset ? form.dataset.gbN : undefined;
                if (own !== undefined && own !== '') return String(own);
                return (gbCnt[k] === null || gbCnt[k] === undefined) ? 'all' : String(gbCnt[k]);
            };
            const gbFormNode = (form) => String(form?.querySelector('input[name="node_id"]')?.value || 'this node');
            // Actions panel confirmations. One listener on the document (not one per form at page
            // load), so forms in cards that live updates replace (gb_live.js) ask too.
            const gbConfirmById = {
                'clear-email-queue-form': (f) => `Delete ${gbN('email_queue', f)} email(s) that have not been sent yet? They may include SOS emails and admin notices, and will never be delivered. A backup copy of the database is saved first.`,
                'clear-email-quarantine-form': (f) => `Delete ${gbN('email_quarantine', f)} quarantined (undeliverable) email(s)? A backup copy of the database is saved first.`,
                'clear-dead-letter-queue-form': (f) => `Delete all ${gbN('dead_letters', f)} failed command(s)? Each one is an action that did not happen: review them first. A backup copy of the database is saved first.`,
            };
            document.addEventListener('submit', function(e) {
                const form = e.target;
                if (!(form instanceof HTMLFormElement) || e.defaultPrevented) return;
                let message = gbConfirmById[form.id] ? gbConfirmById[form.id](form) : '';
                if (!message && form.querySelector('input[name="action"][value="delete_dead_letter_command"]')) {
                    message = 'Delete this dead-letter row?';
                } else if (!message && form.querySelector('input[name="action"][value="requeue_dead_letter_command"]')) {
                    message = 'Requeue this dead-letter command for processing now?';
                }
                if (message) {
                    e.preventDefault();
                    showConfirmModal(message, form);
                }
            });

            const adminClearSosForm = document.getElementById('admin-clear-sos-form');
            if (adminClearSosForm) {
                adminClearSosForm.addEventListener('submit', function(e) {
                    e.preventDefault();
                    showConfirmModal(`Stand down SOS #${this.elements.incident_id.value} from ${gbFormNode(this)}? The sender and responders are told it is over and check-ins stop. Only do this once the person is confirmed safe.`, this);
                });
            }

            const broadcastDeleteForm = document.getElementById('broadcast-modal-delete-form');
            if (broadcastDeleteForm) {
                broadcastDeleteForm.addEventListener('submit', function(e) {
                    e.preventDefault();
                    showConfirmModal('Are you sure you want to permanently delete this broadcast job?', this);
                });
            }

            document.getElementById('close-dm-modal-btn').addEventListener('click', closeDmChat);
            document.getElementById('dm-chat-form').addEventListener('submit', function(e) {
                e.preventDefault();
                const text = dmChatTextarea.value.trim();
                const target = String(dmTargetNodeIdInput.value || '').trim();
                const fullMessage = `@${target} ${text}`;
                sendAjaxMessage(fullMessage, document.getElementById('dm-chat-send-btn'), false);
            });
            document.getElementById('dm-chat-bell-btn').addEventListener('click', function() {
                const text = dmChatTextarea.value.trim();
                const target = String(dmTargetNodeIdInput.value || '').trim();
                const fullMessage = `@${target} ${text}`;
                sendAjaxMessage(fullMessage, this, true);
            });
            document.getElementById('dm-chat-textarea').addEventListener('keydown', function(event) {
                if (event.key === 'Enter' && !event.shiftKey) {
                    event.preventDefault();
                    document.getElementById('dm-chat-send-btn').click();
                }
            });

            dmChatMapBtn?.addEventListener('click', () => {
                if (!dmChatMapBtn || dmChatMapBtn.disabled) return;
                const lat = Number(dmChatMapBtn.dataset.lat);
                const lon = Number(dmChatMapBtn.dataset.lon);
                if (map && Number.isFinite(lat) && Number.isFinite(lon)) {
                    map.setView([lat, lon], Math.max(map.getZoom(), 15));
                    autoFitEnabled = false;
                }
            });

            mainChatSendBtn?.addEventListener('click', function() {
                sendAjaxMessage(mainChatTextarea.value, this, false);
            });
            mainChatBellBtn?.addEventListener('click', function() {
                sendAjaxMessage(mainChatTextarea.value, this, true);
            });
            mainChatTextarea?.addEventListener('keydown', function(event) {
                if (event.key === 'Enter' && !event.shiftKey) {
                    event.preventDefault();
                    mainChatSendBtn.click();
                }
            });
            renderChatGroupTabs();

            document.addEventListener('visibilitychange', () => {
                isPollingPaused = document.hidden;
                if (isPollingPaused) {
                    stopChatStream();
                }
                if (!isPollingPaused) {
                    statusBackoffMs = POLLING_INTERVAL;
                    chatBackoffMs = CHAT_POLLING_INTERVAL;
                    if (CHAT_STREAM_ENABLED) {
                        startChatStream();
                    }
                    runStatusPoll();
                    runChatPoll();
                }
            });

            const acknowledgeSosBanner = () => {
                if (activeSosNodeId) {
                    acknowledgedSosNodes.add(activeSosNodeId);
                }
                activeSosNodeId = null;
                const sosBanner = document.getElementById('sos-banner');
                if (sosBanner) {
                    sosBanner.style.display = 'none';
                }
                updateSosAudioState();
            };

            const sosBannerAckBtn = document.getElementById('sos-banner-ack-btn');
            sosBannerAckBtn?.addEventListener('click', acknowledgeSosBanner);

            const sosBannerCloseBtn = document.getElementById('sos-banner-close');
            sosBannerCloseBtn?.addEventListener('click', acknowledgeSosBanner);

            document.getElementById('sos-banner-open-btn')?.addEventListener('click', () => {
                openAdminPanel('actions');
            });

            document.getElementById('sos-banner-mute-btn')?.addEventListener('click', () => {
                sosMutedUntil = Date.now() + (5 * 60 * 1000);
                scheduleMuteCountdown();
                updateSosButtons();
                updateSosAudioState();
            });

            document.getElementById('sos-banner-sound-btn')?.addEventListener('click', () => {
                sosAudioEnabled = !sosAudioEnabled;
                ensureSosAudioContext();
                updateSosButtons();
                updateSosAudioState();
                gbUpdateSoundBanner();
            });

            window.addEventListener('resize', positionSosPopup);

            const successAlerts = document.querySelectorAll('.alert.success');
            if (successAlerts.length) {
                setTimeout(() => {
                    successAlerts.forEach(alert => alert.remove());
                }, 8000);
            }

            initModals();
            // Community stock summary in the status panel (every 60 s; the Stock panel refreshes it too).
            if (window.GBStockView) {
                window.GBStockView.watchSummary(document.getElementById('gb-stock-summary'), 60000);
            }
            initMap();
            updateNodeScopeUi();
            gbInitOps();
            startStatusPolling();
            setInterval(refreshNodeAges, 30000);
            // After a form action: reopen the panel it came from, showing the result.
            const gbReopenPanel = window.GB_MOP_CFG.reopenPanel;
            if (gbReopenPanel) {
                openAdminPanel(gbReopenPanel.replace('modal-', ''));
            }
            const gbFlash = document.getElementById('mop-flash');
            if (gbFlash && !gbFlash.classList.contains('mop-flash-error')) {
                setTimeout(() => gbFlash.remove(), 15000);
            }
        });

        // Keep open panels clear of the SOS cards (top) and the warning banners (bottom).
        (function gbKeepPanelsClear() {
            function shown(el) { return !!el && getComputedStyle(el).display !== 'none' && el.offsetHeight > 0; }
            function layout() {
                const open = !!document.querySelector('.modal-overlay.active')
                    || ['user-edit-modal', 'broadcast-edit-modal', 'confirm-action-modal', 'dm-chat-modal']
                        .some(id => { const m = document.getElementById(id); return !!m && m.style.display === 'flex'; });
                document.body.classList.toggle('gb-modal-open', open);
                const sos = document.getElementById('sos-popup-container');
                const sosBannerEl = document.getElementById('sos-banner');
                const bannerH = shown(sosBannerEl) ? sosBannerEl.offsetHeight : 0;
                const top = (open && shown(sos) && sos.querySelector('.sos-popup') ? sos.offsetHeight + 24 : 16) + bannerH;
                const banners = document.getElementById('gb-ops-banners');
                const anyBanner = !!banners && Array.from(banners.children).some(b => !b.hidden && b.offsetHeight > 0);
                const bottom = anyBanner ? banners.offsetHeight + 26 : 16;
                const root = document.documentElement.style;
                if (root.getPropertyValue('--gb-banner-h') !== bannerH + 'px') root.setProperty('--gb-banner-h', bannerH + 'px');
                if (root.getPropertyValue('--gb-top-reserve') !== top + 'px') root.setProperty('--gb-top-reserve', top + 'px');
                if (root.getPropertyValue('--gb-bottom-reserve') !== bottom + 'px') root.setProperty('--gb-bottom-reserve', bottom + 'px');
            }
            document.addEventListener('click', () => setTimeout(layout, 0), true);
            window.addEventListener('resize', layout);
            setInterval(layout, 700);  // banners and SOS cards come and go with the live updates
            layout();
        })();
