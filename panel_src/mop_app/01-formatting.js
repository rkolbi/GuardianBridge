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

