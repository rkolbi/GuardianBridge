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

