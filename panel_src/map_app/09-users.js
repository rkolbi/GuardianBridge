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

