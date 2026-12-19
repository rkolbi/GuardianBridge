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

