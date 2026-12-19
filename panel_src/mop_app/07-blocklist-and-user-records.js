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

