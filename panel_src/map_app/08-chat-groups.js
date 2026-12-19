        // ===== panel_src/map_app/08-chat-groups.js =====
        // --- EVENT LISTENERS FOR CHAT FILTERS ---
        document.getElementById('show-dms-checkbox')?.addEventListener('change', renderFilteredChat);
        document.getElementById('show-sms-checkbox')?.addEventListener('change', renderFilteredChat);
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
            if (!tabsContainer) {
                return;
            }

            const groups = buildChatGroupList();
            const unlocked = groups.filter(group => !group.locked);
            const hasSelectedUnlocked = unlocked.some(group => group.name === selectedChatGroup);
            if (!hasSelectedUnlocked) {
                selectedChatGroup = unlocked.length > 0 ? unlocked[0].name : '';
            }

            if (groups.length === 0) {
                tabsContainer.innerHTML = '<span class="text-xs text-slate-500">No tag groups available.</span>';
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
                const baseClass = 'text-xs font-semibold px-3 py-1.5 rounded-full border transition';
                const activeClass = isActive ? 'bg-blue-500/20 border-blue-400 text-blue-200' : 'bg-slate-800/60 border-slate-600 text-slate-300';
                const lockedClass = isLocked ? ' opacity-50 cursor-not-allowed' : ' hover:border-blue-300 hover:text-slate-100';
                const labelBase = group.type === 'channel' ? 'Channel' : `@${group.name}`;
                const labelSuffix = group.type === 'temporary' ? ' (temp)' : '';
                const lockSuffix = isLocked ? ' [LOCKED]' : '';
                return `<button type="button" class="${baseClass} ${activeClass}${lockedClass}" data-chat-group="${escapeHTML(group.name)}" ${isLocked ? 'disabled' : ''}>${escapeHTML(labelBase)}${labelSuffix}${lockSuffix}</button>`;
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

        function renderAllChats() { renderFilteredChat(); renderDmChat(); }

        function refreshLastHeardAges() {
            document.querySelectorAll('.last-heard').forEach(el => {
                const ts = Number(el.dataset.ts || 0);
                const ageEl = el.parentElement?.querySelector('.last-heard-age');
                const staleEl = el.parentElement?.querySelector('.last-heard-stale');
                const ageText = formatRelativeAge(ts);
                if (ageEl) {
                    ageEl.textContent = ageText;
                }
                if (staleEl) {
                    staleEl.remove();
                }
                const staleBadge = getStaleBadge(ts);
                if (staleBadge) {
                    el.parentElement?.insertAdjacentHTML('beforeend', staleBadge);
                }

                const row = el.closest('tr');
                if (row) {
                    const now = Math.floor(Date.now() / 1000);
                    if (Number.isFinite(ts) && ts > 0 && STALE_NODE_SECONDS > 0 && (now - ts) >= STALE_NODE_SECONDS) {
                        row.classList.add('opacity-75');
                    } else {
                        row.classList.remove('opacity-75');
                    }
                }
            });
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
                for (const prefix of serverMessagePrefixes) { if (text.replace(/^\x07/, '').startsWith(prefix)) { isServerMessage = true; break; } }
                if (isServerMessage) return showSMs; // Filter for server messages
                // A DM is either flagged with `is_dm` or is an outgoing gateway message targeting a specific user.
                let isConsideredDM = msg.is_dm || (msg.from === 'GATEWAY' && isOutgoingDirectMessage(text));
                if (enforceGroupFilter && !messageBelongsToSelectedGroup(msg, activeGroup)) return false;
                if (isConsideredDM) return showDMs;
                return true;
            });
            if (filteredMessages.length > 0) {
                chatContainerElement.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, false)).join('');
            } else {
                chatContainerElement.innerHTML = `<div class="text-center text-slate-500 py-16"><p>No messages to display with current filters.</p></div>`;
            }
            if (isScrolledToBottom) { chatWindow.scrollTop = chatWindow.scrollHeight; }
        }
        
        function renderDmChat() {
            if (!dmModal || dmModal.style.display === 'none' || !dmChatContainer) return;
            const targetNodeId = dmTargetNodeIdInput.value;
            if (!targetNodeId) { dmChatContainer.innerHTML = ''; updateDmChatActionButtons(''); return; };
            updateDmChatActionButtons(targetNodeId);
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
                // A DM from a user to the gateway is identified by the sender's ID and the `is_dm` flag.
                const fromUserToGateway = msg.from === targetNodeId && msg.is_dm;
                return fromUserToGateway || fromGatewayToUser; // Show messages from the user to the gateway, or from the gateway to the user.
            });
            const isScrolledToBottom = dmChatWindow.scrollHeight - dmChatWindow.clientHeight <= dmChatWindow.scrollTop + 10;
            if (filteredMessages.length > 0) {
                dmChatContainer.innerHTML = filteredMessages.map((msg) => createMessageHTML(msg, lastFetchedSubscribers, true)).join('');
            } else {
                dmChatContainer.innerHTML = `<div class="text-center text-slate-500 py-16"><p>No direct messages with this user yet.</p></div>`;
            }
            if (isScrolledToBottom) { dmChatWindow.scrollTop = dmChatWindow.scrollHeight; }
        }

