        // ===== panel_src/map_app/02-polling.js =====
        // --- ROBUST POLLING LOGIC ---
        function startStatusPolling() {
            if (isStatusPolling) return;
            isStatusPolling = true;
            statusBackoffMs = POLLING_INTERVAL;
            pollStatusData();
        }

        function startChatPolling() {
            if (isChatPolling) return;
            isChatPolling = true;
            chatBackoffMs = CHAT_POLLING_INTERVAL;
            if (CHAT_STREAM_ENABLED) {
                startChatStream();
            }
            pollChatData();
        }

        function stopStatusPolling() {
            isStatusPolling = false;
            if (statusPollTimer) {
                clearTimeout(statusPollTimer);
                statusPollTimer = null;
            }
        }

        function stopChatPolling() {
            isChatPolling = false;
            if (chatPollTimer) {
                clearTimeout(chatPollTimer);
                chatPollTimer = null;
            }
            stopChatStream();
        }

        function scheduleStatusPoll(delayMs) {
            const nextDelay = Math.max(POLLING_INTERVAL, Number(delayMs) || POLLING_INTERVAL);
            if (statusPollTimer) {
                clearTimeout(statusPollTimer);
            }
            statusPollTimer = setTimeout(pollStatusData, nextDelay);
        }

        function scheduleChatPoll(delayMs) {
            const nextDelay = Math.max(CHAT_POLLING_INTERVAL, Number(delayMs) || CHAT_POLLING_INTERVAL);
            if (chatPollTimer) {
                clearTimeout(chatPollTimer);
            }
            chatPollTimer = setTimeout(pollChatData, nextDelay);
        }

        async function pollStatusData() {
            if (!isPollingActive) {
                isStatusPolling = false;
                return;
            }
            if (statusPollInFlight) {
                scheduleStatusPoll(statusBackoffMs || POLLING_INTERVAL);
                return;
            }
            statusPollInFlight = true;
            let ok = false;
            try {
                const pageOk = await updatePageData();
                const dashOk = await updateDashboardData();
                ok = !!pageOk && !!dashOk;
            } catch (error) {
                console.error("Polling error:", error);
            } finally {
                statusPollInFlight = false;
                if (!isPollingActive || !isStatusPolling) {
                    return;
                }
                statusBackoffMs = ok
                    ? POLLING_INTERVAL
                    : Math.min(MAX_BACKOFF_MS, Math.max(POLLING_INTERVAL, (statusBackoffMs || POLLING_INTERVAL) * 2));
                scheduleStatusPoll(statusBackoffMs);
            }
        }

        async function pollChatData() {
            if (!isPollingActive) {
                isChatPolling = false;
                stopChatStream();
                return;
            }
            if (chatPollInFlight) {
                scheduleChatPoll(chatBackoffMs || CHAT_POLLING_INTERVAL);
                return;
            }
            chatPollInFlight = true;
            let ok = true;
            try {
                if (CHAT_STREAM_ENABLED) {
                    if (!chatStreamSource && !chatStreamRetryTimer) {
                        startChatStream();
                    }
                } else {
                    ok = await updateChat();
                }
            } catch (error) {
                console.error("Chat polling error:", error);
                ok = false;
            } finally {
                chatPollInFlight = false;
                if (!isPollingActive || !isChatPolling) {
                    return;
                }
                chatBackoffMs = ok
                    ? CHAT_POLLING_INTERVAL
                    : Math.min(MAX_BACKOFF_MS, Math.max(CHAT_POLLING_INTERVAL, (chatBackoffMs || CHAT_POLLING_INTERVAL) * 2));
                scheduleChatPoll(chatBackoffMs);
            }
        }

