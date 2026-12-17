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

