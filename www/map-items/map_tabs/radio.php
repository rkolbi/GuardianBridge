<?php if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own ?>
            <div id="radio-content" class="tab-content" style="display: none;">
                <?php $gb_radio = gb_radio_status($data_dir); ?>
                <div data-radio-part="top"><?= gb_radio_part_top($gb_radio, $data_dir, $csrf_token) ?></div>

                <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                    <div class="card p-6" id="radio-summary-card" data-radio-part="summary"><?= gb_radio_part_summary($gb_radio, $data_dir, $csrf_token) ?></div>
                    <?php [$gb_fw_card_html, $gb_fw_card_live, $gb_fw_card_installed] = gb_radio_firmware_card($data_dir, $gb_radio, $csrf_token); ?>
                    <div class="card p-6" id="radio-firmware-card" data-radio-part="firmware" data-live="<?= ($gb_fw_card_live || gb_radio_tab_busy($data_dir, $gb_radio)) ? '1' : '0' ?>">
                        <?= $gb_fw_card_html ?>
                    </div>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                    <div class="card p-6" id="radio-identity-card" data-radio-part="identity"><?= gb_radio_part_identity($gb_radio, $data_dir, $csrf_token) ?></div>
                    <div class="card p-6" id="radio-backups-card" data-radio-part="backups"><?= gb_radio_part_backups($gb_radio, $data_dir, $csrf_token) ?></div>
                </div>

                <div class="card p-6 mb-6" id="radio-channels-card" data-radio-part="channels"><?= gb_radio_part_channels($gb_radio, $data_dir, $csrf_token) ?></div>

                <div class="card p-6 mb-6" id="radio-settings-card" data-radio-part="settings"><?= gb_radio_part_settings($gb_radio, $data_dir, $csrf_token) ?></div>

                <?php /* NOAA Weather Radio receiver (RTL-SDR): its own form, outside the parts this tab refreshes in place */ ?>
                <?php $gb_noaa_settings = get_env_settings($env_file, $manageable_settings); ?>
                <div class="card p-6 mb-6" id="radio-noaa-card">
                    <h3 class="text-xl font-bold mb-4 text-slate-100">NOAA Weather Radio receiver (RTL-SDR)</h3>
                    <form method="POST" id="noaa-scan-form"><input type="hidden" name="action" value="noaa_scan"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>"><input type="hidden" name="return_tab" value="radio"></form>
                    <form method="POST" id="noaa-settings-form">
                    <input type="hidden" name="action" value="update_noaa_settings">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                    <input type="hidden" name="return_tab" value="radio">
                    <div class="space-y-6">
                    <div>
                        <label class="flex items-center gap-3 text-base font-semibold text-slate-200 cursor-pointer">
                            <input type="checkbox" id="setting_NOAA_SDR_ENABLED" name="settings[NOAA_SDR_ENABLED]" value="True" <?= (($gb_noaa_settings['NOAA_SDR_ENABLED'] ?? '') !== 'False') ? 'checked' : '' ?>>
                            Receive NOAA Weather Radio alerts (RTL-SDR)
                        </label>
                        <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl pl-7">Weather warnings keep reaching the mesh when the internet is down. Plug in an RTL-SDR dongle with an antenna; the receiver starts on its own. Requires the guardianbridge-noaa service.</p>
                    </div>
                    <?php
                        $gb_noaa_status = get_locked_json_file($data_dir . '/same_receiver_status.json', []);
                        $gb_noaa_status = is_array($gb_noaa_status) ? $gb_noaa_status : [];
                        $gb_noaa_mode_now = strtolower((string)($gb_noaa_settings['NOAA_FREQUENCY_MODE'] ?? '')) ?: (trim((string)($gb_noaa_settings['NOAA_FREQUENCY_MHZ'] ?? '')) !== '' ? 'manual' : 'auto');
                    ?>
                    <?php
                        $gb_noaa_saved = gb_nwr_parse_frequency($gb_noaa_settings['NOAA_FREQUENCY_MHZ'] ?? '');
                        $gb_noaa_pick = ($gb_noaa_mode_now === 'manual' && $gb_noaa_saved !== '') ? gb_nwr_nearest_channel($gb_noaa_saved) : 'auto';
                        $gb_nwr_doc = gb_nwr_doc($base_dir);
                        $gb_nwr_list = is_array($gb_nwr_doc) ? $gb_nwr_doc['stations'] : [];
                        $gb_gw_lat = is_numeric($gb_noaa_settings['LATITUDE'] ?? null) ? floatval($gb_noaa_settings['LATITUDE']) : null;
                        $gb_gw_lon = is_numeric($gb_noaa_settings['LONGITUDE'] ?? null) ? floatval($gb_noaa_settings['LONGITUDE']) : null;
                        // the station a channel most likely is, here: the nearest transmitter on it
                        $gb_nwr_likely = function ($freq) use ($gb_nwr_list, $gb_gw_lat, $gb_gw_lon) {
                            $ch = gb_nwr_nearest_channel($freq);
                            if ($ch === '' || $gb_gw_lat === null || $gb_gw_lon === null) { return ''; }
                            $near = gb_nwr_nearest($gb_nwr_list, $gb_gw_lat, $gb_gw_lon, 1, $ch);
                            if (!$near || $near[0]['miles'] > 150) { return ''; }
                            $st = $near[0]['station'];
                            return 'probably ' . $st['callsign'] . ' ' . $st['site'] . ', ' . $st['state'] . ' (' . round($near[0]['miles']) . ' mi ' . $near[0]['dir'] . ')';
                        };
                    ?>
                    <div id="noaa-station">
                        <span class="text-base font-semibold text-slate-200">NOAA Station</span>
                        <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl"><strong>Auto</strong> scans and uses the strongest station. The strongest is not always your area's assigned transmitter (the one that sends your county's warnings), so choose its frequency instead: see <em>Stations near this gateway</em> below or the <a href="<?= htmlspecialchars(GB_NWR_LISTING_URL) ?>" target="_blank" rel="noopener noreferrer" class="text-blue-300 underline">NWS station listing</a>. If reception is weak although the station is near, the dongle may be slightly off frequency: fine-tune with &minus;/+ in 0.001 MHz steps (at most 0.010 MHz from the channel). Saved settings apply within about 10 seconds, without a restart.</p>
                        <div class="flex flex-wrap items-center gap-3 mb-3">
                            <label for="noaa-channel" class="text-slate-300">Station frequency</label>
                            <select id="noaa-channel" name="noaa_channel" class="max-w-[16rem]">
                                <option value="auto" <?= $gb_noaa_pick === 'auto' ? 'selected' : '' ?>>Auto (strongest station)</option>
                                <?php foreach (gb_nwr_channels() as $gb_f => $gb_wx): ?>
                                <option value="<?= $gb_f ?>" <?= $gb_noaa_pick === $gb_f ? 'selected' : '' ?>><?= $gb_f ?> MHz (<?= $gb_wx ?>)</option>
                                <?php endforeach; ?>
                            </select>
                            <span id="noaa-tune" class="flex items-center gap-2"<?= $gb_noaa_pick === 'auto' ? ' style="display: none;"' : '' ?>>
                                <button type="button" class="btn btn-secondary text-sm" data-noaa-bump="-1" title="Lower by 0.001 MHz">&minus;0.001</button>
                                <input type="number" step="0.001" min="162.390" max="162.560" id="setting_NOAA_FREQUENCY_MHZ" name="settings[NOAA_FREQUENCY_MHZ]" value="<?= htmlspecialchars($gb_noaa_saved !== '' ? $gb_noaa_saved : (string)($gb_noaa_settings['NOAA_FREQUENCY_MHZ'] ?? '')) ?>" class="max-w-[8rem]" aria-label="Frequency in MHz (fine-tuned)">
                                <button type="button" class="btn btn-secondary text-sm" data-noaa-bump="1" title="Raise by 0.001 MHz">+0.001</button>
                                <span class="text-slate-400 text-sm">MHz <span id="noaa-offset"></span></span>
                            </span>
                        </div>
                        <div class="text-sm text-slate-300 space-y-1">
                            <p>Now: <?php
                                $gb_ns = (string)($gb_noaa_status['state'] ?? 'not running');
                                $gb_nf = !empty($gb_noaa_status['frequency_mhz']) ? number_format((float)$gb_noaa_status['frequency_mhz'], 3, '.', '') : '';
                                echo htmlspecialchars($gb_ns === 'listening' ? 'listening on ' . gb_nwr_channel_label($gb_nf) . ' (' . ($gb_noaa_status['mode'] ?? 'auto') . ')' . (($gb_l = $gb_nwr_likely($gb_nf)) !== '' ? ', ' . $gb_l : '') : (['absent' => 'no RTL-SDR attached', 'scanning' => 'scanning channels', 'disabled' => 'disabled'][$gb_ns] ?? $gb_ns));
                            ?></p>
                            <?php if ($gb_ns === 'listening' && ($gb_noaa_status['signal'] ?? null) === 'none'): ?><p class="text-amber-300">No station heard: only static for 15+ minutes. Check the antenna and cable (vertical, clear of metal), then Scan now. The Weather radio button lets you listen.</p><?php endif; ?>
                            <?php if (!empty($gb_noaa_status['manual_error'])): ?><p class="text-red-300"><?= htmlspecialchars($gb_noaa_status['manual_error']) ?></p><?php endif; ?>
                            <?php if (!empty($gb_noaa_status['last_test'])): ?><p class="text-slate-400">Last test message heard: <?= htmlspecialchars((string)$gb_noaa_status['last_test']) ?>, <?= htmlspecialchars(format_age_string(get_iso_age_seconds($gb_noaa_status['last_test_at'] ?? null, null))) ?></p><?php endif; ?>
                            <?php if (!empty($gb_noaa_status['scan']) && is_array($gb_noaa_status['scan'])): ?>
                                <p class="text-slate-400">Last scan <?= htmlspecialchars(format_age_string(get_iso_age_seconds($gb_noaa_status['scanned_at'] ?? null, null))) ?> (signal strength, higher is stronger):</p>
                                <table class="text-sm"><tbody>
                                <?php foreach ($gb_noaa_status['scan'] as $gb_row): $gb_rf = number_format((float)($gb_row['frequency_mhz'] ?? 0), 3, '.', ''); ?>
                                    <tr><td class="pr-4"><?= htmlspecialchars($gb_rf) ?> MHz</td><td class="pr-4 text-slate-400"><?= htmlspecialchars((string)($gb_row['channel'] ?? '')) ?></td><td class="pr-4"><?= htmlspecialchars(number_format((float)($gb_row['power_db'] ?? 0), 1)) ?> dB</td>
                                        <td class="pr-4 text-slate-400"><?= htmlspecialchars($gb_nwr_likely($gb_rf)) ?></td>
                                        <td><button type="button" class="text-blue-300 underline" onclick="gbNoaaUse('<?= $gb_rf ?>')">use this</button></td></tr>
                                <?php endforeach; ?>
                                </tbody></table>
                            <?php else: ?>
                                <p class="text-slate-500">No scan yet. Attach the RTL-SDR, then use Scan now.</p>
                            <?php endif; ?>
                            <button type="submit" form="noaa-scan-form" class="btn btn-secondary text-sm mt-2">Scan now</button>
                            <span class="text-slate-500 text-xs ml-2">Measures all 7 channels (about 30 s; a chosen station is kept). Remember to Save NOAA Settings after choosing.</span>
                        </div>
                        <div id="noaa-nearby" class="mt-4">
                            <p class="text-slate-200 font-semibold">Stations near this gateway</p>
                            <?php if (!$gb_nwr_list): ?>
                                <p class="text-slate-500 text-sm">The NWS station list is not available. It is refreshed weekly (scripts/update_nwr_stations.py).</p>
                            <?php elseif ($gb_gw_lat === null || $gb_gw_lon === null): ?>
                                <p class="text-slate-500 text-sm">Set the gateway's Latitude and Longitude in the <a href="#settings" class="text-blue-300 underline" onclick="document.querySelector('.tab-button[data-tab=settings]')?.click(); return false;">Settings tab</a> to see the nearest stations.</p>
                            <?php else: ?>
                                <p class="text-slate-400 text-sm mb-2">From the <a href="<?= htmlspecialchars(GB_NWR_LISTING_URL) ?>" target="_blank" rel="noopener noreferrer" class="text-blue-300 underline">NWS station listing</a> (saved copy of <?= htmlspecialchars(substr((string)($gb_nwr_doc['fetched_at'] ?? ''), 0, 10)) ?>, <?= intval(count($gb_nwr_list)) ?> transmitters; works offline). Your assigned station is the one whose counties include yours. <a href="map.php?view=nwr_stations" target="_blank" class="text-blue-300 underline">All stations by state</a></p>
                                <div class="overflow-x-auto"><table class="text-sm w-full">
                                    <thead><tr class="text-left text-slate-400"><th class="pr-3">Call sign</th><th class="pr-3">Site</th><th class="pr-3">Frequency</th><th class="pr-3">Distance</th><th class="pr-3">Power</th><th class="pr-3">Status</th><th class="pr-3">Counties served (SAME code; tick to take its alerts)</th></tr></thead>
                                    <tbody>
                                    <?php foreach (gb_nwr_nearest($gb_nwr_list, $gb_gw_lat, $gb_gw_lon, 8) as $gb_near): $gb_s = $gb_near['station']; ?>
                                        <tr class="align-top border-t border-slate-700">
                                            <td class="pr-3"><?= htmlspecialchars($gb_s['callsign']) ?></td>
                                            <td class="pr-3"><?= htmlspecialchars($gb_s['site'] . ', ' . $gb_s['state']) ?></td>
                                            <td class="pr-3"><?= htmlspecialchars(gb_nwr_channel_label($gb_s['freq'])) ?> <button type="button" class="text-blue-300 underline" onclick="gbNoaaUse('<?= htmlspecialchars($gb_s['freq']) ?>')">use</button></td>
                                            <td class="pr-3"><?= intval(round($gb_near['miles'])) ?> mi <?= htmlspecialchars($gb_near['dir']) ?></td>
                                            <td class="pr-3"><?= $gb_s['power_w'] !== null ? intval($gb_s['power_w']) . ' W' : '' ?></td>
                                            <td class="pr-3 <?= ['ok' => 'text-green-300', 'warn' => 'text-amber-300', 'bad' => 'text-red-300'][gb_nwr_status_class($gb_s['status'])] ?>"><?= htmlspecialchars(ucwords(strtolower($gb_s['status']))) ?></td>
                                            <td class="pr-3 text-slate-300"><?php foreach ($gb_s['counties'] as $gb_c): ?><label class="inline-flex items-center gap-1 mr-3 whitespace-nowrap cursor-pointer"><input type="checkbox" data-same-code="<?= htmlspecialchars($gb_c['same']) ?>" title="Take alerts for this area (adds it to SAME Location Codes)"> <?= htmlspecialchars(gb_nwr_county_label($gb_c, false)) ?> <code class="text-slate-400"><?= htmlspecialchars($gb_c['same']) ?></code></label> <?php endforeach; ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                    </tbody>
                                </table></div>
                            <?php endif; ?>
                        </div>
                        <script>
                        (function () {
                            const sel = document.getElementById('noaa-channel');
                            const input = document.getElementById('setting_NOAA_FREQUENCY_MHZ');
                            const tune = document.getElementById('noaa-tune');
                            const offset = document.getElementById('noaa-offset');
                            const channels = Array.from(sel.options).map((o) => o.value).filter((v) => v !== 'auto');
                            const nearest = (f) => channels.reduce((best, c) => (Math.abs(c - f) < Math.abs(best - f) ? c : best), channels[0]);
                            function show() {
                                tune.style.display = sel.value === 'auto' ? 'none' : '';
                                const f = parseFloat(input.value);
                                const kHz = Math.round((f - parseFloat(sel.value)) * 1000);
                                offset.textContent = sel.value === 'auto' || isNaN(f) ? '' : (kHz === 0 ? '(on the channel)' : '(' + (kHz > 0 ? '+' : '') + (kHz / 1000).toFixed(3) + ' from ' + sel.value + ')');
                            }
                            sel.addEventListener('change', () => { if (sel.value !== 'auto') { input.value = sel.value; } show(); });
                            tune.querySelectorAll('[data-noaa-bump]').forEach((b) => b.addEventListener('click', () => {
                                const base = parseFloat(sel.value);
                                const now = isNaN(parseFloat(input.value)) ? base : parseFloat(input.value);
                                const next = Math.round(now * 1000 + parseInt(b.dataset.noaaBump, 10)) / 1000;
                                if (Math.abs(next - base) > 0.0105) { return; }  // at most 0.010 MHz from the channel
                                input.value = next.toFixed(3);
                                input.dispatchEvent(new Event('input', { bubbles: true }));
                            }));
                            input.addEventListener('input', show);
                            window.gbNoaaUse = function (freq) {
                                sel.value = nearest(parseFloat(freq));
                                input.value = parseFloat(freq).toFixed(3);
                                input.dispatchEvent(new Event('input', { bubbles: true }));
                                sel.dispatchEvent(new Event('change', { bubbles: true }));
                                input.value = parseFloat(freq).toFixed(3);
                                show();
                            };
                            show();
                            // County tick boxes <-> the SAME Location Codes field (below this section)
                            document.addEventListener('DOMContentLoaded', function () {
                                const fips = document.getElementById('setting_SAME_FIPS_CODES');
                                const boxes = Array.from(document.querySelectorAll('#noaa-nearby [data-same-code]'));
                                if (!fips || !boxes.length) { return; }
                                const codes = () => fips.value.split(',').map((c) => c.trim()).filter((c) => c !== '');
                                const sync = () => { const set = new Set(codes()); boxes.forEach((b) => { b.checked = set.has(b.dataset.sameCode); }); };
                                boxes.forEach((b) => b.addEventListener('change', () => {
                                    const list = codes().filter((c) => c !== b.dataset.sameCode);
                                    if (b.checked) { list.push(b.dataset.sameCode); }
                                    fips.value = list.join(', ');
                                    fips.dispatchEvent(new Event('input', { bubbles: true }));  // counts as an unsaved change
                                    sync();
                                }));
                                fips.addEventListener('input', sync);
                                sync();
                            });
                        })();
                        </script>
                    </div>
                    <div>
                        <label for="setting_SAME_FIPS_CODES" class="text-base font-semibold text-slate-200">SAME Location Codes</label>
                        <p class="text-slate-400 text-sm mt-1 mb-3 max-w-3xl">Comma-separated 6-digit codes for your county or counties (0 + state FIPS + county FIPS, e.g. 019163). Tick counties in <em>Stations near this gateway</em> above or in <a href="map.php?view=nwr_stations" target="_blank" class="text-blue-300 underline">All stations by state</a> to fill this in. A code starting with 1-9 is part of a county (e.g. 8 = south); a whole-county code covers every part. Blank accepts every alert the station broadcasts.</p>
                        <input type="text" id="setting_SAME_FIPS_CODES" name="settings[SAME_FIPS_CODES]" value="<?= htmlspecialchars($gb_noaa_settings['SAME_FIPS_CODES'] ?? '') ?>" placeholder="e.g., 019163, 019139" pattern="^\s*(\d{6}\s*(,\s*\d{6}\s*)*)?$">
                    </div>
                    </div>
                    <div class="mt-6"><button type="submit" class="btn btn-primary">Save NOAA Settings</button></div>
                    </form>
                </div>
            </div>

