<?php
// GuardianBridge - Firmware card of MAP's Radio tab. Used by map.php and by
// api_radio_tab.php, which the Radio tab polls so the card updates in place.

/** Firmware update files (dispatcher/firmware.py); read directly so progress is live. */
function gb_radio_fw_files($data_dir) {
    $read = function ($path) {
        $data = is_readable($path) ? json_decode((string)@file_get_contents($path), true) : null;
        return is_array($data) ? $data : null;
    };
    // A Download pressed a moment ago is a job the dispatcher has not started yet: show it too.
    $download_queued = false;
    try {
        $stmt = gb_db()->prepare("SELECT 1 FROM command_jobs WHERE status IN ('queued', 'running') AND created_at > ? AND payload_json LIKE ? LIMIT 1");
        $stmt->execute([time() - 600, '%"op":"firmware_download"%']);
        $download_queued = (bool)$stmt->fetchColumn();
    } catch (Throwable $e) {
        error_log('GuardianBridge: firmware download job check failed: ' . $e->getMessage());
    }
    return [
        'download_queued' => $download_queued,
        'staged' => $read($data_dir . '/firmware/staged.json'),
        'state' => $read($data_dir . '/radio_update_state.json'),
        'waiting' => file_exists($data_dir . '/radio_update_request.json') || file_exists($data_dir . '/radio_update_running.json'),
    ];
}

/** Why a firmware install cannot start now, or '' (the updater checks the files again itself). */
function gb_radio_fw_blocker(array $fw, $kind) {
    if ($fw['waiting'] || (is_array($fw['state']) && !in_array((string)($fw['state']['stage'] ?? 'done'), ['done', ''], true)
            && (time() - (int)strtotime((string)($fw['state']['updated_at'] ?? ''))) < 3600)) {
        return 'A firmware update is already running.';
    }
    if ($kind === 'update' && (($fw['staged']['state'] ?? '') !== 'ready')) {
        return 'Download the firmware first.';
    }
    if ($kind === 'rollback' && empty($fw['state']['rollback_image'])) {
        return 'No previous firmware is saved yet (one is saved by every update made here).';
    }
    $active = gb_load_active_sos_logs();
    if (!empty($active)) {
        return 'An SOS is active. The gateway would be off the mesh for several minutes; update after the incident is closed.';
    }
    return '';
}

/** Installed firmware to show: the version the updater saw, until the dispatcher reports it. */
function gb_radio_fw_installed(array $gb_radio, $gb_fw_state, $settling) {
    if ($settling && is_array($gb_fw_state) && !empty($gb_fw_state['running_version'])) {
        return (string)$gb_fw_state['running_version'];
    }
    return (string)($gb_radio['firmware_version'] ?? '');
}

/**
 * The Firmware card's inner HTML, and whether it is still changing (poll again).
 * Still changing: a download is queued/running, an update is waiting/running, or an update has
 * finished but the dispatcher has not yet checked the settings and published the new radio details.
 */
function gb_radio_firmware_card($data_dir, array $gb_radio, $csrf_token) {
    $gb_fw_latest = is_array($gb_radio['firmware_latest'] ?? null) ? $gb_radio['firmware_latest'] : null;
    $gb_fw = gb_radio_fw_files($data_dir);
    $gb_fw_staged = $gb_fw['staged'];
    $gb_fw_state = $gb_fw['state'];
    $gb_fw_stage = (string)($gb_fw_state['stage'] ?? '');
    $gb_fw_running = $gb_fw['waiting'] || ($gb_fw_state && !in_array($gb_fw_stage, ['done', ''], true)
        && (time() - (int)strtotime((string)($gb_fw_state['updated_at'] ?? ''))) < 3600);
    $gb_fw_downloading = ((($gb_fw_staged['state'] ?? '') === 'downloading')
        && (time() - (int)strtotime((string)($gb_fw_staged['started_at'] ?? ''))) < 3600);
    $gb_fw_download_starting = !$gb_fw_downloading && $gb_fw['download_queued'];
    $gb_fw_stage_names = ['checking' => 'Checking the radio', 'backing_up' => 'Saving the current firmware and settings',
        'writing' => 'Writing the new firmware', 'verifying' => 'Waiting for the radio to start',
        'rolling_back' => 'Putting the previous firmware back'];
    $gb_fw_staged_ready = (($gb_fw_staged['state'] ?? '') === 'ready');
    $gb_fw_staged_current = $gb_fw_staged_ready && (string)($gb_fw_staged['version'] ?? '') !== ''
        && strpos((string)($gb_radio['firmware_version'] ?? ''), (string)$gb_fw_staged['version']) === 0;
    // Finished, but the dispatcher has not caught up yet (it restarts after an update).
    $gb_fw_finished_ts = (int)strtotime((string)($gb_fw_state['finished_at'] ?? $gb_fw_state['updated_at'] ?? ''));
    $gb_fw_settling = $gb_fw_state && $gb_fw_stage === 'done' && $gb_fw_finished_ts > 0 && (time() - $gb_fw_finished_ts) < 900
        && (empty($gb_fw_state['notified']) || (int)strtotime((string)($gb_radio['generated_at'] ?? '')) < $gb_fw_finished_ts);
    $live = $gb_fw_running || $gb_fw_downloading || $gb_fw_download_starting || $gb_fw_settling;
    $installed = gb_radio_fw_installed($gb_radio, $gb_fw_state, $gb_fw_settling);
    ob_start();
?>
<h2 class="text-2xl font-bold mb-2 text-slate-100">Firmware</h2>
                        <p class="text-sm text-slate-300">Installed: <span class="font-mono"><?= htmlspecialchars($installed !== '' ? $installed : 'unknown') ?></span>.
                            Newest stable release: <?php if ($gb_fw_latest): ?><a class="underline font-mono" href="<?= htmlspecialchars((string)$gb_fw_latest['url']) ?>" target="_blank" rel="noopener"><?= htmlspecialchars((string)$gb_fw_latest['version']) ?></a><?php else: ?><span class="text-slate-500">unknown (checked daily when the internet is up)</span><?php endif; ?>.
                            <?php if (!empty($gb_radio['firmware_update_available']) && !$gb_fw_settling): ?><span class="ml-1 inline-block bg-amber-600 text-white text-xs font-bold rounded px-2 py-0.5">update available</span><?php endif; ?></p>

                        <?php if ($gb_fw_running): ?>
                            <div id="radio-fw-live" class="mt-4 bg-amber-500/10 border border-amber-500/40 text-amber-100 p-4 rounded-lg">
                                <strong>Firmware <?= ($gb_fw_state['kind'] ?? '') === 'rollback' ? 'rollback' : 'update' ?> in progress.</strong> The gateway is off the mesh. Do not unplug the radio or the server.
                                <div class="mt-2 text-sm"><?= htmlspecialchars($gb_fw_stage_names[$gb_fw_stage] ?? 'Starting') ?><?= isset($gb_fw_state['percent']) && in_array($gb_fw_stage, ['backing_up', 'writing', 'rolling_back'], true) ? ': ' . intval($gb_fw_state['percent']) . '%' : '' ?>
                                    <?= !empty($gb_fw_state['message']) ? ' (' . htmlspecialchars((string)$gb_fw_state['message']) . ')' : '' ?></div>
                                <div class="mt-2 h-2 bg-black/30 rounded"><div class="h-2 bg-amber-400 rounded" style="width: <?= max(2, min(100, intval($gb_fw_state['percent'] ?? 0))) ?>%"></div></div>
                            </div>
                        <?php elseif ($gb_fw_state && $gb_fw_stage === 'done'): ?>
                            <?php $gb_fw_ok = in_array((string)($gb_fw_state['result'] ?? ''), ['updated', 'rolled_back'], true); ?>
                            <div id="radio-fw-result" class="mt-4 <?= $gb_fw_ok ? 'bg-green-500/10 border-green-500/20 text-green-200' : 'bg-red-500/10 border-red-500/30 text-red-200' ?> border p-3 rounded-lg text-sm">
                                <strong>Last firmware <?= ($gb_fw_state['kind'] ?? '') === 'rollback' ? 'rollback' : 'update' ?></strong>
                                (<span class="gb-local-time" data-ts="<?= intval(strtotime((string)($gb_fw_state['finished_at'] ?? $gb_fw_state['updated_at'] ?? '')) ?: 0) ?>"></span>):
                                <?= htmlspecialchars((string)($gb_fw_state['message'] ?? '')) ?>
                                <?= !empty($gb_fw_state['settings_message']) ? htmlspecialchars((string)$gb_fw_state['settings_message']) : (($gb_fw_state['settings_check'] ?? '') === 'pending' ? 'Checking the settings once the dispatcher is connected.' : '') ?>
                            </div>
                        <?php endif; ?>

                        <?php if ($gb_fw_settling): ?>
                            <div id="radio-fw-settling" class="mt-3 text-sm text-slate-300">The dispatcher is reconnecting to the radio and checking its settings; this card updates by itself.</div>
                        <?php endif; ?>
                        <?php if (!$gb_fw_running && !$gb_fw_settling): ?>
                        <div class="mt-4 space-y-3 text-sm text-slate-300">
                            <?php if ($gb_fw_downloading || $gb_fw_download_starting): ?>
                                <div id="radio-fw-live" class="bg-sky-500/10 border border-sky-500/30 text-sky-100 p-4 rounded-lg">
                                    <?php if ($gb_fw_download_starting): ?>
                                        <strong>Download starting...</strong> The dispatcher picks it up within a few seconds.
                                    <?php else: ?>
                                        <strong>Downloading and checking the firmware: <?= intval($gb_fw_staged['percent'] ?? 0) ?>%</strong>
                                    <?php endif; ?>
                                    The gateway keeps working meanwhile; this card updates by itself.
                                    <div class="mt-2 h-2 bg-black/30 rounded"><div class="h-2 bg-sky-400 rounded" style="width: <?= $gb_fw_downloading ? max(2, min(100, intval($gb_fw_staged['percent'] ?? 0))) : 2 ?>%"></div></div>
                                </div>
                            <?php elseif ($gb_fw_staged_ready && !$gb_fw_staged_current): ?>
                                <p>Ready to install: <span class="font-mono"><?= htmlspecialchars((string)$gb_fw_staged['version']) ?></span> for <?= htmlspecialchars((string)($gb_fw_staged['target'] ?? '')) ?> (checked against Meshtastic's published checksums).</p>
                                <form method="POST" data-confirm="Install firmware <?= htmlspecialchars((string)$gb_fw_staged['version']) ?> on the gateway radio now? The gateway is off the mesh for about 10 minutes and messages wait in the queue. The current firmware and settings are saved first; if the radio does not start with the new firmware, the old one is put back automatically. Do not unplug the radio or the server while it runs.">
                                    <input type="hidden" name="action" value="radio_fw_install"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                    <button type="submit" class="btn btn-primary">Install <?= htmlspecialchars((string)$gb_fw_staged['version']) ?></button>
                                </form>
                            <?php else: ?>
                                <?php if (($gb_fw_staged['state'] ?? '') === 'failed'): ?><p class="text-red-300">Last download failed: <?= htmlspecialchars((string)($gb_fw_staged['message'] ?? '')) ?></p><?php endif; ?>
                                <?php if (!empty($gb_radio['firmware_update_available']) || ($gb_fw_staged['state'] ?? '') === 'failed'): ?>
                                <form method="POST" data-confirm="Download the latest firmware (about 170 MB) and check it? Nothing is installed yet and the gateway keeps working.">
                                    <input type="hidden" name="action" value="radio_fw_download"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                    <button type="submit" class="btn btn-secondary">Download <?= htmlspecialchars((string)($gb_fw_latest['version'] ?? 'latest')) ?></button>
                                </form>
                                <?php else:
                                    $gb_v = function ($t) { return preg_match('/(\d+\.\d+\.\d+)/', (string)$t, $m) ? $m[1] : ''; };
                                    $gb_newer = $gb_fw_latest && $gb_v($installed) !== '' && $gb_v($gb_fw_latest['version'] ?? '') !== ''
                                        && version_compare($gb_v($installed), $gb_v($gb_fw_latest['version']), '>');
                                ?><p class="text-slate-400"><?= $gb_newer
                                    ? 'Up to date: the radio runs a newer test (pre-release) version than the newest stable release.'
                                    : 'Up to date: the radio has the newest stable firmware.' ?></p><?php endif; ?>
                            <?php endif; ?>
                            <?php if (!empty($gb_fw_state['rollback_image'])): ?>
                                <form method="POST" data-confirm="Put the previous firmware (<?= htmlspecialchars((string)($gb_fw_state['rollback_version'] ?? '')) ?>) back on the gateway radio? It is off the mesh for about 10 minutes.">
                                    <input type="hidden" name="action" value="radio_fw_rollback"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                    <button type="submit" class="btn btn-secondary btn-sm">Reinstall previous firmware (<?= htmlspecialchars((string)($gb_fw_state['rollback_version'] ?? '')) ?>)</button>
                                </form>
                            <?php endif; ?>
                        </div>
                        <?php endif; ?>

                        <details class="mt-4 text-sm text-slate-300">
                            <summary class="cursor-pointer text-slate-200 font-semibold">How the update works</summary>
                            <ul class="list-disc ml-5 mt-2 space-y-1">
                                <li>Download fetches the release from Meshtastic's GitHub and checks it against the published SHA-256 and the board's MD5. The gateway keeps working meanwhile.</li>
                                <li>Install stops the dispatcher, checks the radio's flash layout matches the release, saves the current firmware and settings, then writes only the firmware part over USB (settings and keys stay), the same as Meshtastic's update script. No unplugging.</li>
                                <li>The radio must start and report the new version, or the old firmware is written back. The dispatcher then starts, checks region, preset, channels and names, and writes the saved settings back if any changed. Admins get a message with the result.</li>
                                <li>If the flash layout changed between versions (rare), Install refuses: that needs a full erase with the official flasher (<span class="font-mono">flasher.meshtastic.org</span>), then restore a backup below.</li>
                                <li>Release notes: <a class="underline" href="https://github.com/meshtastic/firmware/releases" target="_blank" rel="noopener">github.com/meshtastic/firmware/releases</a>.</li>
                            </ul>
                        </details>
<?php
    return [ob_get_clean(), $live, $installed];
}
