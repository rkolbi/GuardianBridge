<?php
// GuardianBridge - MAP Radio tab parts. Rendered by map.php and by api_radio_tab.php, which the
// tab polls so results, the auto-undo countdown and settings update in place (no page reloads).

function gb_radio_status($data_dir) {
    $raw = @file_get_contents($data_dir . '/radio_status.json');
    $status = is_string($raw) ? json_decode($raw, true) : null;
    return is_array($status) ? $status : [];
}

/** A readable label for a radio setting or section name (the radio's own names are kept in titles). */
function gb_radio_label($name) {
    $name = (string)$name;
    $named = [
        'psk' => 'Key (PSK)', 'id' => 'Channel ID', 'channel_num' => 'Channel number (0 = from preset)',
        'module_settings' => 'Module settings', 'uplink_enabled' => 'Send to MQTT (uplink)',
        'downlink_enabled' => 'Receive from MQTT (downlink)', 'tx_power' => 'Transmit power (dBm)',
        'hop_limit' => 'Hop limit', 'modem_preset' => 'Modem preset', 'use_preset' => 'Use preset',
        'tx_enabled' => 'Transmit enabled', 'ignore_mqtt' => 'Ignore MQTT messages',
    ];
    if (isset($named[$name])) return $named[$name];
    $acronyms = ['lora' => 'LoRa', 'mqtt' => 'MQTT', 'gps' => 'GPS', 'tx' => 'TX', 'rx' => 'RX', 'ntp' => 'NTP',
        'wifi' => 'Wi-Fi', 'ip' => 'IP', 'url' => 'URL', 'utc' => 'UTC', 'snr' => 'SNR', 'rssi' => 'RSSI', 'i2c' => 'I2C',
        'adc' => 'ADC', 'gpio' => 'GPIO', 'ble' => 'BLE', 'pa' => 'PA', 'sds' => 'SDS', 'ls' => 'LS', 'tz' => 'time zone',
        'json' => 'JSON', 'tls' => 'TLS', 'oled' => 'OLED', 'rtttl' => 'RTTTL', 'secs' => 'seconds', 'mhz' => 'MHz',
        'pkc' => 'PKC', 'eth' => 'Ethernet', 'id' => 'ID', 'num' => 'number'];
    $words = explode('_', strtolower($name));
    foreach ($words as $i => $w) {
        $words[$i] = $acronyms[$w] ?? $w;
    }
    $label = implode(' ', $words);
    return strtoupper(substr($label, 0, 1)) . substr($label, 1);
}

/** One settings field as a form input (names radio_values[field]). */
function gb_radio_field_html(array $field, $value, $locked) {
    $name = (string)($field['name'] ?? '');
    $type = (string)($field['type'] ?? '');
    $id = 'rf_' . substr(md5(uniqid('', true)), 0, 10);
    $label = htmlspecialchars(gb_radio_label($name));
    $input_name = 'radio_values[' . htmlspecialchars($name) . ']';
    $dis = $locked ? ' disabled' : '';
    $note = $locked ? '<span class="text-xs text-amber-300 ml-2" title="Changing this from MAP could cut the dispatcher off from the radio, so auto-undo could not put it back.">set at the server only</span>' : '';
    if ($type === 'bool') {
        return '<label class="flex items-center gap-2 text-sm text-slate-300 py-1"><input type="hidden" name="' . $input_name . '" value="false"' . $dis . '>'
            . '<input type="checkbox" name="' . $input_name . '" value="true"' . (!empty($value) ? ' checked' : '') . $dis . '> ' . $label . $note . '</label>';
    }
    $html = '<div class="py-1"><label for="' . $id . '" class="block text-xs font-semibold text-slate-400 mb-1">' . $label . $note . '</label>';
    if ($type === 'enum') {
        $html .= '<select id="' . $id . '" name="' . $input_name . '" style="padding: 0.5rem 0.75rem;"' . $dis . '>';
        foreach (($field['options'] ?? []) as $opt) {
            $html .= '<option value="' . htmlspecialchars((string)$opt) . '"' . ((string)$opt === (string)$value ? ' selected' : '') . '>' . htmlspecialchars((string)$opt) . '</option>';
        }
        $html .= '</select>';
    } elseif ($type === 'json') {
        $text = ($value === null) ? '' : json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $html .= '<textarea id="' . $id . '" name="' . $input_name . '" rows="2" class="font-mono text-xs"' . $dis . '>' . htmlspecialchars((string)$text) . '</textarea>';
    } else {
        $mono = ($type === 'bytes' || $type === 'int' || $type === 'float') ? ' font-mono' : '';
        $html .= '<input type="text" id="' . $id . '" name="' . $input_name . '" value="' . htmlspecialchars(is_scalar($value) ? (is_bool($value) ? ($value ? 'true' : 'false') : (string)$value) : '') . '" class="text-sm' . $mono . '"' . $dis . ' autocomplete="off">';
    }
    return $html . '</div>';
}

/** A radio change is queued or being applied, or waits for Keep: the tab checks every few seconds. */
function gb_radio_tab_busy($data_dir, array $gb_radio) {
    if (is_array($gb_radio['undo'] ?? null)) {
        return true;
    }
    try {
        $stmt = gb_db()->prepare("SELECT 1 FROM command_jobs WHERE status IN ('queued', 'running') AND created_at > ? AND payload_json LIKE ? LIMIT 1");
        $stmt->execute([time() - 600, '%"command":"radio"%']);
        return (bool)$stmt->fetchColumn();
    } catch (Throwable $e) {
        error_log('GuardianBridge: radio job check failed: ' . $e->getMessage());
        return false;
    }
}

/** Gateway radio rows for the Status tab's Readiness card. */
function gb_radio_readiness($data_dir, $base_dir) {
    $radio = gb_radio_status($data_dir);
    $fw = gb_radio_fw_files($data_dir);
    $state = is_array($fw['state']) ? $fw['state'] : [];
    $undo = is_array($radio['undo'] ?? null) ? $radio['undo'] : null;
    $stage = (string)($state['stage'] ?? '');
    $finished = (int)strtotime((string)($state['finished_at'] ?? $state['updated_at'] ?? ''));
    $fw_running = $fw['waiting'] || ($stage !== '' && $stage !== 'done' && (time() - (int)strtotime((string)($state['updated_at'] ?? ''))) < 3600);
    $fw_failed = '';
    if ($stage === 'done' && !in_array((string)($state['result'] ?? ''), ['updated', 'rolled_back'], true)
            && $finished > 0 && (time() - $finished) < 7 * 86400) {
        $fw_failed = (string)($state['message'] ?? 'see the Radio tab');
    }
    $latest = is_array($radio['firmware_latest'] ?? null) ? (string)($radio['firmware_latest']['version'] ?? '') : '';
    $backup = $base_dir . '/AutoBackUp/radio_config_backup.json';
    $backup_mtime = @filemtime($backup);
    return [
        'undo' => $undo ? ['description' => (string)($undo['description'] ?? ''), 'deadline' => (int)($undo['deadline'] ?? 0)] : null,
        'fw_running' => $fw_running,
        'fw_failed' => $fw_failed,
        'fw_version' => (string)($radio['firmware_version'] ?? ''),
        'fw_latest' => !empty($radio['firmware_update_available']) ? $latest : '',
        'backup_age' => $backup_mtime ? max(0, time() - $backup_mtime) : null,
    ];
}

function gb_radio_age_seconds($iso) {
    $ts = strtotime((string)$iso);
    return $ts ? max(0, time() - $ts) : null;
}

function gb_radio_age_text($seconds) {
    $seconds = (int)$seconds;
    if ($seconds < 120) { return ($gb_n = (int)$seconds) . ($gb_n === 1 ? ' second ago' : ' seconds ago'); }
    if ($seconds < 7200) { return ($gb_n = (int)intdiv($seconds, 60)) . ($gb_n === 1 ? ' minute ago' : ' minutes ago'); }
    if ($seconds < 172800) { return ($gb_n = (int)intdiv($seconds, 3600)) . ($gb_n === 1 ? ' hour ago' : ' hours ago'); }
    return ($gb_n = (int)intdiv($seconds, 86400)) . ($gb_n === 1 ? ' day ago' : ' days ago');
}

function gb_radio_part_top(array $gb_radio, $data_dir, $csrf_token) {

                    $gb_radio_age = !empty($gb_radio['generated_at']) ? gb_radio_age_seconds($gb_radio['generated_at']) : null;
                    $gb_radio_ok = !empty($gb_radio['connected']) && $gb_radio_age !== null && $gb_radio_age < 600;
                    $gb_radio_cfg = is_array($gb_radio['config'] ?? null) ? $gb_radio['config'] : [];
                    $gb_radio_mod = is_array($gb_radio['module_config'] ?? null) ? $gb_radio['module_config'] : [];
                    $gb_radio_schema = is_array($gb_radio['schema'] ?? null) ? $gb_radio['schema'] : [];
                    $gb_radio_locked = is_array($gb_radio['locked_fields'] ?? null) ? $gb_radio['locked_fields'] : [];
                    $gb_radio_mesh = is_array($gb_radio['mesh_sections'] ?? null) ? $gb_radio['mesh_sections'] : [];
                    $gb_radio_undo = is_array($gb_radio['undo'] ?? null) ? $gb_radio['undo'] : null;
                    $gb_radio_last = is_array($gb_radio['last_change'] ?? null) ? $gb_radio['last_change'] : null;
                    $gb_radio_lora = is_array($gb_radio_cfg['lora'] ?? null) ? $gb_radio_cfg['lora'] : [];
                    $gb_radio_pos = is_array($gb_radio['position'] ?? null) ? $gb_radio['position'] : [];
                    $gb_radio_undo_min = intval(($gb_radio['undo_window_seconds'] ?? 600) / 60);
                
    ob_start();
?>                <?php if (!$gb_radio_ok): ?>
                    <div class="bg-amber-500/10 border border-amber-500/30 text-amber-200 p-4 rounded-lg mb-6">
                        Radio information is not current<?= $gb_radio_age !== null ? ' (last update ' . htmlspecialchars(gb_radio_age_text($gb_radio_age)) . ')' : '' ?>:
                        the dispatcher is not running or the radio is not connected. Changes are queued and applied when it is back.
                    </div>
                <?php endif; ?>
                <?php if ($gb_radio_undo): ?>
                    <div class="bg-red-500/10 border border-red-500/40 text-red-100 p-4 rounded-lg mb-6 flex flex-wrap items-center gap-4 justify-between" id="radio-undo-banner">
                        <div>
                            <strong>Change waiting for confirmation:</strong> <?= htmlspecialchars((string)($gb_radio_undo['description'] ?? '')) ?>.
                            It is undone automatically at <span class="gb-local-time" data-ts="<?= intval($gb_radio_undo['deadline'] ?? 0) ?>"><?= htmlspecialchars(gmdate('H:i', intval($gb_radio_undo['deadline'] ?? 0))) ?> UTC</span>
                            <span class="gb-countdown font-semibold" data-deadline="<?= intval($gb_radio_undo['deadline'] ?? 0) ?>"></span>
                            unless you press Keep or the gateway hears another radio first.
                        </div>
                        <div class="flex gap-2">
                            <form method="POST" data-confirm="Keep the new radio settings?"><input type="hidden" name="action" value="radio_keep"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>"><button type="submit" class="btn btn-primary">Keep this change</button></form>
                            <form method="POST" data-confirm="Put the previous radio settings back now? The radio may restart (about 30 s offline)."><input type="hidden" name="action" value="radio_undo"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>"><button type="submit" class="btn btn-secondary">Undo now</button></form>
                        </div>
                    </div>
                <?php endif; ?>
                <?php if ($gb_radio_last): ?>
                    <div class="<?= !empty($gb_radio_last['ok']) ? 'bg-green-500/10 border-green-500/20 text-green-200' : 'bg-red-500/10 border-red-500/30 text-red-200' ?> border p-3 rounded-lg mb-6 text-sm" id="radio-last-change">
                        <strong>Last radio change</strong> (<span class="gb-local-time" data-ts="<?= intval(strtotime((string)($gb_radio_last['at'] ?? '')) ?: 0) ?>"><?= htmlspecialchars((string)($gb_radio_last['at'] ?? '')) ?></span>, <?= htmlspecialchars((string)($gb_radio_last['actor'] ?? '')) ?>):
                        <?= htmlspecialchars((string)($gb_radio_last['message'] ?? '')) ?>
                    </div>
                <?php endif; ?>

<?php
    return ob_get_clean();
}

function gb_radio_part_summary(array $gb_radio, $data_dir, $csrf_token) {

                    $gb_radio_age = !empty($gb_radio['generated_at']) ? gb_radio_age_seconds($gb_radio['generated_at']) : null;
                    $gb_radio_ok = !empty($gb_radio['connected']) && $gb_radio_age !== null && $gb_radio_age < 600;
                    $gb_radio_cfg = is_array($gb_radio['config'] ?? null) ? $gb_radio['config'] : [];
                    $gb_radio_mod = is_array($gb_radio['module_config'] ?? null) ? $gb_radio['module_config'] : [];
                    $gb_radio_schema = is_array($gb_radio['schema'] ?? null) ? $gb_radio['schema'] : [];
                    $gb_radio_locked = is_array($gb_radio['locked_fields'] ?? null) ? $gb_radio['locked_fields'] : [];
                    $gb_radio_mesh = is_array($gb_radio['mesh_sections'] ?? null) ? $gb_radio['mesh_sections'] : [];
                    $gb_radio_undo = is_array($gb_radio['undo'] ?? null) ? $gb_radio['undo'] : null;
                    $gb_radio_last = is_array($gb_radio['last_change'] ?? null) ? $gb_radio['last_change'] : null;
                    $gb_radio_lora = is_array($gb_radio_cfg['lora'] ?? null) ? $gb_radio_cfg['lora'] : [];
                    $gb_radio_pos = is_array($gb_radio['position'] ?? null) ? $gb_radio['position'] : [];
                    $gb_radio_undo_min = intval(($gb_radio['undo_window_seconds'] ?? 600) / 60);
                
    ob_start();
?>
                        <div class="flex justify-between items-center mb-4 gap-3">
                            <h2 class="text-2xl font-bold text-slate-100">Gateway Radio</h2>
                            <form method="POST" data-confirm="Reboot the gateway radio? It is offline for about 30 seconds; messages wait in the queue."><input type="hidden" name="action" value="radio_reboot"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>"><button type="submit" class="btn btn-secondary btn-sm">Reboot radio</button></form>
                        </div>
                        <dl class="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
                            <?php
                                $gb_radio_rows = [
                                    'Node' => (string)($gb_radio['node_id'] ?? ''),
                                    'Names' => trim((string)($gb_radio['long_name'] ?? '') . ' / ' . (string)($gb_radio['short_name'] ?? ''), ' /'),
                                    'Hardware' => (string)($gb_radio['hw_model'] ?? ''),
                                    'Firmware' => (string)($gb_radio['firmware_version'] ?? ''),
                                    'Region / preset' => trim((string)($gb_radio_lora['region'] ?? '') . ' / ' . (!empty($gb_radio_lora['use_preset']) ? (string)($gb_radio_lora['modem_preset'] ?? '') : 'custom'), ' /'),
                                    'Hop limit / TX power' => (isset($gb_radio_lora['hop_limit']) ? intval($gb_radio_lora['hop_limit']) : '?') . ' / ' . (isset($gb_radio_lora['tx_power']) ? (intval($gb_radio_lora['tx_power']) === 0 ? 'radio default' : intval($gb_radio_lora['tx_power']) . ' dBm') : '?'),
                                    'Role' => (string)($gb_radio_cfg['device']['role'] ?? ''),
                                    'Position' => (isset($gb_radio_pos['latitude'], $gb_radio_pos['longitude'])) ? sprintf('%.5f, %.5f', $gb_radio_pos['latitude'], $gb_radio_pos['longitude']) . (!empty($gb_radio_cfg['position']['fixed_position']) ? ' (fixed)' : '') : 'none',
                                ];
                            ?>
                            <?php foreach ($gb_radio_rows as $gb_k => $gb_v): ?>
                                <dt class="text-slate-400"><?= htmlspecialchars($gb_k) ?></dt><dd class="text-slate-100 font-mono break-all"<?= $gb_k === 'Firmware' ? ' id="radio-summary-firmware"' : '' ?>><?= htmlspecialchars($gb_v !== '' ? $gb_v : '-') ?></dd>
                            <?php endforeach; ?>
                        </dl>
                    <?php
    return ob_get_clean();
}

function gb_radio_part_identity(array $gb_radio, $data_dir, $csrf_token) {

                    $gb_radio_age = !empty($gb_radio['generated_at']) ? gb_radio_age_seconds($gb_radio['generated_at']) : null;
                    $gb_radio_ok = !empty($gb_radio['connected']) && $gb_radio_age !== null && $gb_radio_age < 600;
                    $gb_radio_cfg = is_array($gb_radio['config'] ?? null) ? $gb_radio['config'] : [];
                    $gb_radio_mod = is_array($gb_radio['module_config'] ?? null) ? $gb_radio['module_config'] : [];
                    $gb_radio_schema = is_array($gb_radio['schema'] ?? null) ? $gb_radio['schema'] : [];
                    $gb_radio_locked = is_array($gb_radio['locked_fields'] ?? null) ? $gb_radio['locked_fields'] : [];
                    $gb_radio_mesh = is_array($gb_radio['mesh_sections'] ?? null) ? $gb_radio['mesh_sections'] : [];
                    $gb_radio_undo = is_array($gb_radio['undo'] ?? null) ? $gb_radio['undo'] : null;
                    $gb_radio_last = is_array($gb_radio['last_change'] ?? null) ? $gb_radio['last_change'] : null;
                    $gb_radio_lora = is_array($gb_radio_cfg['lora'] ?? null) ? $gb_radio_cfg['lora'] : [];
                    $gb_radio_pos = is_array($gb_radio['position'] ?? null) ? $gb_radio['position'] : [];
                    $gb_radio_undo_min = intval(($gb_radio['undo_window_seconds'] ?? 600) / 60);
                
    ob_start();
?>
                        <h2 class="text-xl font-bold mb-3 text-slate-100">Names and position</h2>
                        <form method="POST" class="flex flex-wrap items-end gap-3 mb-4" data-confirm="Change the gateway radio's names? Members see the new name in their node lists.">
                            <input type="hidden" name="action" value="radio_owner"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <div class="flex-1 min-w-[12rem]"><label class="block text-xs font-semibold text-slate-400 mb-1">Long name (max 39 bytes)</label><input type="text" name="radio_long_name" maxlength="39" value="<?= htmlspecialchars((string)($gb_radio['long_name'] ?? '')) ?>"></div>
                            <div class="w-28"><label class="block text-xs font-semibold text-slate-400 mb-1">Short (max 4)</label><input type="text" name="radio_short_name" maxlength="4" value="<?= htmlspecialchars((string)($gb_radio['short_name'] ?? '')) ?>"></div>
                            <button type="submit" class="btn btn-secondary">Save names</button>
                        </form>
                        <form method="POST" class="flex flex-wrap items-end gap-3" data-confirm="Set the gateway radio's fixed position?">
                            <input type="hidden" name="action" value="radio_position"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <div class="w-36"><label class="block text-xs font-semibold text-slate-400 mb-1">Latitude</label><input type="text" name="radio_lat" class="font-mono" value="<?= htmlspecialchars(isset($gb_radio_pos['latitude']) ? (string)$gb_radio_pos['latitude'] : '') ?>"></div>
                            <div class="w-36"><label class="block text-xs font-semibold text-slate-400 mb-1">Longitude</label><input type="text" name="radio_lon" class="font-mono" value="<?= htmlspecialchars(isset($gb_radio_pos['longitude']) ? (string)$gb_radio_pos['longitude'] : '') ?>"></div>
                            <div class="w-24"><label class="block text-xs font-semibold text-slate-400 mb-1">Altitude m</label><input type="text" name="radio_alt" class="font-mono" value="<?= htmlspecialchars(isset($gb_radio_pos['altitude']) ? (string)$gb_radio_pos['altitude'] : '0') ?>"></div>
                            <label class="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" name="radio_remove_position" value="1"> remove fixed position</label>
                            <button type="submit" class="btn btn-secondary">Save position</button>
                        </form>
                    <?php
    return ob_get_clean();
}

function gb_radio_part_backups(array $gb_radio, $data_dir, $csrf_token) {

                    $gb_radio_age = !empty($gb_radio['generated_at']) ? gb_radio_age_seconds($gb_radio['generated_at']) : null;
                    $gb_radio_ok = !empty($gb_radio['connected']) && $gb_radio_age !== null && $gb_radio_age < 600;
                    $gb_radio_cfg = is_array($gb_radio['config'] ?? null) ? $gb_radio['config'] : [];
                    $gb_radio_mod = is_array($gb_radio['module_config'] ?? null) ? $gb_radio['module_config'] : [];
                    $gb_radio_schema = is_array($gb_radio['schema'] ?? null) ? $gb_radio['schema'] : [];
                    $gb_radio_locked = is_array($gb_radio['locked_fields'] ?? null) ? $gb_radio['locked_fields'] : [];
                    $gb_radio_mesh = is_array($gb_radio['mesh_sections'] ?? null) ? $gb_radio['mesh_sections'] : [];
                    $gb_radio_undo = is_array($gb_radio['undo'] ?? null) ? $gb_radio['undo'] : null;
                    $gb_radio_last = is_array($gb_radio['last_change'] ?? null) ? $gb_radio['last_change'] : null;
                    $gb_radio_lora = is_array($gb_radio_cfg['lora'] ?? null) ? $gb_radio_cfg['lora'] : [];
                    $gb_radio_pos = is_array($gb_radio['position'] ?? null) ? $gb_radio['position'] : [];
                    $gb_radio_undo_min = intval(($gb_radio['undo_window_seconds'] ?? 600) / 60);
                
    ob_start();
?>
                        <h2 class="text-xl font-bold mb-3 text-slate-100">Backups</h2>
                        <p class="text-sm text-slate-400 mb-3">A full copy of the radio's settings is saved before every change made here (latest 20 kept), plus the 6-hourly backup. Restoring is undone automatically after <?= $gb_radio_undo_min ?> minutes unless kept or other radios are heard.</p>
                        <form method="POST" class="flex flex-wrap items-end gap-3" data-confirm="Restore the gateway radio's settings from this backup? The radio may restart (about 30 s offline).">
                            <input type="hidden" name="action" value="radio_restore"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                            <select name="radio_backup" style="width: auto; padding: 0.5rem 0.75rem;">
                                <?php foreach (($gb_radio['backups'] ?? []) as $gb_b): ?>
                                    <option value="<?= htmlspecialchars((string)$gb_b) ?>"><?= htmlspecialchars((string)$gb_b) ?></option>
                                <?php endforeach; ?>
                            </select>
                            <button type="submit" class="btn btn-secondary"<?= empty($gb_radio['backups']) ? ' disabled' : '' ?>>Restore</button>
                        </form>
                    <?php
    return ob_get_clean();
}

function gb_radio_part_channels(array $gb_radio, $data_dir, $csrf_token) {

                    $gb_radio_age = !empty($gb_radio['generated_at']) ? gb_radio_age_seconds($gb_radio['generated_at']) : null;
                    $gb_radio_ok = !empty($gb_radio['connected']) && $gb_radio_age !== null && $gb_radio_age < 600;
                    $gb_radio_cfg = is_array($gb_radio['config'] ?? null) ? $gb_radio['config'] : [];
                    $gb_radio_mod = is_array($gb_radio['module_config'] ?? null) ? $gb_radio['module_config'] : [];
                    $gb_radio_schema = is_array($gb_radio['schema'] ?? null) ? $gb_radio['schema'] : [];
                    $gb_radio_locked = is_array($gb_radio['locked_fields'] ?? null) ? $gb_radio['locked_fields'] : [];
                    $gb_radio_mesh = is_array($gb_radio['mesh_sections'] ?? null) ? $gb_radio['mesh_sections'] : [];
                    $gb_radio_undo = is_array($gb_radio['undo'] ?? null) ? $gb_radio['undo'] : null;
                    $gb_radio_last = is_array($gb_radio['last_change'] ?? null) ? $gb_radio['last_change'] : null;
                    $gb_radio_lora = is_array($gb_radio_cfg['lora'] ?? null) ? $gb_radio_cfg['lora'] : [];
                    $gb_radio_pos = is_array($gb_radio['position'] ?? null) ? $gb_radio['position'] : [];
                    $gb_radio_undo_min = intval(($gb_radio['undo_window_seconds'] ?? 600) / 60);
                
    ob_start();
?>
                    <h2 class="text-xl font-bold mb-1 text-slate-100">Channels</h2>
                    <p class="text-sm text-amber-200/90 mb-4">Every member's radio must use the same channel name and key as the gateway. Changing them here cuts everyone off until their radios are changed to match (share the new Join Kit). Channel changes are undone automatically after <?= $gb_radio_undo_min ?> minutes unless kept or other radios are heard.</p>
                    <div class="space-y-3">
                    <?php foreach (($gb_radio['channels'] ?? []) as $gb_ch):
                        $gb_ci = intval($gb_ch['index'] ?? 0);
                        $gb_cs = is_array($gb_ch['settings'] ?? null) ? $gb_ch['settings'] : []; ?>
                        <details class="bg-black/20 rounded-lg p-3" <?= ($gb_ch['role'] ?? '') === 'PRIMARY' ? 'open' : '' ?>>
                            <summary class="cursor-pointer text-slate-200 font-semibold">Channel <?= $gb_ci ?>: <?= htmlspecialchars((string)($gb_ch['role'] ?? '')) ?> <?= htmlspecialchars((string)($gb_cs['name'] ?? '')) ?></summary>
                            <form method="POST" class="mt-3 grid grid-cols-1 md:grid-cols-3 gap-x-4" data-confirm="Change channel <?= $gb_ci ?> on the gateway radio? Members using this channel lose contact until their radios match.">
                                <input type="hidden" name="action" value="radio_channel"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                <input type="hidden" name="radio_channel_index" value="<?= $gb_ci ?>">
                                <div class="py-1"><label class="block text-xs font-semibold text-slate-400 mb-1">Role</label>
                                    <select name="radio_channel_role" style="padding: 0.5rem 0.75rem;">
                                        <?php foreach (($gb_radio_schema['channel_roles'] ?? []) as $gb_r): ?><option value="<?= htmlspecialchars((string)$gb_r) ?>"<?= (string)$gb_r === (string)($gb_ch['role'] ?? '') ? ' selected' : '' ?>><?= htmlspecialchars((string)$gb_r) ?></option><?php endforeach; ?>
                                    </select></div>
                                <?php foreach (($gb_radio_schema['channel_settings'] ?? []) as $gb_f): ?>
                                    <?= gb_radio_field_html($gb_f, $gb_cs[$gb_f['name']] ?? null, false) ?>
                                <?php endforeach; ?>
                                <div class="md:col-span-3 pt-2"><button type="submit" class="btn btn-secondary">Save channel <?= $gb_ci ?></button>
                                    <span class="text-xs text-slate-500 ml-2">Key (psk) is base64: "AQ==" is the default key, 16 or 32 random bytes for a private channel.</span></div>
                            </form>
                        </details>
                    <?php endforeach; ?>
                    </div>
                <?php
    return ob_get_clean();
}

function gb_radio_part_settings(array $gb_radio, $data_dir, $csrf_token) {

                    $gb_radio_age = !empty($gb_radio['generated_at']) ? gb_radio_age_seconds($gb_radio['generated_at']) : null;
                    $gb_radio_ok = !empty($gb_radio['connected']) && $gb_radio_age !== null && $gb_radio_age < 600;
                    $gb_radio_cfg = is_array($gb_radio['config'] ?? null) ? $gb_radio['config'] : [];
                    $gb_radio_mod = is_array($gb_radio['module_config'] ?? null) ? $gb_radio['module_config'] : [];
                    $gb_radio_schema = is_array($gb_radio['schema'] ?? null) ? $gb_radio['schema'] : [];
                    $gb_radio_locked = is_array($gb_radio['locked_fields'] ?? null) ? $gb_radio['locked_fields'] : [];
                    $gb_radio_mesh = is_array($gb_radio['mesh_sections'] ?? null) ? $gb_radio['mesh_sections'] : [];
                    $gb_radio_undo = is_array($gb_radio['undo'] ?? null) ? $gb_radio['undo'] : null;
                    $gb_radio_last = is_array($gb_radio['last_change'] ?? null) ? $gb_radio['last_change'] : null;
                    $gb_radio_lora = is_array($gb_radio_cfg['lora'] ?? null) ? $gb_radio_cfg['lora'] : [];
                    $gb_radio_pos = is_array($gb_radio['position'] ?? null) ? $gb_radio['position'] : [];
                    $gb_radio_undo_min = intval(($gb_radio['undo_window_seconds'] ?? 600) / 60);
                
    ob_start();
?>
                    <h2 class="text-xl font-bold mb-1 text-slate-100">All radio settings</h2>
                    <p class="text-sm text-slate-400 mb-4">Every setting the radio has, by section. Sections marked <span class="text-red-300">auto-undo</span> decide whether the gateway can reach the mesh: changes there are undone after <?= $gb_radio_undo_min ?> minutes unless kept or other radios are heard. A few settings that would cut the dispatcher off from the radio can only be changed at the server. The private key is never shown here.</p>
                    <?php foreach (['config' => $gb_radio_cfg, 'module' => $gb_radio_mod] as $gb_kind => $gb_sections): ?>
                        <h3 class="text-lg font-semibold text-slate-200 mt-4 mb-2"><?= $gb_kind === 'config' ? 'Device settings' : 'Modules' ?></h3>
                        <div class="space-y-2">
                        <?php foreach (($gb_radio_schema[$gb_kind] ?? []) as $gb_sec => $gb_fields):
                            $gb_vals = is_array($gb_sections[$gb_sec] ?? null) ? $gb_sections[$gb_sec] : [];
                            $gb_is_mesh = in_array("{$gb_kind}/{$gb_sec}", $gb_radio_mesh, true);
                            $gb_confirm = "Apply {$gb_sec} settings to the gateway radio? The radio may restart (about 30 s offline)."
                                . ($gb_is_mesh ? " If no other radio is heard within {$gb_radio_undo_min} minutes and you don't press Keep, it is undone automatically." : ''); ?>
                            <details class="bg-black/20 rounded-lg p-3">
                                <summary class="cursor-pointer text-slate-200 font-semibold"><?= htmlspecialchars(gb_radio_label((string)$gb_sec)) ?><?= $gb_is_mesh ? ' <span class="text-xs text-red-300 ml-2">auto-undo</span>' : '' ?><?= ($gb_kind === 'module' && array_key_exists('enabled', $gb_vals)) ? (!empty($gb_vals['enabled']) ? ' <span class="text-xs text-green-300 ml-2">on</span>' : ' <span class="text-xs text-slate-500 ml-2">off</span>') : '' ?></summary>
                                <form method="POST" class="mt-3 grid grid-cols-1 md:grid-cols-3 gap-x-4" data-confirm="<?= htmlspecialchars($gb_confirm) ?>">
                                    <input type="hidden" name="action" value="radio_section"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                    <input type="hidden" name="radio_kind" value="<?= htmlspecialchars($gb_kind) ?>"><input type="hidden" name="radio_section" value="<?= htmlspecialchars((string)$gb_sec) ?>">
                                    <?php foreach ($gb_fields as $gb_f):
                                        $gb_fname = (string)($gb_f['name'] ?? '');
                                        if ($gb_kind === 'config' && $gb_sec === 'security' && $gb_fname === 'private_key') { continue; } ?>
                                        <?= gb_radio_field_html($gb_f, $gb_vals[$gb_fname] ?? null, in_array("{$gb_kind}/{$gb_sec}/{$gb_fname}", $gb_radio_locked, true)) ?>
                                    <?php endforeach; ?>
                                    <div class="md:col-span-3 pt-2"><button type="submit" class="btn btn-secondary">Apply <?= htmlspecialchars((string)$gb_sec) ?></button></div>
                                </form>
                                <details class="mt-2">
                                    <summary class="cursor-pointer text-xs text-slate-400">Edit as JSON</summary>
                                    <form method="POST" class="mt-2" data-confirm="<?= htmlspecialchars($gb_confirm) ?>">
                                        <input type="hidden" name="action" value="radio_section_json"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                                        <input type="hidden" name="radio_kind" value="<?= htmlspecialchars($gb_kind) ?>"><input type="hidden" name="radio_section" value="<?= htmlspecialchars((string)$gb_sec) ?>">
                                        <textarea name="radio_json" rows="8" class="font-mono text-xs"><?= htmlspecialchars((string)json_encode($gb_vals ?: new stdClass(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) ?></textarea>
                                        <button type="submit" class="btn btn-secondary btn-sm mt-2">Apply JSON</button>
                                        <span class="text-xs text-slate-500 ml-2">Only the fields you include are changed.</span>
                                    </form>
                                </details>
                            </details>
                        <?php endforeach; ?>
                        </div>
                    <?php endforeach; ?>
                <?php
    return ob_get_clean();
}

/**
 * NOAA receiver status (Radio tab, NOAA card): what it is doing, the last weekly test heard and
 * the last channel scan. Part of the Radio tab's in-place updates (api_radio_tab.php).
 */
function gb_radio_part_noaa($data_dir) {
    $gb_raw = @file_get_contents($data_dir . '/same_receiver_status.json');  // written whole (tmp + rename)
    $gb_noaa_status = $gb_raw !== false ? json_decode($gb_raw, true) : null;
    $gb_noaa_status = is_array($gb_noaa_status) ? $gb_noaa_status : [];
    $gb_nwr_doc = gb_nwr_doc(dirname($data_dir));
    $gb_nwr_list = is_array($gb_nwr_doc) ? $gb_nwr_doc['stations'] : [];
    $gb_lat = gb_get_env_value('LATITUDE', '');
    $gb_lon = gb_get_env_value('LONGITUDE', '');
    $gb_gw_lat = is_numeric($gb_lat) ? floatval($gb_lat) : null;
    $gb_gw_lon = is_numeric($gb_lon) ? floatval($gb_lon) : null;
    $gb_ago = function ($iso) {
        $age = !empty($iso) ? gb_radio_age_seconds($iso) : null;
        return $age === null ? 'Unknown' : gb_radio_age_text($age);
    };
    // the station a channel most likely is, here: the nearest transmitter on it
    $gb_nwr_likely = function ($freq) use ($gb_nwr_list, $gb_gw_lat, $gb_gw_lon) {
        $ch = gb_nwr_nearest_channel($freq);
        if ($ch === '' || $gb_gw_lat === null || $gb_gw_lon === null) { return ''; }
        $near = gb_nwr_nearest($gb_nwr_list, $gb_gw_lat, $gb_gw_lon, 1, $ch);
        if (!$near || $near[0]['miles'] > 150) { return ''; }
        $st = $near[0]['station'];
        return 'probably ' . $st['callsign'] . ' ' . $st['site'] . ', ' . $st['state'] . ' (' . round($near[0]['miles']) . ' mi ' . $near[0]['dir'] . ')';
    };
    ob_start();
?>
    <div class="text-sm text-slate-300 space-y-1">
        <p>Now: <?php
            $gb_ns = (string)($gb_noaa_status['state'] ?? 'not running');
            $gb_nf = !empty($gb_noaa_status['frequency_mhz']) ? number_format((float)$gb_noaa_status['frequency_mhz'], 3, '.', '') : '';
            echo htmlspecialchars($gb_ns === 'listening' ? 'listening on ' . gb_nwr_channel_label($gb_nf) . ' (' . ($gb_noaa_status['mode'] ?? 'auto') . ')' . (($gb_l = $gb_nwr_likely($gb_nf)) !== '' ? ', ' . $gb_l : '') : (['absent' => 'no RTL-SDR attached', 'scanning' => 'scanning channels', 'disabled' => 'disabled'][$gb_ns] ?? $gb_ns));
        ?></p>
        <?php if ($gb_ns === 'listening' && ($gb_noaa_status['signal'] ?? null) === 'none'): ?><p class="text-amber-300">No station heard: only static for 5+ minutes. Check the antenna and cable (vertical, clear of metal), then Scan now. The Weather radio button lets you listen.</p><?php endif; ?>
        <?php if (!empty($gb_noaa_status['manual_error'])): ?><p class="text-red-300"><?= htmlspecialchars($gb_noaa_status['manual_error']) ?></p><?php endif; ?>
        <?php if (is_array($gb_dh = $gb_noaa_status['damaged_header'] ?? null) && !empty($gb_dh['at'])): ?><p class="<?= empty($gb_dh['recovered']) ? 'text-amber-300' : 'text-slate-400' ?>">Alert headers damaged by static: <?= (int)($gb_noaa_status['damaged_headers'] ?? 1) ?>; last <?= htmlspecialchars($gb_ago($gb_dh['at'])) ?>, <?= empty($gb_dh['recovered']) ? 'could not be read (check weather.gov)' : 'read by ' . htmlspecialchars((string)($gb_dh['how'] ?? 'recovery')) ?>.</p><?php endif; ?>
        <?php if (!empty($gb_noaa_status['last_test'])): ?><p class="text-slate-400">Last test message heard: <?= htmlspecialchars((string)$gb_noaa_status['last_test']) ?>, <?= htmlspecialchars($gb_ago($gb_noaa_status['last_test_at'] ?? null)) ?></p><?php endif; ?>
        <?php if (!empty($gb_noaa_status['scan']) && is_array($gb_noaa_status['scan'])): ?>
            <p class="text-slate-400">Last scan <?= htmlspecialchars($gb_ago($gb_noaa_status['scanned_at'] ?? null)) ?> (signal strength, higher is stronger):</p>
            <table class="text-sm"><tbody>
            <?php foreach ($gb_noaa_status['scan'] as $gb_row): $gb_rf = number_format((float)($gb_row['frequency_mhz'] ?? 0), 3, '.', ''); ?>
                <tr><td class="pr-4"><?= htmlspecialchars($gb_rf) ?> MHz</td><td class="pr-4 text-slate-400"><?= htmlspecialchars((string)($gb_row['channel'] ?? '')) ?></td><td class="pr-4"><?= htmlspecialchars(number_format((float)($gb_row['power_db'] ?? 0), 1)) ?> dB</td>
                    <td class="pr-4 text-slate-400"><?= htmlspecialchars($gb_nwr_likely($gb_rf)) ?></td>
                    <td><button type="button" class="btn btn-secondary btn-sm" onclick="gbNoaaUse('<?= $gb_rf ?>')">use this</button></td></tr>
            <?php endforeach; ?>
            </tbody></table>
        <?php else: ?>
            <p class="text-slate-500">No scan yet. Attach the RTL-SDR, then use Scan now.</p>
        <?php endif; ?>
        <button type="submit" form="noaa-scan-form" class="btn btn-secondary text-sm mt-2">Scan now</button>
        <span class="text-slate-500 text-xs ml-2">Measures all 7 channels (about 30 s; a chosen station is kept). Remember to Save NOAA Settings after choosing.</span>
    </div>
<?php
    return ob_get_clean();
}
