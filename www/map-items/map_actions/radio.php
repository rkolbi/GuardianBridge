<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if (strpos($action, 'radio_') === 0) {
            $radio_status = gb_radio_status($data_dir);
            $radio_schema = is_array($radio_status['schema'] ?? null) ? $radio_status['schema'] : [];
            $radio_locked = is_array($radio_status['locked_fields'] ?? null) ? $radio_status['locked_fields'] : [];
            $radio_cmd = null;
            $radio_error = '';
            if ($action === 'radio_section' || $action === 'radio_section_json') {
                $kind = (string)($_POST['radio_kind'] ?? '');
                $section = (string)($_POST['radio_section'] ?? '');
                $fields = $radio_schema[$kind === 'module' ? 'module' : 'config'][$section] ?? null;
                if (!in_array($kind, ['config', 'module'], true) || !is_array($fields)) {
                    $radio_error = 'Unknown radio settings section.';
                } elseif ($action === 'radio_section_json') {
                    $values = json_decode((string)($_POST['radio_json'] ?? ''), true);
                    if (!is_array($values)) {
                        $radio_error = 'The settings must be a JSON object: ' . json_last_error_msg();
                    } else {
                        $radio_cmd = ['op' => 'section', 'kind' => $kind, 'section' => $section, 'values' => $values];
                    }
                } else {
                    $posted = is_array($_POST['radio_values'] ?? null) ? $_POST['radio_values'] : [];
                    $values = gb_radio_values_from_form($fields, $posted, $radio_locked, "{$kind}/{$section}/", $radio_error);
                    if ($values !== null) {
                        $radio_cmd = ['op' => 'section', 'kind' => $kind, 'section' => $section, 'values' => $values];
                    }
                }
                $gb_audit_extra = ['section' => "{$kind}/{$section}"];
            } elseif ($action === 'radio_channel') {
                $index = intval($_POST['radio_channel_index'] ?? -1);
                $settings_fields = $radio_schema['channel_settings'] ?? [];
                $posted = is_array($_POST['radio_values'] ?? null) ? $_POST['radio_values'] : [];
                $channel_settings = gb_radio_values_from_form(is_array($settings_fields) ? $settings_fields : [], $posted, [], '', $radio_error);
                $role = (string)($_POST['radio_channel_role'] ?? '');
                if ($channel_settings !== null && !in_array($role, $radio_schema['channel_roles'] ?? [], true)) {
                    $radio_error = 'Unknown channel role.';
                } elseif ($channel_settings !== null) {
                    $radio_cmd = ['op' => 'channel', 'index' => $index, 'values' => ['role' => $role, 'settings' => $channel_settings]];
                }
                $gb_audit_extra = ['channel' => $index];
            } elseif ($action === 'radio_owner') {
                $radio_cmd = ['op' => 'owner', 'long_name' => trim(substr((string)($_POST['radio_long_name'] ?? ''), 0, 60)),
                              'short_name' => trim(substr((string)($_POST['radio_short_name'] ?? ''), 0, 8))];
            } elseif ($action === 'radio_position') {
                $radio_cmd = ['op' => 'position', 'remove' => !empty($_POST['radio_remove_position']),
                              'lat' => (string)($_POST['radio_lat'] ?? ''), 'lon' => (string)($_POST['radio_lon'] ?? ''),
                              'alt' => (string)($_POST['radio_alt'] ?? '0')];
            } elseif ($action === 'radio_restore') {
                $backup = basename((string)($_POST['radio_backup'] ?? ''));
                if (!in_array($backup, $radio_status['backups'] ?? [], true)) {
                    $radio_error = 'Unknown backup file.';
                } else {
                    $radio_cmd = ['op' => 'restore', 'backup' => $backup];
                }
                $gb_audit_extra = ['backup' => $backup];
            } elseif ($action === 'radio_fw_download') {
                $radio_cmd = ['op' => 'firmware_download'];
            } elseif ($action === 'radio_fw_install' || $action === 'radio_fw_rollback') {
                $kind = ($action === 'radio_fw_install') ? 'update' : 'rollback';
                $fw = gb_radio_fw_files($data_dir);
                $blocker = gb_radio_fw_blocker($fw, $kind);
                if ($blocker !== '') {
                    $radio_error = $blocker;
                } else {
                    $request = ['kind' => $kind, 'requested_by' => $audit_actor, 'requested_at' => gmdate('c'),
                                'version' => (string)($kind === 'update' ? ($fw['staged']['version'] ?? '') : ($fw['state']['rollback_version'] ?? '')),
                                'from_version' => (string)($radio_status['firmware_version'] ?? '')];
                    $write_error = '';
                    if (gb_atomic_write($data_dir . '/radio_update_request.json', json_encode($request), $write_error)) {
                        $message = ($kind === 'update' ? "Firmware {$request['version']} is being installed." : "The previous firmware ({$request['version']}) is being put back.")
                            . ' The gateway is off the mesh for about 10 minutes; progress shows on the Radio tab. Do not unplug the radio or the server.';
                    } else {
                        $radio_error = 'Could not start the firmware update: ' . $write_error;
                    }
                }
                $gb_audit_extra = ['firmware' => $kind];
            } elseif (in_array($action, ['radio_reboot', 'radio_keep', 'radio_undo'], true)) {
                $radio_cmd = ['op' => substr($action, 6)];
            } else {
                $radio_error = 'Unknown radio action.';
            }
            if ($radio_error !== '') {
                $error = $radio_error;
            } elseif ($radio_cmd !== null) {
                if (gb_queue_radio_command($radio_cmd, $audit_actor)) {
                    $message = (($radio_cmd['op'] ?? '') === 'firmware_download')
                        ? 'Firmware download started (about 170 MB). Progress shows on the Firmware card below; the gateway keeps working.'
                        : 'Radio change sent to the dispatcher. The result appears at the top of the Radio tab within a few seconds (no need to refresh). '
                        . 'Some settings make the radio restart (the gateway is offline for about 30 seconds).';
                } else {
                    $error = 'Failed to queue the radio change.';
                }
            }
        }
