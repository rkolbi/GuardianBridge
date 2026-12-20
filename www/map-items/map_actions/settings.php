<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if ($action === 'update_settings') {
            $new_settings = $_POST['settings'] ?? []; // Default to empty array
            $save_error_detail = '';

            $checkbox_keys = ['SOS_EMAIL_ENABLED', 'SOSM_EMAIL_ENABLED', 'SOSF_EMAIL_ENABLED', 'SOSP_EMAIL_ENABLED', 'PUBLIC_CHANNEL_SOS_ENABLED', 'STOCK_ENABLED', 'SUN_MOON_TIMES'];
            foreach (['STOCK_RESERVE_HOURS', 'STOCK_OFFER_HOURS', 'STOCK_NEED_HOURS', 'STOCK_BORROW_DAYS', 'STOCK_MODE_TIMEOUT_MINUTES'] as $gb_stock_key) {
                if (isset($new_settings[$gb_stock_key])) {
                    $gb_v = trim((string)$new_settings[$gb_stock_key]);
                    if ($gb_v !== '' && (!ctype_digit($gb_v) || intval($gb_v) < 1 || intval($gb_v) > 720)) {
                        $error = "Community stock: {$gb_stock_key} must be a whole number from 1 to 720. Settings were not saved.";
                    }
                }
            }
            foreach ($checkbox_keys as $key) {
                if (!isset($new_settings[$key])) {
                    $new_settings[$key] = 'False';
                }
            }

            // The NOAA receiver's keys are saved from the Radio tab (update_noaa_settings), never here.
            foreach (['NOAA_SDR_ENABLED', 'NOAA_FREQUENCY_MODE', 'NOAA_FREQUENCY_MHZ', 'SAME_FIPS_CODES'] as $gb_noaa_key) {
                unset($new_settings[$gb_noaa_key]);
            }

            if (empty($error) && isset($new_settings['EMAIL_PASS']) && $new_settings['EMAIL_PASS'] === '********') {
                $current_settings = get_env_settings($env_file, $manageable_settings);
                $new_settings['EMAIL_PASS'] = $current_settings['EMAIL_PASS'];
            }

            if (empty($error) && save_env_settings($env_file, $new_settings, $manageable_settings, $save_error_detail)) {
                $prune_note = 'Audit retention apply was skipped due to an internal error.';
                try {
                    $retention_days = isset($new_settings['AUDIT_RETENTION_DAYS']) ? max(0, intval($new_settings['AUDIT_RETENTION_DAYS'])) : null;
                    $max_rows = isset($new_settings['AUDIT_MAX_ROWS']) ? max(0, intval($new_settings['AUDIT_MAX_ROWS'])) : null;
                    $prune_result = gb_prune_audit_logs($retention_days, $max_rows);
                    $prune_note = "Audit retention applied (age-pruned: "
                        . intval($prune_result['deleted_by_age'] ?? 0)
                        . ", count-pruned: " . intval($prune_result['deleted_by_count'] ?? 0)
                        . ", remaining: " . intval($prune_result['remaining'] ?? 0)
                        . ").";
                } catch (Throwable $e) {
                    error_log("GuardianBridge Warning: post-settings audit prune failed: " . $e->getMessage());
                }

                $message = "Settings updated successfully. " . $prune_note . " Restart the dispatcher (Restart dispatcher, top of this tab) for changes to take effect.";
            } elseif (empty($error)) {
                $error = "Failed to save settings.";
                if ($save_error_detail !== '') {
                    $error .= " " . $save_error_detail;
                } else {
                    $error .= " Please check server logs.";
                }
            }
        }

        // NOAA Weather Radio receiver (Radio tab, bottom): on/off, station, SAME Location Codes.
        // Only these keys are saved; the receiver re-reads them within about 10 seconds.
        if ($action === 'update_noaa_settings') {
            $posted = (array)($_POST['settings'] ?? []);
            $new_settings = [
                'NOAA_SDR_ENABLED' => (($posted['NOAA_SDR_ENABLED'] ?? '') === 'True') ? 'True' : 'False',
                'NOAA_FREQUENCY_MODE' => (string)($posted['NOAA_FREQUENCY_MODE'] ?? ''),
                'NOAA_FREQUENCY_MHZ' => (string)($posted['NOAA_FREQUENCY_MHZ'] ?? ''),
            ];
            $gb_same = trim((string)($posted['SAME_FIPS_CODES'] ?? ''));
            $gb_same_list = array_values(array_unique(array_filter(array_map('trim', explode(',', $gb_same)), function ($c) { return $c !== ''; })));
            foreach ($gb_same_list as $gb_c) {
                if (!preg_match('/^\d{6}$/', $gb_c)) {
                    $error = "SAME Location Codes must be 6-digit codes separated by commas ('{$gb_c}' is not). NOAA settings were not saved.";
                }
            }
            $new_settings['SAME_FIPS_CODES'] = implode(',', $gb_same_list);
            // NOAA station: Auto, or one of the 7 NOAA Weather Radio channels, fine-tuned up to
            // +/-0.010 MHz in 0.001 steps (same rules as the receiver: map-items/nwr_stations.php).
            $gb_noaa_pick = isset($_POST['noaa_channel']) ? trim((string)$_POST['noaa_channel']) : null;
            if ($gb_noaa_pick !== null) {
                $new_settings['NOAA_FREQUENCY_MODE'] = $gb_noaa_pick === 'auto' ? 'auto' : 'manual';
                if ($gb_noaa_pick !== 'auto' && trim((string)($new_settings['NOAA_FREQUENCY_MHZ'] ?? '')) === '') {
                    $new_settings['NOAA_FREQUENCY_MHZ'] = $gb_noaa_pick;  // a channel chosen without fine-tuning
                }
            }
            $gb_noaa_mode = strtolower(trim((string)($new_settings['NOAA_FREQUENCY_MODE'] ?? 'auto'))) === 'manual' ? 'manual' : 'auto';
            $new_settings['NOAA_FREQUENCY_MODE'] = $gb_noaa_mode;
            $gb_noaa_raw = trim((string)($new_settings['NOAA_FREQUENCY_MHZ'] ?? ''));
            $gb_noaa_freq = gb_nwr_parse_frequency($gb_noaa_raw);
            if ($gb_noaa_mode === 'manual' && $gb_noaa_freq === '') {
                $error = "NOAA station frequency must be one of the 7 NOAA Weather Radio channels (" . implode(', ', array_keys(gb_nwr_channels())) . " MHz), fine-tuned by at most 0.010 MHz. NOAA settings were not saved.";
            }
            $new_settings['NOAA_FREQUENCY_MHZ'] = $gb_noaa_freq !== '' ? $gb_noaa_freq : ($gb_noaa_mode === 'auto' ? '' : $gb_noaa_raw);
            $save_error_detail = '';
            if (empty($error) && save_env_settings($env_file, $new_settings, $manageable_settings, $save_error_detail)) {
                $message = 'NOAA settings saved: receiver ' . ($new_settings['NOAA_SDR_ENABLED'] === 'True' ? 'on' : 'off')
                    . ', station ' . ($new_settings['NOAA_FREQUENCY_MODE'] === 'manual' ? gb_nwr_channel_label($new_settings['NOAA_FREQUENCY_MHZ']) : 'Auto (strongest)')
                    . ', SAME codes ' . ($new_settings['SAME_FIPS_CODES'] !== '' ? str_replace(',', ', ', $new_settings['SAME_FIPS_CODES']) : 'blank (every alert)')
                    . '. The receiver applies them within about 10 seconds.';
                try {
                    gb_log_audit($audit_actor, 'map', 'update_noaa_settings', '.env', $new_settings);
                } catch (Throwable $e) {
                    error_log('GuardianBridge Warning: NOAA settings audit failed: ' . $e->getMessage());
                }
            } elseif (empty($error)) {
                $error = 'Failed to save NOAA settings. ' . $save_error_detail;
            }
        }

        // SAME Location Codes ticked on the NWR station listing (map.php?view=nwr_stations): the
        // codes shown on that page become exactly the ticked ones; codes from other pages stay.
        if ($action === 'nwr_same_codes') {
            $gb_valid = function ($c) { return is_string($c) && preg_match('/^\d{6}$/', $c); };
            $gb_shown = array_values(array_unique(array_filter((array)($_POST['shown'] ?? []), $gb_valid)));
            $gb_picked = array_values(array_intersect(array_unique(array_filter((array)($_POST['codes'] ?? []), $gb_valid)), $gb_shown));
            $gb_now_settings = get_env_settings($env_file, $manageable_settings);
            $gb_current = array_values(array_filter(array_map('trim', explode(',', (string)($gb_now_settings['SAME_FIPS_CODES'] ?? ''))), function ($c) { return $c !== ''; }));
            $gb_new = array_values(array_unique(array_merge(array_values(array_diff($gb_current, $gb_shown)), $gb_picked)));
            $gb_added = array_values(array_diff($gb_new, $gb_current));
            $gb_removed = array_values(array_diff($gb_current, $gb_new));
            $save_error_detail = '';
            if (!$gb_shown) {
                $error = 'No SAME codes were shown to change.';
            } elseif (!$gb_added && !$gb_removed) {
                $message = 'SAME Location Codes unchanged: ' . ($gb_current ? implode(', ', $gb_current) : 'blank (every alert the station broadcasts)') . '.';
            } elseif (save_env_settings($env_file, ['SAME_FIPS_CODES' => implode(',', $gb_new)], $manageable_settings, $save_error_detail)) {
                $message = 'SAME Location Codes saved: ' . ($gb_new ? implode(', ', $gb_new) : 'blank (every alert the station broadcasts)')
                    . ($gb_added ? '; added ' . implode(', ', $gb_added) : '') . ($gb_removed ? '; removed ' . implode(', ', $gb_removed) : '')
                    . '. The NOAA receiver uses them within about 10 seconds.';
                try {
                    gb_log_audit($audit_actor, 'map', 'nwr_same_codes', 'SAME_FIPS_CODES', ['added' => $gb_added, 'removed' => $gb_removed]);
                } catch (Throwable $e) {
                    error_log('GuardianBridge Warning: SAME codes audit failed: ' . $e->getMessage());
                }
            } else {
                $error = 'Failed to save SAME Location Codes. ' . $save_error_detail;
            }
        }

        if ($action === 'update_auto_backup_interval') {
            $interval_raw = trim((string)($_POST['auto_backup_interval_hours'] ?? ''));
            if ($interval_raw === '' || !preg_match('/^\d+$/', $interval_raw)) {
                $error = "Auto backup interval must be a whole number of hours (0 or greater).";
            } else {
                $interval_hours = max(0, intval($interval_raw));
                $save_error_detail = '';
                if (save_env_settings($env_file, ['AUTO_BACKUP_INTERVAL_HOURS' => (string)$interval_hours], ['AUTO_BACKUP_INTERVAL_HOURS'], $save_error_detail)) {
                    $message = "Auto backup interval updated to {$interval_hours} hour(s). Set to 0 to disable scheduled auto backup. Restart dispatcher for changes to take effect.";
                } else {
                    $error = "Failed to update auto backup interval.";
                    if ($save_error_detail !== '') {
                        $error .= " " . $save_error_detail;
                    } else {
                        $error .= " Please check server logs.";
                    }
                }
            }
        }
