<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if ($action === 'restart_dispatcher') {
            $blocker = gb_dispatcher_restart_blocker($data_dir, gb_dispatcher_service_info($data_dir));
            if ($blocker !== '') {
                $error = $blocker;
            } else {
                $write_error = '';
                $request = json_encode(['requested_by' => $audit_actor, 'requested_at' => gmdate('c')]);
                if (gb_atomic_write($data_dir . '/dispatcher_restart_request.json', $request, $write_error)) {
                    $message = 'Dispatcher restart requested. Radio messages pause for about 30 seconds; the Dispatcher service card shows when it is back.';
                } else {
                    $error = 'Could not request the restart: ' . $write_error;
                }
            }
        }

        if ($action === 'clear_email_queue') {
            try {
                gb_clear_outgoing_emails();
                $message = "Outgoing email queue has been cleared.";
            } catch (Throwable $e) {
                $error = "Failed to clear email queue. Please check server logs.";
                error_log("GuardianBridge Error: Failed to clear outgoing emails: " . $e->getMessage());
            }
        }

        if ($action === 'clear_email_quarantine') {
            try {
                gb_clear_outgoing_emails_quarantine();
                $message = "Outgoing email quarantine has been cleared.";
            } catch (Throwable $e) {
                $error = "Failed to clear email quarantine. Please check server logs.";
                error_log("GuardianBridge Error: Failed to clear outgoing email quarantine: " . $e->getMessage());
            }
        }

        if ($action === 'requeue_dead_letter_command') {
            $dead_letter_id = intval($_POST['dead_letter_id'] ?? 0);
            if ($dead_letter_id <= 0) {
                $error = "No dead-letter item selected for requeue.";
            } else {
                $result = null;
                if (gb_requeue_command_dead_letter($dead_letter_id, $result)) {
                    $queued_file = htmlspecialchars((string)($result['queued_file'] ?? 'unknown'));
                    $message = "Dead-letter command requeued as {$queued_file}.";
                } else {
                    $why = htmlspecialchars((string)($result['error'] ?? 'unknown error'));
                    $error = "Failed to requeue dead-letter command: {$why}";
                }
            }
        }

        if ($action === 'delete_dead_letter_command') {
            $dead_letter_id = intval($_POST['dead_letter_id'] ?? 0);
            if ($dead_letter_id <= 0) {
                $error = "No dead-letter item selected for deletion.";
            } else {
                $result = null;
                if (gb_delete_command_dead_letter_with_file($dead_letter_id, $result)) {
                    $message = "Dead-letter command deleted.";
                } else {
                    $why = htmlspecialchars((string)($result['error'] ?? 'unknown error'));
                    $error = "Failed to delete dead-letter command: {$why}";
                }
            }
        }

        if ($action === 'clear_dead_letter_commands') {
            try {
                gb_clear_command_dead_letters();
                $message = "Dead-letter queue table has been cleared.";
            } catch (Throwable $e) {
                $error = "Failed to clear dead-letter queue.";
                error_log("GuardianBridge Error: Failed to clear dead-letter queue: " . $e->getMessage());
            }
        }

        if ($action === 'export_email_quarantine') {
            try {
                $export_data = gb_export_outgoing_emails_quarantine();
                gb_audit_map_log('export_email_quarantine', 'outgoing_email_quarantine', ['count' => count($export_data)]);
                header('Content-Type: application/json');
                header('Content-Disposition: attachment; filename="outgoing_email_quarantine.json"');
                echo json_encode($export_data, JSON_PRETTY_PRINT);
                exit;
            } catch (Throwable $e) {
                $error = "Failed to export email quarantine. Please check server logs.";
                error_log("GuardianBridge Error: Failed to export outgoing email quarantine: " . $e->getMessage());
            }
        }

        if ($action === 'export_audit_log_json' || $action === 'export_audit_log_csv') {
            try {
                $requested_panel = strtolower(trim((string)($_POST['audit_panel'] ?? '')));
                $panel_filter = ($requested_panel === 'map' || $requested_panel === 'mop') ? $requested_panel : '';
                $limit = max(1, min(10000, intval($_POST['audit_limit'] ?? 2000)));
                $export_rows = gb_export_audit_logs($limit, $panel_filter, '');
                $target = ($panel_filter !== '') ? $panel_filter : 'all';

                gb_audit_map_log(
                    'export_audit_log',
                    $target,
                    ['format' => ($action === 'export_audit_log_csv' ? 'csv' : 'json'), 'count' => count($export_rows), 'limit' => $limit]
                );

                if ($action === 'export_audit_log_csv') {
                    header('Content-Type: text/csv');
                    header('Content-Disposition: attachment; filename="guardianbridge_audit_log.csv"');
                    $out = fopen('php://output', 'w');
                    fputcsv($out, ['id', 'created_at_unix', 'created_at_iso', 'actor', 'panel', 'action', 'target', 'details_json']);
                    foreach ($export_rows as $row) {
                        fputcsv($out, [
                            intval($row['id'] ?? 0),
                            intval($row['created_at'] ?? 0),
                            (string)($row['created_at_iso'] ?? ''),
                            (string)($row['actor'] ?? ''),
                            (string)($row['panel'] ?? ''),
                            (string)($row['action'] ?? ''),
                            (string)($row['target'] ?? ''),
                            json_encode($row['details'] ?? [], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                        ]);
                    }
                    fclose($out);
                } else {
                    header('Content-Type: application/json');
                    header('Content-Disposition: attachment; filename="guardianbridge_audit_log.json"');
                    echo json_encode($export_rows, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                }
                exit;
            } catch (Throwable $e) {
                $error = "Failed to export audit log. Please check server logs.";
                error_log("GuardianBridge Error: Failed to export audit log: " . $e->getMessage());
            }
        }

        if ($action === 'db_maintenance') {
            $task = $_POST['maintenance_action'] ?? '';
            try {
                if ($task === 'integrity_check') {
                    $result = gb_db_integrity_check();
                    $message = "SQLite integrity check result: " . $result;
                } elseif ($task === 'wal_checkpoint') {
                    $result = gb_db_wal_checkpoint();
                    $message = "SQLite WAL checkpoint complete (" . $result . ").";
                } elseif ($task === 'audit_prune') {
                    $prune_result = gb_prune_audit_logs();
                    $message = "Audit retention prune complete (age-pruned: "
                        . intval($prune_result['deleted_by_age'] ?? 0)
                        . ", count-pruned: " . intval($prune_result['deleted_by_count'] ?? 0)
                        . ", remaining: " . intval($prune_result['remaining'] ?? 0) . ").";
                } elseif ($task === 'backup_db') {
                    $backup_dir = $base_dir . '/AutoBackUp';
                    if (!is_dir($backup_dir) && !@mkdir($backup_dir, 0775, true)) {
                        $error = "Could not create AutoBackUp directory at " . $backup_dir . ".";
                    } else {
                        $queued_file = '';
                        $command_id = '';
                        $command_data = [
                            'command' => 'maintenance_backup_db',
                            'requested_by_panel' => 'map',
                            'requested_by_actor' => $audit_actor,
                            'requested_at' => gmdate('c'),
                        ];
                        if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                            $message = "Database backup command queued as " . $queued_file . " (ID: " . $command_id . ").";
                        } else {
                            $error = "Failed to queue database backup command.";
                        }
                    }
                } elseif ($task === 'restore_db') {
                    $backup_dir = $base_dir . '/AutoBackUp';
                    if (!is_dir($backup_dir) && !@mkdir($backup_dir, 0775, true)) {
                        $error = "Could not create AutoBackUp directory at " . $backup_dir . ".";
                    } else {
                        $selected_backup_name = trim((string)($_POST['restore_backup_file'] ?? ''));
                        $selected_backup_path = gb_resolve_auto_backup_selection($backup_dir, $selected_backup_name);
                        $uploaded_backup_path = '';

                        if (isset($_FILES['restore_backup_upload']) && is_array($_FILES['restore_backup_upload'])) {
                            $upload_error = intval($_FILES['restore_backup_upload']['error'] ?? UPLOAD_ERR_NO_FILE);
                            if ($upload_error !== UPLOAD_ERR_NO_FILE) {
                                if ($upload_error !== UPLOAD_ERR_OK) {
                                    $error = gb_upload_error_text($upload_error);
                                } else {
                                    $upload_name = basename((string)($_FILES['restore_backup_upload']['name'] ?? 'uploaded.db'));
                                    $upload_ext = strtolower(pathinfo($upload_name, PATHINFO_EXTENSION));
                                    if ($upload_ext !== 'db') {
                                        $error = "Uploaded restore file must be a .db file.";
                                    } else {
                                        $target_name = 'uploaded_restore_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(4)) . '.db';
                                        $target_path = rtrim($backup_dir, "/\\") . '/' . $target_name;
                                        if (!@move_uploaded_file((string)($_FILES['restore_backup_upload']['tmp_name'] ?? ''), $target_path)) {
                                            $error = "Failed to store uploaded restore file on the server.";
                                        } else {
                                            $uploaded_backup_path = $target_path;
                                        }
                                    }
                                }
                            }
                        }

                        $restore_source = $uploaded_backup_path !== '' ? $uploaded_backup_path : $selected_backup_path;
                        if ($restore_source === '') {
                            $restore_source = gb_find_latest_db_backup($backup_dir);
                        }
                        if ($restore_source === '') {
                            $error = "No DB backups found in " . $backup_dir . ". Create an AutoBackUp backup first or upload a local .db file.";
                        }
                    }

                    if ($error === '') {
                        $queued_file = '';
                        $command_id = '';
                        $source_name = basename($restore_source);
                        $cleanup_source = (strpos($source_name, 'uploaded_restore_') === 0);
                        $command_data = [
                            'command' => 'maintenance_restore_db',
                            'source_db_path' => $restore_source,
                            'cleanup_source' => $cleanup_source,
                            'requested_by_panel' => 'map',
                            'requested_by_actor' => $audit_actor,
                            'requested_at' => gmdate('c'),
                        ];
                        if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                            $message = "Database restore command queued from " . $source_name . " as " . $queued_file . " (ID: " . $command_id . ").";
                        } else {
                            $error = "Failed to queue database restore command.";
                        }
                    }
                } elseif ($task === 'vacuum') {
                    $queued_file = '';
                    $command_id = '';
                    $command_data = [
                        'command' => 'maintenance_vacuum_db',
                        'requested_by_panel' => 'map',
                        'requested_by_actor' => $audit_actor,
                        'requested_at' => gmdate('c'),
                    ];
                    if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                        $message = "SQLite VACUUM command queued as " . $queued_file . " (ID: " . $command_id . ").";
                    } else {
                        $error = "Failed to queue SQLite VACUUM command.";
                    }
                } else {
                    $error = "Unknown maintenance action requested.";
                }
            } catch (Throwable $e) {
                $error = "Database maintenance failed. Please check server logs.";
                error_log("GuardianBridge Error: DB maintenance failed: " . $e->getMessage());
            }
        }
