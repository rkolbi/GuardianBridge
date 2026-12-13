<?php
if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own

        if ($action === 'run_weather_fetcher') {
            $queued_file = '';
            $command_id = '';
            $command_data = [
                'command' => 'run_weather_fetcher',
                'requested_by_panel' => 'mop',
                'requested_by_actor' => $audit_actor,
                'requested_at' => gmdate('c'),
            ];
            if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                $message = 'Weather fetcher command queued as ' . $queued_file . ' (ID: ' . $command_id . ').';
            } else {
                $error = 'Failed to queue weather fetcher command.';
            }
        }

        if ($action === 'run_email_processor') {
            $queued_file = '';
            $command_id = '';
            $command_data = [
                'command' => 'run_email_processor',
                'requested_by_panel' => 'mop',
                'requested_by_actor' => $audit_actor,
                'requested_at' => gmdate('c'),
            ];
            if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                $message = 'Email processor command queued as ' . $queued_file . ' (ID: ' . $command_id . ').';
            } else {
                $error = 'Failed to queue email processor command.';
            }
        }

        if ($action === 'clear_email_queue') {
            try {
                gb_clear_outgoing_emails();
                $message = 'Outgoing email queue has been cleared.';
            } catch (Throwable $e) {
                $error = 'Failed to clear email queue. Please check server logs.';
                error_log('GuardianBridge Error: Failed to clear outgoing emails: ' . $e->getMessage());
            }
        }

        if ($action === 'clear_email_quarantine') {
            try {
                gb_clear_outgoing_emails_quarantine();
                $message = 'Outgoing email quarantine has been cleared.';
            } catch (Throwable $e) {
                $error = 'Failed to clear email quarantine. Please check server logs.';
                error_log('GuardianBridge Error: Failed to clear outgoing email quarantine: ' . $e->getMessage());
            }
        }

        if ($action === 'requeue_dead_letter_command') {
            if (!$audit_can_view_all) {
                $error = 'Access denied. Admin role required.';
            } else {
                $dead_letter_id = intval($_POST['dead_letter_id'] ?? 0);
                if ($dead_letter_id <= 0) {
                    $error = 'No dead-letter item selected for requeue.';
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
        }

        if ($action === 'delete_dead_letter_command') {
            if (!$audit_can_view_all) {
                $error = 'Access denied. Admin role required.';
            } else {
                $dead_letter_id = intval($_POST['dead_letter_id'] ?? 0);
                if ($dead_letter_id <= 0) {
                    $error = 'No dead-letter item selected for deletion.';
                } else {
                    $result = null;
                    if (gb_delete_command_dead_letter_with_file($dead_letter_id, $result)) {
                        $message = 'Dead-letter command deleted.';
                    } else {
                        $why = htmlspecialchars((string)($result['error'] ?? 'unknown error'));
                        $error = "Failed to delete dead-letter command: {$why}";
                    }
                }
            }
        }

        if ($action === 'clear_dead_letter_commands') {
            if (!$audit_can_view_all) {
                $error = 'Access denied. Admin role required.';
            } else {
                try {
                    gb_clear_command_dead_letters();
                    $message = 'Dead-letter queue table has been cleared.';
                } catch (Throwable $e) {
                    $error = 'Failed to clear dead-letter queue. Please check server logs.';
                    error_log('GuardianBridge Error: Failed to clear dead-letter queue: ' . $e->getMessage());
                }
            }
        }

        if ($action === 'export_email_quarantine') {
            try {
                $export_data = gb_export_outgoing_emails_quarantine();
                gb_audit_mop_log('export_email_quarantine', 'outgoing_email_quarantine', ['count' => count($export_data)]);
                header('Content-Type: application/json');
                header('Content-Disposition: attachment; filename="outgoing_email_quarantine.json"');
                echo json_encode($export_data, JSON_PRETTY_PRINT);
                exit;
            } catch (Throwable $e) {
                $error = 'Failed to export email quarantine. Please check server logs.';
                error_log('GuardianBridge Error: Failed to export outgoing email quarantine: ' . $e->getMessage());
            }
        }

        if ($action === 'export_audit_log_json' || $action === 'export_audit_log_csv') {
            try {
                $requested_panel = strtolower(trim((string)($_POST['audit_panel'] ?? '')));
                $panel_filter = '';
                if ($audit_can_view_all) {
                    $panel_filter = ($requested_panel === 'map' || $requested_panel === 'mop') ? $requested_panel : '';
                } else {
                    $panel_filter = 'mop';
                }
                $actor_filter = $audit_can_view_all ? '' : $audit_actor;
                $limit = max(1, min(10000, intval($_POST['audit_limit'] ?? 2000)));
                $export_rows = gb_export_audit_logs($limit, $panel_filter, $actor_filter);
                $target = $audit_can_view_all ? (($panel_filter !== '') ? $panel_filter : 'all') : 'self';

                gb_audit_mop_log(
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
                $error = 'Failed to export audit log. Please check server logs.';
                error_log('GuardianBridge Error: Failed to export audit log: ' . $e->getMessage());
            }
        }
