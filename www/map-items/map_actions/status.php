<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if ($action === 'run_weather_fetcher') {
            $queued_file = '';
            $command_id = '';
            $command_data = [
                'command' => 'run_weather_fetcher',
                'requested_by_panel' => 'map',
                'requested_by_actor' => $audit_actor,
                'requested_at' => gmdate('c'),
            ];
            if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                $message = "Weather fetcher command queued as " . $queued_file . " (ID: " . $command_id . ").";
            } else {
                $error = "Failed to queue weather fetcher command.";
            }
        }

        if ($action === 'run_email_processor') {
            $queued_file = '';
            $command_id = '';
            $command_data = [
                'command' => 'run_email_processor',
                'requested_by_panel' => 'map',
                'requested_by_actor' => $audit_actor,
                'requested_at' => gmdate('c'),
            ];
            if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                $message = "Email processor command queued as " . $queued_file . " (ID: " . $command_id . ").";
            } else {
                $error = "Failed to queue email processor command.";
            }
        }

        if ($action === 'noaa_scan') {
            if (@file_put_contents($data_dir . '/noaa_scan_request', gmdate('c')) !== false) {
                $message = "NOAA channel scan requested. It takes about 30 seconds; reload the Radio tab to see the result.";
            } else {
                $error = "Could not request a NOAA scan (data folder not writable).";
            }
        }

        if ($action === 'email_test' || $action === 'request_profiles') {
            $queued_file = '';
            $command_id = '';
            $command_data = [
                'command' => $action,
                'requested_by_panel' => 'map',
                'requested_by_actor' => $audit_actor,
                'requested_at' => gmdate('c'),
            ];
            if ($action === 'request_profiles' && !empty($_POST['node_id'])) {
                $command_data['node_ids'] = [substr(trim((string)$_POST['node_id']), 0, 32)];
            }
            if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                $message = ($action === 'email_test')
                    ? "Test email queued to all admin addresses. The result shows on the Status tab (Emergency Readiness) within a minute or two."
                    : "Request queued. Each person is sent one message listing what is missing (at most once a day per person).";
            } else {
                $error = "Failed to queue the request.";
            }
        }
