<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if ($action === 'welfare_start' || $action === 'welfare_end') {
            $queued_file = '';
            $command_id = '';
            $command_data = [
                'command' => $action,
                'requested_by_panel' => 'map',
                'requested_by_actor' => $audit_actor,
                'requested_at' => gmdate('c'),
            ];
            if ($action === 'welfare_start') {
                $command_data['message'] = trim(substr((string)($_POST['welfare_message'] ?? ''), 0, 160));
            }
            if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                $message = ($action === 'welfare_start')
                    ? "Welfare check queued. Messages go out over the next few minutes; answers appear in the Welfare tab."
                    : "Welfare check closing. Admins will get the summary by mesh and email.";
            } else {
                $error = "Failed to queue the welfare command.";
            }
        }
