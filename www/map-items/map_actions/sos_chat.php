<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if ($action === 'clear_chat_history') {
            try {
                gb_clear_chat_log();
                $message = "Message history has been cleared successfully.";
            } catch (Throwable $e) {
                $error = "Failed to clear chat history. Please check server logs.";
                error_log("GuardianBridge Error: Failed to clear chat log: " . $e->getMessage());
            }
        }

        if ($action === 'clear_sos_log') {
            try {
                $gb_sos_kept = gb_count_rows('sos_active');
                gb_clear_closed_sos_logs();
                $message = "Closed SOS records have been cleared (a backup copy was saved first)."
                    . ($gb_sos_kept ? " {$gb_sos_kept} active SOS kept: clear them with Stand Down when resolved." : '');
            } catch (Throwable $e) {
                $error = "Failed to clear SOS log. Please check server logs.";
                error_log("GuardianBridge Error: Failed to clear SOS log: " . $e->getMessage());
            }
        }
        
        if ($action === 'update_sos_instructions') {
            $instructions_content = $_POST['sos_instructions_content'] ?? '';
                if (gb_atomic_write($sos_email_instructions_file, $instructions_content)) {
                    $message = "SOS email instructions updated successfully.";
                } else {
                    $error = "Failed to update SOS instructions file. Please check file permissions on the /opt/GuardianBridge/data/ 
directory.";
                    error_log("GuardianBridge Error: Failed to write to " . $sos_email_instructions_file);
                }
        }

        if ($action === 'admin_clear_sos') {
            $node_id_to_clear = $_POST['node_id'] ?? null;
            $incident_id = filter_var($_POST['incident_id'] ?? null, FILTER_VALIDATE_INT);
            if ($node_id_to_clear && $incident_id > 0) {
                $command_data = [
                    'command' => 'admin_clear_sos',
                    'incident_id' => $incident_id,
                    'requested_by_actor' => $audit_actor,
                    'node_id' => $node_id_to_clear
                ];
                $queued_file = '';
                $command_id = '';
                if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                    $message = "Admin command to clear SOS for node " . $node_id_to_clear . " has been queued.";
                } else {
                    $error = 'Failed to queue admin clear command. Please check server logs.';
                    error_log('GuardianBridge Error: Failed to queue admin_clear_sos in DB from map.');
                }
            } else {
                $error = "No active SOS node ID was provided for the admin clear command.";
            }
        }
