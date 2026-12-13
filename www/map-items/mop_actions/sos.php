<?php
if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own

        if ($action === 'admin_clear_sos') {
            $node_id_to_clear = $_POST['node_id'] ?? null;
            if ($node_id_to_clear) {
                $command_data = [
                    'command' => 'admin_clear_sos',
                    'node_id' => $node_id_to_clear
                ];
                $queued_file = '';
                $command_id = '';
                if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                    $message = "Admin command to clear SOS for node " . $node_id_to_clear . " has been queued.";
                } else {
                    $error = 'Failed to queue admin clear command. Please check server logs.';
                    error_log('GuardianBridge Error: Failed to queue admin_clear_sos in DB from mop.');
                }
            } else {
                $error = 'No active SOS node ID was provided for the admin clear command.';
            }
        }
