<?php
if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own

if (isset($_POST['ajax']) && $_POST['ajax'] === 'true') {
    header('Content-Type: application/json');
    $response = ['success' => false, 'message' => 'Invalid action.'];

    if (!isset($_SESSION['mop_loggedin']) || $_SESSION['mop_loggedin'] !== true) {
        $response['message'] = 'Not authenticated.';
        echo json_encode($response);
        exit;
    }

    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $response['message'] = 'Invalid security token.';
        echo json_encode($response);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $action = $_POST['action'] ?? '';
        if ($action === 'send_dm') {
            $destination_id = trim($_POST['destination_id'] ?? '');
            $text_to_send = trim($_POST['message'] ?? '');
            if ($destination_id === '' || $text_to_send === '') {
                $response['message'] = 'Destination and message are required.';
            } else {
                $recipient_name = $destination_id;
                $subscribers = gb_load_subscribers();
                if (isset($subscribers[$destination_id]['name']) && $subscribers[$destination_id]['name']) {
                    $recipient_name = $subscribers[$destination_id]['name'];
                }
                $command_data = [
                    'command' => 'dm',
                    'destinationId' => $destination_id,
                    'text' => $text_to_send,
                    'recipient' => $recipient_name
                ];
                $queued_file = '';
                $command_id = '';
                if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                    $response['success'] = true;
                    $response['message'] = 'Message queued.';
                    gb_audit_mop_log(
                        'send_dm_ajax',
                        $destination_id,
                        ['recipient' => $recipient_name, 'text_len' => strlen($text_to_send)]
                    );
                } else {
                    $response['message'] = 'Failed to queue message.';
                }
            }
        } elseif ($action === 'send_broadcast') {
            $text_to_send = $_POST['broadcast_text'] ?? '';
            $forced_target_group = strtoupper(trim((string)($_POST['target_group'] ?? '')));
            $command_data = [];
            $error_message = '';

            if (empty(trim($text_to_send))) {
                $error_message = 'Message text cannot be empty.';
            } elseif ($forced_target_group !== '') {
                $message_body = trim((string)$text_to_send);
                if (preg_match('/^@([^\s]+)\s*(.*)$/s', $message_body, $forced_match)) {
                    $forced_mention = strtoupper(trim((string)($forced_match[1] ?? '')));
                    if ($forced_mention === $forced_target_group) {
                        $message_body = (string)($forced_match[2] ?? '');
                    }
                }
                if (trim($message_body) === '') {
                    $error_message = 'Direct message has no text. Format: @user/@tag/@all message';
                } else {
                    $command_data = ['command' => 'tagsend', 'tags' => $forced_target_group, 'text' => $message_body];
                }
            } else {
                if (strpos($text_to_send, '@') === 0) {
                    $parts = explode(' ', $text_to_send, 2);
                    $target_str = ltrim($parts[0], '@');
                    $message_body = $parts[1] ?? '';
                    if (empty(trim($message_body))) {
                        $error_message = 'Direct message has no text. Format: @user/@tag/@all message';
                    } elseif (strcasecmp($target_str, 'all') === 0) {
                        $command_data = ['command' => 'broadcast_subscribers', 'text' => $message_body];
                    } else {
                        $subscribers = get_subscribers('');
                        $destination_id = null;
                        $target_tag = strtoupper($target_str);
                        $tag_found = false;
                        if (preg_match('/^![a-f0-9]{8}$/i', $target_str)) {
                            $destination_id = $target_str;
                        } else {
                            foreach ($subscribers as $node_id => $user_data) {
                                if (isset($user_data['name']) && strcasecmp((string)$user_data['name'], $target_str) === 0) {
                                    $destination_id = $node_id;
                                    break;
                                }
                                $tags = $user_data['tags'] ?? [];
                                if (!$tag_found && is_array($tags)) {
                                    foreach ($tags as $tag) {
                                        if (strtoupper((string)$tag) === $target_tag) {
                                            $tag_found = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if ($destination_id) {
                            $command_data = ['command' => 'dm', 'destinationId' => $destination_id, 'text' => $message_body, 'recipient' => $target_str];
                        } else {
                            if (!$tag_found && gb_temp_group_exists($target_tag)) {
                                $tag_found = true;
                            }
                            if ($tag_found) {
                                $command_data = ['command' => 'tagsend', 'tags' => $target_tag, 'text' => $message_body];
                            } else {
                                $error_message = "User, tag, or node ID '{$target_str}' not found.";
                            }
                        }
                    }
                } else {
                    $command_data = ['command' => 'broadcast', 'text' => $text_to_send];
                }
            }

            if (!empty($command_data)) {
                $queued_file = '';
                $command_id = '';
                if (gb_queue_dispatcher_command($command_data, $queued_file, $command_id)) {
                    $response['success'] = true;
                    $response['message'] = 'Message sent successfully.';
                    gb_audit_mop_log(
                        'send_broadcast_ajax',
                        $command_data['command'] ?? '',
                        [
                            'command' => $command_data['command'] ?? '',
                            'destinationId' => $command_data['destinationId'] ?? '',
                            'recipient' => $command_data['recipient'] ?? '',
                            'tags' => $command_data['tags'] ?? '',
                            'text_len' => strlen((string)($command_data['text'] ?? '')),
                        ]
                    );
                } else {
                    $response['message'] = 'Failed to queue command. Check server logs.';
                    error_log('GuardianBridge Error: Failed to queue command in DB from mop send_broadcast.');
                }
            } elseif (!empty($error_message)) {
                $response['message'] = $error_message;
            }
        } elseif ($action === 'get_user') {
            $node_id = trim((string)($_POST['node_id'] ?? ''));
            if ($node_id === '') {
                $response['message'] = 'Node ID is required.';
            } else {
                $subscribers = get_subscribers('');
                if (!isset($subscribers[$node_id])) {
                    $response['success'] = true;
                    $response['exists'] = false;
                    $response['user'] = null;
                    $response['message'] = 'User not found.';
                } else {
                    $user = $subscribers[$node_id];
                    if (is_array($user) && isset($user['password_hash'])) {
                        unset($user['password_hash']);
                    }
                    $response['success'] = true;
                    $response['exists'] = true;
                    $response['user'] = array_merge(['node_id' => $node_id], is_array($user) ? $user : []);
                    $response['message'] = 'User loaded.';
                }
            }
        } elseif ($action === 'update_ops_notes') {
            $node_id = trim((string)($_POST['node_id'] ?? ''));
            $ops_notes = trim(strip_tags((string)($_POST['ops_notes'] ?? '')));
            if ($node_id === '') {
                $response['message'] = 'Node ID is required.';
            } else {
                $subscribers = get_subscribers('');
                if (!isset($subscribers[$node_id])) {
                    $response['message'] = 'User not found.';
                } else {
                    $subscribers[$node_id]['ops_notes'] = $ops_notes;
                    if (save_subscribers('', $subscribers)) {
                        $response['success'] = true;
                        $response['message'] = 'Ops Notes saved.';
                        $response['ops_notes'] = $ops_notes;
                        gb_audit_mop_log(
                            'update_ops_notes_ajax',
                            $node_id,
                            ['ops_notes_len' => strlen($ops_notes)]
                        );
                    } else {
                        $response['message'] = gb_subscriber_save_error('Failed to save Ops Notes.');
                    }
                }
            }
        }
    }

    echo json_encode($response);
    exit;
}
