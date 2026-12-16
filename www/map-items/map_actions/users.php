<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if ($action === 'update_user') {
            $node_id = $_POST['node_id'];
            $subscribers = get_subscribers($subscribers_file);
            if (isset($subscribers[$node_id])) {
                $subscribers[$node_id]['name'] = trim(strip_tags($_POST['name']));
                $subscribers[$node_id]['full_name'] = trim(strip_tags($_POST['full_name']));
                $subscribers[$node_id]['role'] = trim(strip_tags($_POST['role']));
                $subscribers[$node_id]['email'] = filter_var(trim($_POST['email']), FILTER_SANITIZE_EMAIL);
                $subscribers[$node_id]['phone_1'] = trim(strip_tags($_POST['phone_1']));
                $subscribers[$node_id]['phone_2'] = trim(strip_tags($_POST['phone_2']));
                $subscribers[$node_id]['notes'] = trim(strip_tags($_POST['notes']));
                $subscribers[$node_id]['ops_notes'] = trim(strip_tags($_POST['ops_notes'] ?? ''));
                $subscribers[$node_id]['poc_info'] = trim(strip_tags($_POST['poc_info']));
                $subscribers[$node_id]['sos_notify'] = trim(strip_tags($_POST['sos_notify']));

                if (!isset($subscribers[$node_id]['address']) || !is_array($subscribers[$node_id]['address'])) {
                    $subscribers[$node_id]['address'] = [];
                }
                $subscribers[$node_id]['address']['street'] = trim(strip_tags($_POST['address_street']));
                $subscribers[$node_id]['address']['city'] = trim(strip_tags($_POST['address_city']));
                $subscribers[$node_id]['address']['state'] = trim(strip_tags($_POST['address_state']));
                $subscribers[$node_id]['address']['zip'] = trim(strip_tags($_POST['address_zip']));
                $address_lat = gb_parse_coord($_POST['address_lat'] ?? '', -90, 90);
                $address_lon = gb_parse_coord($_POST['address_lon'] ?? '', -180, 180);
                $subscribers[$node_id]['address_lat'] = $address_lat !== null ? $address_lat : '';
                $subscribers[$node_id]['address_lon'] = $address_lon !== null ? $address_lon : '';
                $subscribers[$node_id]['use_address_coords'] = isset($_POST['use_address_coords']) && $address_lat !== null && $address_lon !== null;

                if (isset($_POST['tags'])) {
                    $tags_raw = trim(strip_tags($_POST['tags']));
                    $tags_array = array_filter(array_map('trim', explode(',', $tags_raw)));
                    $subscribers[$node_id]['tags'] = array_values(array_unique(array_map('strtoupper', $tags_array)));
                    sort($subscribers[$node_id]['tags']);
                } else {
                    $subscribers[$node_id]['tags'] = [];
                }

                $subscribers[$node_id]['alerts'] = isset($_POST['alerts']);
                $subscribers[$node_id]['weather'] = isset($_POST['weather']);
                $subscribers[$node_id]['scheduled_daily_forecast'] = isset($_POST['scheduled_daily_forecast']);
                $subscribers[$node_id]['email_send'] = isset($_POST['email_send']);
                $subscribers[$node_id]['email_receive'] = isset($_POST['email_receive']);
                $subscribers[$node_id]['emailbroadcast'] = isset($_POST['emailbroadcast']);
                $subscribers[$node_id]['node_tag_send'] = isset($_POST['node_tag_send']);
                $subscribers[$node_id]['blocked'] = isset($_POST['blocked']); 
                $password = $_POST['password'] ?? '';
                $password_confirm = $_POST['password_confirm'] ?? '';
                if ($password !== '' || $password_confirm !== '') {
                    if ($password !== $password_confirm) {
                        $error = 'Passwords do not match.';
                    } else {
                        $subscribers[$node_id]['password_hash'] = password_hash($password, PASSWORD_DEFAULT);
                    }
                }

                if (!$error) {
                    if (save_subscribers($subscribers_file, $subscribers)) {
                        $message = "User '" . $subscribers[$node_id]['name'] . "' updated successfully.";
                    } else {
                        $error = gb_subscriber_save_error("Failed to update user. Please check server logs.");
                    }
                }
            }
        }

        if ($action === 'add_user') {
            $node_id = trim($_POST['new_node_id']);
            if (preg_match('/^![a-f0-9]{8}$/', $node_id)) {
                $subscribers = get_subscribers($subscribers_file);
                if (!isset($subscribers[$node_id])) {
                    $password = $_POST['new_password'] ?? '';
                    $password_confirm = $_POST['new_password_confirm'] ?? '';
                    if ($password === '' || $password_confirm === '') {
                        $error = "Password is required for new users.";
                    } elseif ($password !== $password_confirm) {
                        $error = "Passwords do not match.";
                    } else {
                        $password_hash = password_hash($password, PASSWORD_DEFAULT);
                    }
                    if ($error) {
                        // stop processing
                    } else {
                    $subscribers[$node_id] = [
                        "name" => trim(strip_tags($_POST['new_name'])),
                        "full_name" => "", "role" => "", "email" => "",
                        "address" => ["street" => "", "city" => "", "state" => "", "zip" => ""],
                        "address_lat" => "", "address_lon" => "", "use_address_coords" => false,
                        "phone_1" => "", "phone_2" => "", "notes" => "", "ops_notes" => "",
                        "poc_info" => "", "sos_notify" => "", // <-- ADD THIS LINE
                        "alerts" => true, "weather" => true, "scheduled_daily_forecast" => true,
                        "email_send" => false, "email_receive" => false, "emailbroadcast" => false,
                        "node_tag_send" => false, "blocked" => false, "tags" => [],
                        "password_hash" => $password_hash
                    ];
                    if (save_subscribers($subscribers_file, $subscribers)) {
                        $message = "User '$node_id' added successfully.";
                    } else {
                        $error = gb_subscriber_save_error("Failed to add user. Please check server logs.");
                    }
                    }
                } else {
                    $error = "User '$node_id' already exists.";
                }
            } else {
                $error = "Invalid Node ID format. Must be like '!a1b2c3d4'.";
            }
        }

        if ($action === 'clear_user_password') {
            $node_id = $_POST['node_id'] ?? '';
            $subscribers = get_subscribers($subscribers_file);
            if (isset($subscribers[$node_id])) {
                $subscribers[$node_id]['password_hash'] = '';
                if (save_subscribers($subscribers_file, $subscribers)) {
                    $message = "Password cleared for '$node_id'.";
                } else {
                    $error = gb_subscriber_save_error("Failed to clear user password. Please check server logs.");
                }
            } else {
                $error = "User '$node_id' not found.";
            }
        }

        if ($action === 'delete_user') {
            $node_id = $_POST['node_id'];
            $subscribers = get_subscribers($subscribers_file);
            if (isset($subscribers[$node_id])) {
                unset($subscribers[$node_id]);
                if (save_subscribers($subscribers_file, $subscribers)) {
                    $message = "User '$node_id' deleted successfully.";
                } else {
                    $error = gb_subscriber_save_error("Failed to delete user. Please check server logs.");
                }
            }
        }
