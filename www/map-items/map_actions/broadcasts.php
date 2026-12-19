<?php
if (!defined('GB_MAP')) { http_response_code(404); exit; } // part of map.php: not served on its own

        if ($action === 'save_broadcast_job') {
            $jobs = get_dispatcher_jobs($dispatcher_file);
            $job_index = $_POST['job_index'];

            if (isset($jobs[$job_index])) {
                $content = trim(strip_tags($_POST['content']));
                if (isset($_POST['with_bell']) && $_POST['with_bell'] === 'true') {
                    $content = "\x07" . $content;
                }

                $new_job = [
                    'name' => trim(strip_tags($_POST['name'])),
                    'content' => $content,
                    'interval_mins' => max(1, (int)$_POST['interval_mins']),
                    'enabled' => isset($_POST['enabled']) 
                ];

                $job_type = $_POST['job_type'] ?? 'recurring';
                if ($job_type === 'recurring') {
                    $new_job['days'] = $_POST['days'] ?? [];
                    $new_job['start_time'] = trim(strip_tags($_POST['start_time']));
                    $new_job['stop_time'] = trim(strip_tags($_POST['stop_time']));
                } else { // event
                    $new_job['start_datetime'] = trim(strip_tags($_POST['start_datetime']));
                    $new_job['stop_datetime'] = trim(strip_tags($_POST['stop_datetime']));
                }

                if (isset($jobs[$job_index]['last_sent'])) {
                    $new_job['last_sent'] = $jobs[$job_index]['last_sent'];
                }

                $jobs[$job_index] = $new_job;
                
                if (save_dispatcher_jobs($dispatcher_file, $jobs)) {
                    $message = "Broadcast job '" . $new_job['name'] . "' updated successfully.";
                } else {
                    $error = "Failed to save broadcast jobs. Please check server logs.";
                }
            } else {
                $error = "Invalid job index for update.";
            }
        }

        if ($action === 'add_broadcast_job') {
            $jobs = get_dispatcher_jobs($dispatcher_file);
            $new_job_name = trim(strip_tags($_POST['new_broadcast_name']));
            if (!empty($new_job_name)) {
                $name_exists = false;
                foreach ($jobs as $job) {
                    if (isset($job['name']) && strtolower($job['name']) === strtolower($new_job_name)) {
                        $name_exists = true;
                        break;
                    }
                }

                if (!$name_exists) {
                    $jobs[] = [
                        "name" => $new_job_name,
                        "content" => "Default content for {$new_job_name}. Please edit.",
                        "interval_mins" => 60,
                        "days" => ["MON", "TUE", "WED", "THU", "FRI"],
                        "start_time" => "08:00", "stop_time" => "17:00", "last_sent" => null,
                        "enabled" => false
                    ];
                    if (save_dispatcher_jobs($dispatcher_file, $jobs)) {
                        $message = "Broadcast job '" . $new_job_name . "' added. Click 'More...' to edit details.";                    } else {
                        $error = "Failed to add broadcast job. Please check server logs.";
                    }
                } else {
                    $error = "A broadcast job with that name already exists.";
                }
            } else {
                $error = "Broadcast name cannot be empty.";
            }
        }

        if ($action === 'delete_broadcast_job') {
            $jobs = get_dispatcher_jobs($dispatcher_file);
            $job_index = $_POST['job_index'];
            if (isset($jobs[$job_index])) {
                $job_name = $jobs[$job_index]['name'] ?? 'Untitled Job';
                unset($jobs[$job_index]);
                if (save_dispatcher_jobs($dispatcher_file, $jobs)) {
                    $message = "Broadcast job '" . $job_name . "' deleted successfully.";
                } else {
                    $error = "Failed to delete broadcast job. Please check server logs.";
                }
            } else {
                $error = "Invalid job index for deletion.";
            }
        }
