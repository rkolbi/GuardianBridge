<?php
define('GB_MOP', true);  // lets map-items/mop_panels, mop_actions, mop_style.php and mop_script.php run (only from here)
/**
 * GuardianBridge - A Meshtastic Gateway for Community Resilience
 * Copyright (C) 2025 Robert Kolbasowski
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

// GuardianBridge - Mesh Operator Panel (MOP)
// Key differences vs map.php: operator-focused UI, compact overlay layout, MOP-styled admin tools.

// --- CONFIGURATION ---
$revision = 'v1.6.0 "Vigil"';
require_once __DIR__ . '/db.php';
$base_dir = '/opt/GuardianBridge';
$env_file = $base_dir . '/.env';
$gb_page_perf_start = microtime(true);
register_shutdown_function(function () use ($gb_page_perf_start) {
    $elapsed_ms = (microtime(true) - $gb_page_perf_start) * 1000;
    if ($elapsed_ms >= 1500) {
        $is_ajax = (isset($_POST['ajax']) && $_POST['ajax'] === 'true') ? ':ajax' : '';
        error_log(sprintf('GuardianBridge Perf: mop.php%s %.1fms', $is_ajax, $elapsed_ms));
    }
});

// --- AUTHENTICATION CONFIG (operator selection) ---
function mop_load_operator_directory() {
    try {
        $pdo = gb_db();
        $stmt = $pdo->query("SELECT node_id, json_extract(data_json, '$.name') AS name, json_extract(data_json, '$.password_hash') AS password_hash, json_extract(data_json, '$.role') AS role, json_extract(data_json, '$.tags') AS tags_json FROM subscribers");
        $directory = [];
        while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
            $node_id = trim((string)($row['node_id'] ?? ''));
            if ($node_id === '') {
                continue;
            }
            $tags = [];
            $tags_json = $row['tags_json'] ?? null;
            if (is_string($tags_json) && $tags_json !== '') {
                $decoded_tags = json_decode($tags_json, true);
                if (is_array($decoded_tags)) {
                    $tags = $decoded_tags;
                }
            } elseif (is_array($tags_json)) {
                $tags = $tags_json;
            }
            $directory[$node_id] = [
                'name' => (string)($row['name'] ?? ''),
                'password_hash' => (string)($row['password_hash'] ?? ''),
                'role' => (string)($row['role'] ?? ''),
                'tags' => $tags,
            ];
        }
        return $directory;
    } catch (Throwable $e) {
        $fallback = gb_load_subscribers();
        $directory = [];
        foreach ($fallback as $node_id => $user) {
            if (!is_array($user)) {
                continue;
            }
            $directory[$node_id] = [
                'name' => (string)($user['name'] ?? ''),
                'password_hash' => (string)($user['password_hash'] ?? ''),
                'role' => (string)($user['role'] ?? ''),
                'tags' => is_array($user['tags'] ?? null) ? $user['tags'] : [],
            ];
        }
        return $directory;
    }
}

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
$cookie_params = session_get_cookie_params();
$secure_cookie = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => $cookie_params['path'],
    'domain' => $cookie_params['domain'],
    'secure' => $secure_cookie,
    'httponly' => true,
    'samesite' => 'Strict',
]);
require_once __DIR__ . '/gb_session.php';
require_once __DIR__ . '/gb_login_guard.php';  // sign-in lockout, shared with the other panel
require_once __DIR__ . '/map-items/gb_live.php';  // live cards: panels update without reloading
gb_session_start();

// --- CSRF TOKEN GENERATION ---
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrf_token = $_SESSION['csrf_token'];

// --- LOGOUT LOGIC ---
if (isset($_GET['logout'])) {
    session_unset();
    session_destroy();
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
    exit;
}

$operator_directory = [];
$available_users = [];
$needs_operator_directory = (
    !isset($_SESSION['mop_loggedin']) ||
    $_SESSION['mop_loggedin'] !== true ||
    ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login')
);
if ($needs_operator_directory) {
    $operator_directory = mop_load_operator_directory();
    $available_users = array_filter($operator_directory, function ($user) {
        $hash = $user['password_hash'] ?? '';
        return is_string($hash) && $hash !== '';
    });
    ksort($available_users);
}

// --- LOGIN LOGIC ---
$login_error = '';
$now_ts = time();
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login') {
    $selected_user = trim($_POST['operator_user'] ?? '');
    $password = $_POST['password'] ?? '';
    $principal = ($selected_user !== '') ? $selected_user : '__EMPTY__';
    $client_ip = gb_login_client_ip();

    $lockout_message = gb_login_lockout_message('mop', $principal, $client_ip, $now_ts);
    if ($lockout_message !== '') {
        $login_error = $lockout_message;
    } else {
        if ($selected_user === '') {
            $login_error = 'Please select an operator.';
        } elseif (!isset($available_users[$selected_user])) {
            $login_error = 'Selected operator is not available.';
        } elseif ($password === '') {
            $login_error = 'Password is required.';
        } else {
            $password_hash = $available_users[$selected_user]['password_hash'] ?? '';
            if ($password_hash === '') {
                $login_error = 'Password not set for this operator. Set it in map.php.';
            } elseif (!password_verify($password, $password_hash)) {
                $login_error = 'Invalid password.';
            } else {
                $_SESSION['mop_loggedin'] = true;
                $_SESSION['operator_user'] = $selected_user;
                $_SESSION['operator_name'] = $available_users[$selected_user]['name'] ?? $selected_user;
                $_SESSION['mop_auth_hash'] = $password_hash;
                gb_login_succeeded('mop', $principal, $client_ip);
                session_regenerate_id(true);
                header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
                exit;
            }
        }
        if ($login_error !== '') {
            gb_login_failed('mop', $principal, $client_ip, $now_ts);
        }
    }
}

// --- AUTHENTICATION GATE ---
$gb_live_tab = gb_live_requested();  // a panel asking for its current cards (gb_live.js)
if (!isset($_SESSION['mop_loggedin']) || $_SESSION['mop_loggedin'] !== true) {
    if ($gb_live_tab !== '') {
        gb_live_refuse_logged_out();  // a live request gets 403, never the sign-in page
    }
?>
<!DOCTYPE html>
<html lang="en" class="bg-[#131314]">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - Mesh Operator Panel</title>
    <link rel="icon" type="image/x-icon" href="/map-items/map-logo.ico">
    <link href="/map-items/inter-font.css" rel="stylesheet">
    <style>
        body { font-family: 'Inter', sans-serif; background-color: #131314; }
        select, input[type="password"] {
            background-color: #1E1F20; border: 1px solid #3C4043; color: #E3E3E3;
            padding: 0.6rem 0.85rem; border-radius: 0.5rem; width: 100%; transition: all 0.2s;
        }
        select:focus, input[type="password"]:focus {
            outline: none; border-color: #89B3F8; box-shadow: 0 0 0 2px rgba(137, 179, 248, 0.3);
        }
        select:disabled { opacity: 0.6; cursor: not-allowed; }
        .btn-primary { background-color: #89B3F8; color: #131314; }
        .btn-primary:hover { background-color: #A58AFB; }
    </style>
    <link rel="stylesheet" href="/map-items/map.css?v=<?= intval(@filemtime(__DIR__ . '/map-items/map.css')) ?>"><!-- after the page styles, where the Tailwind runtime it replaces put its rules; built by scripts/build_map_css.mjs -->
</head>
<body class="text-slate-300">
    <div class="min-h-screen flex items-center justify-center">
        <div class="max-w-md w-full p-8">
            <header class="mb-8 text-center">
                <img src="/map-items/map-logo.png" alt="Gateway Logo" class="h-28 w-24 mx-auto mb-4">
                <h1 class="text-4xl font-bold bg-gradient-to-r from-blue-400 via-purple-400 to-red-400 bg-clip-text text-transparent">
                    Mesh Operator Panel
                </h1>
                <p class="text-slate-400 mt-1">Operator Login</p>
            </header>

            <?php if ($login_error): ?>
                <div class="bg-red-500/10 border border-red-500/20 text-red-300 px-4 py-3 rounded-lg relative mb-6 text-center" role="alert">
                    <?= htmlspecialchars($login_error) ?>
                </div>
            <?php endif; ?>

            <?php $has_users = !empty($available_users); ?>
            <?php if (!$has_users): ?>
                <div class="bg-yellow-500/10 border border-yellow-500/20 text-yellow-300 px-4 py-3 rounded-lg relative mb-6 text-center">
                    No operators are available yet. Add a user in the Users panel or subscribers list.
                </div>
            <?php endif; ?>

            <form method="POST" class="space-y-6">
                <input type="hidden" name="action" value="login">
                <div>
                    <label for="operator_user" class="block text-sm font-medium text-slate-400 mb-2">Operator</label>
                    <select id="operator_user" name="operator_user" required <?= $has_users ? '' : 'disabled' ?>>
                        <option value="">Select an operator</option>
                        <?php foreach ($available_users as $node_id => $user): ?>
                            <?php
                                $label = trim($user['name'] ?? '');
                                $display = $label !== '' ? ($label . ' (' . $node_id . ')') : $node_id;
                            ?>
                            <option value="<?= htmlspecialchars($node_id) ?>"><?= htmlspecialchars($display) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div>
                    <label for="password" class="block text-sm font-medium text-slate-400 mb-2">Password</label>
                    <input type="password" id="password" name="password" required <?= $has_users ? '' : 'disabled' ?>>
                </div>
                <div>
                    <button type="submit" class="w-full py-2.5 px-4 rounded-lg font-semibold btn-primary" <?= $has_users ? '' : 'disabled' ?>>Enter Panel</button>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
<?php
    exit;
}

$audit_actor = trim((string)($_SESSION['operator_user'] ?? $_SESSION['operator_name'] ?? 'operator'));
$operator_user_id = trim((string)($_SESSION['operator_user'] ?? ''));
$operator_profile = (isset($operator_directory[$operator_user_id]) && is_array($operator_directory[$operator_user_id]))
    ? $operator_directory[$operator_user_id]
    : [];
$operator_tags = $operator_profile['tags'] ?? [];
$operator_tags_upper = [];
if (is_array($operator_tags)) {
    foreach ($operator_tags as $tag) {
        if (is_string($tag) && $tag !== '') {
            $operator_tags_upper[] = strtoupper(trim($tag));
        }
    }
}
$operator_role_upper = strtoupper(trim((string)($operator_profile['role'] ?? '')));
$audit_can_view_all = in_array('ADMIN', $operator_tags_upper, true) || in_array($operator_role_upper, ['ADMIN', 'ADMINISTRATOR'], true);
$audit_scope_panel = $audit_can_view_all ? '' : 'mop';
$audit_scope_actor = $audit_can_view_all ? '' : $audit_actor;
$audit_scope_label = $audit_can_view_all ? 'All operators/admins' : 'Your operator activity only';

// --- HELPER FUNCTIONS (minimal subset from map.php) ---
function get_env_settings($file_path, $whitelist) {
    $env_values = [];
    if (is_readable($file_path)) {
        $lines = file($file_path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($lines as $line) {
            if (strpos(trim($line), '#') === 0) continue;
            if (strpos($line, '=') === false) continue;
            list($key, $value) = explode('=', $line, 2);
            $key = trim($key);
            if (in_array($key, $whitelist, true)) {
                $env_values[$key] = trim($value);
            }
        }
    }
    foreach ($whitelist as $key) {
        if (!array_key_exists($key, $env_values)) {
            $env_values[$key] = '';
        }
    }
    return $env_values;
}

function write_json_atomic($file_path, $data) {
    $dir = dirname($file_path);
    if (!is_dir($dir)) {
        return false;
    }

    $temp_path = $file_path . '.' . uniqid('tmp', true);
    $bytes = file_put_contents($temp_path, json_encode($data));
    if ($bytes === false) {
        @unlink($temp_path);
        return false;
    }

    if (!rename($temp_path, $file_path)) {
        @unlink($temp_path);
        return false;
    }

    return true;
}

function gb_queue_dispatcher_command(array $command_data, &$queued_filename = '', &$command_id = '') {
    $queue_result = null;
    if (!gb_enqueue_command_job($command_data, 'mop.php:webui', '', 5, $queue_result)) {
        return false;
    }
    $command_id = (string)($queue_result['command_id'] ?? '');
    $job_id = intval($queue_result['job_id'] ?? 0);
    $queued_filename = $job_id > 0 ? ('db_job_' . $job_id) : 'db_job';
    return true;
}

function gb_parse_coord($value, $min, $max) {
    $value = trim((string)$value);
    if ($value === '') {
        return null;
    }
    if (!is_numeric($value)) {
        return null;
    }
    $num = floatval($value);
    if ($num < $min || $num > $max) {
        return null;
    }
    return $num;
}

function get_subscribers($file_path) {
    return gb_load_subscribers();
}

function save_subscribers($file_path, $data) {
    ksort($data);
    return gb_replace_subscribers($data);
}

function get_dispatcher_jobs($file_path) {
    return gb_load_dispatcher_jobs();
}

function save_dispatcher_jobs($file_path, $jobs) {
    if (!is_array($jobs)) {
        $jobs = [];
    }
    gb_replace_dispatcher_jobs(array_values($jobs));
    return true;
}

function gb_audit_mop_log($action, $target = '', $details = []) {
    global $audit_actor;
    try {
        gb_log_audit($audit_actor, 'mop', $action, $target, $details);
    } catch (Throwable $e) {
        error_log('GuardianBridge Warning: failed to write mop audit log: ' . $e->getMessage());
    }
}

// --- FORM PROCESSING ---
$message = '';
$error = '';

// --- OPERATOR-SCOPE ACTIONS (DM only) ---
require __DIR__ . '/map-items/mop_actions/ajax.php';

// --- SETTINGS FOR UI ---
$settings = get_env_settings($env_file, [
    'LATITUDE',
    'LONGITUDE',
    'POLLING_INTERVAL_MS',
    'CHAT_POLLING_INTERVAL_MS',
    'STALE_NODE_MINUTES'
]);
$gateway_lat = $settings['LATITUDE'] !== '' ? floatval($settings['LATITUDE']) : 30.0000;
$gateway_lon = $settings['LONGITUDE'] !== '' ? floatval($settings['LONGITUDE']) : -90.0000;
$polling_interval = max(1000, intval($settings['POLLING_INTERVAL_MS'] ?? 5000));
$chat_polling_interval = max(500, intval($settings['CHAT_POLLING_INTERVAL_MS'] ?? 1000));
$stale_node_minutes = intval($settings['STALE_NODE_MINUTES'] ?? 120);
$days_of_week = ['MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN'];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['ajax'])) {
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $error = 'Invalid security token. Please refresh and try again.';
    } else {
        $action = $_POST['action'] ?? '';
        // Destructive actions: save a backup copy first; if that fails, delete nothing.
        $gb_destructive = [
            'clear_chat_history' => ['chat', 'chat history'],
            'clear_sos_log' => ['sos_closed', 'SOS log'],
            'clear_email_queue' => ['email_queue', 'email queue'],
            'clear_email_quarantine' => ['email_quarantine', 'email quarantine'],
            'clear_dead_letter_commands' => ['dead_letters', 'dead-letter list'],
            'delete_user' => ['subscribers', 'user'],
        ];
        $gb_audit_extra = [];
        if (isset($gb_destructive[$action])) {
            [$gb_count_key, $gb_label] = $gb_destructive[$action];
            $gb_backup_path = gb_backup_before_change($action);
            if ($gb_backup_path === null) {
                $error = "Could not save a backup copy of the database first, so nothing was deleted from the {$gb_label}. Check free disk space and the AutoBackUp folder.";
                $action = '';
            } else {
                $gb_audit_extra = ['backup' => basename($gb_backup_path), 'rows_before' => gb_count_rows($gb_count_key)];
            }
        }
        require __DIR__ . '/map-items/mop_actions/sos.php';

        require __DIR__ . '/map-items/mop_actions/users.php';

        require __DIR__ . '/map-items/mop_actions/broadcasts.php';

        require __DIR__ . '/map-items/mop_actions/actions.php';

        if (empty($error) && $action !== '') {
            $target = '';
            $details = [];
            if ($action === 'update_user' || $action === 'delete_user') {
                $target = (string)($_POST['node_id'] ?? '');
            } elseif ($action === 'add_user') {
                $target = (string)($_POST['new_node_id'] ?? '');
            } elseif ($action === 'admin_clear_sos') {
                $target = (string)($_POST['node_id'] ?? '');
            } elseif ($action === 'save_broadcast_job' || $action === 'delete_broadcast_job') {
                $target = (string)($_POST['job_index'] ?? '');
            } elseif ($action === 'add_broadcast_job') {
                $target = (string)($_POST['new_broadcast_name'] ?? '');
            } elseif ($action === 'requeue_dead_letter_command' || $action === 'delete_dead_letter_command') {
                $target = (string)($_POST['dead_letter_id'] ?? '');
            } elseif ($action === 'clear_dead_letter_commands') {
                $target = 'all';
            }
            if (!empty($gb_audit_extra)) {
                $details = array_merge($details, $gb_audit_extra);
            }
            gb_audit_mop_log($action, $target, $details);
        }
    }
}

// Post/Redirect/Get: after a form action, show the result on a fresh page load, so refreshing the
// page never repeats the action (a stand-down, a delete, a re-queue). The panel the action came
// from opens again with the result in it. (Downloads and background requests exit earlier.)
$gb_stock_on = gb_stock_enabled();  // Community Stock turned off: no Stock button, panel or summary
define('GB_MOP_PANELS', array_values(array_diff(['modal-chat', 'modal-actions', 'modal-broadcasts', 'modal-users', 'modal-stock'], $gb_stock_on ? [] : ['modal-stock'])));
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['ajax'])) {
    $gb_return_panel = (string)($_POST['return_panel'] ?? '');
    $_SESSION['gb_mop_flash'] = [
        'message' => (string)$message,
        'error' => (string)$error,
        'panel' => in_array($gb_return_panel, GB_MOP_PANELS, true) ? $gb_return_panel : '',
    ];
    header('Location: ' . (strtok((string)($_SERVER['REQUEST_URI'] ?? 'mop.php'), '?') ?: 'mop.php'), true, 303);
    exit;
}
$gb_reopen_panel = '';
if ($gb_live_tab === '' && !empty($_SESSION['gb_mop_flash']) && is_array($_SESSION['gb_mop_flash'])) {
    // A live request must not take the result message meant for the next full page.
    $message = (string)($_SESSION['gb_mop_flash']['message'] ?? '');
    $error = (string)($_SESSION['gb_mop_flash']['error'] ?? '');
    $gb_reopen_panel = (string)($_SESSION['gb_mop_flash']['panel'] ?? '');
    unset($_SESSION['gb_mop_flash']);
}
// Results of actions outside the Actions, Broadcasts and Users panels (e.g. STAND DOWN on an SOS
// card) show as a notice at the top of the page, since those panels hold the result boxes.
$gb_flash_notice = ($message !== '' || $error !== '')
    && !in_array($gb_reopen_panel, ['modal-actions', 'modal-broadcasts', 'modal-users'], true);

$queue_preview_limit = 25;
$dead_letter_preview_limit = 25;
$audit_preview_limit = 30;
$dispatcher_jobs = [];
$subscribers = [];
$node_statuses = [];
$gb_cnt = [];
foreach (['chat', 'sos_closed', 'sos_active', 'email_queue', 'email_quarantine', 'dead_letters'] as $gb_k) { $gb_cnt[$gb_k] = gb_count_rows($gb_k); }
$outgoing_emails = gb_load_outgoing_emails($queue_preview_limit);
$outgoing_quarantine = gb_load_outgoing_emails_quarantine($queue_preview_limit);
$failed_dms = gb_load_failed_dm_queue($queue_preview_limit);
$command_dead_letters = gb_load_command_dead_letters($dead_letter_preview_limit);
$outgoing_email_count = count($outgoing_emails);
$outgoing_quarantine_count = count($outgoing_quarantine);
$failed_dm_count = count($failed_dms);
$command_dead_letter_count = count($command_dead_letters);
$recent_audit_entries = gb_load_audit_logs($audit_preview_limit, $audit_scope_panel, $audit_scope_actor);

// --- LIVE CARDS: one panel's current HTML for gb_live.js (read-only, no page around it) ---
if ($gb_live_tab !== '') {
    session_write_close();  // do not hold the session lock while rendering
    if ($gb_live_tab !== 'actions') {
        http_response_code(404);
        exit;
    }
    ob_start();
    require __DIR__ . '/map-items/mop_panels/actions.php';
    gb_live_send(ob_get_clean());
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Mesh Operator Panel</title>
    <link rel="icon" type="image/x-icon" href="/map-items/map-logo.ico">
    <link href="/map-items/inter-font.css" rel="stylesheet">
    <link rel="stylesheet" href="/map-items/leaflet.css">
    <script src="/map-items/leaflet.js"></script>
    <script defer src="/map-items/noaa_audio.js?v=<?= @filemtime(__DIR__ . '/map-items/noaa_audio.js') ?: 1 ?>"></script>
    <script defer src="/map-items/wx_alert_popup.js?v=<?= @filemtime(__DIR__ . '/map-items/wx_alert_popup.js') ?: 1 ?>"></script>
    <?php if ($gb_stock_on): ?><script src="/map-items/stock_view.js?v=<?= @filemtime(__DIR__ . '/map-items/stock_view.js') ?: 1 ?>"></script><?php endif; ?>
    <script src="/map-items/gb_live.js?v=<?= @filemtime(__DIR__ . '/map-items/gb_live.js') ?: 1 ?>"></script>
<?php require __DIR__ . '/map-items/mop_style.php'; ?>
</head>
<body>
    <?php if ($gb_flash_notice): ?>
    <div id="mop-flash" role="status" class="mop-flash<?= $error !== '' ? ' mop-flash-error' : '' ?>">
        <div><?= htmlspecialchars($error !== '' ? $error : $message) ?></div>
        <button type="button" aria-label="Close" onclick="this.parentElement.remove()">&times;</button>
    </div>
    <?php endif; ?>
    <div id="sos-banner" style="display: none;" class="fixed top-0 left-0 w-full text-white p-3 z-[1100] flex justify-between items-center">
        <div class="sos-banner-content">
            <div id="sos-banner-title" class="sos-banner-title"></div>
            <div id="sos-banner-details" class="sos-banner-details"></div>
            <span id="sos-banner-text" style="display: none;"></span>
        </div>
        <div class="sos-banner-actions">
            <button type="button" id="sos-banner-open-btn" class="sos-banner-btn">Actions</button>
            <button type="button" id="sos-banner-mute-btn" class="sos-banner-btn">Mute 5m</button>
            <button type="button" id="sos-banner-sound-btn" class="sos-banner-btn">Sound On</button>
            <button type="button" id="sos-banner-ack-btn" class="sos-banner-btn">Acknowledge</button>
        </div>
    </div>
    <div id="gb-ops-banners" class="gb-ops-banners" aria-live="assertive">
        <div id="gb-banner-stale" class="gb-banner gb-banner-red" hidden></div>
        <div id="gb-banner-sound" class="gb-banner gb-banner-amber" hidden></div>
    </div>
    <div id="map"></div>

    <div id="left-panel" class="panel">
        <div class="mop-brand"><img src="/map-items/map-logo.png" alt="" width="28" height="28"><div><div class="mop-brand-title">GuardianBridge</div><div class="mop-brand-sub">Operator Panel</div></div></div>
        <div class="panel-controls">
            <button class="panel-btn" data-admin-tab="chat">Chat</button>
            <button class="panel-btn" data-admin-tab="actions">Actions</button>
            <button class="panel-btn" data-admin-tab="broadcasts">Broadcasts</button>
            <button class="panel-btn" data-admin-tab="users">Users</button>
            <?php if ($gb_stock_on): ?><button class="panel-btn" data-admin-tab="stock">Stock</button><?php endif; ?>
        </div>
        <div class="operator-bar">
            <span>Operator: <span class="operator-name"><?= htmlspecialchars($_SESSION['operator_name'] ?? 'Unknown') ?></span></span>
            <span class="operator-actions">
                <button type="button" class="logout-btn gb-radio-btn" data-gb-radio aria-pressed="false"><span aria-hidden="true">&#128251;</span> <span class="gb-radio-label">Weather radio</span></button>
                <a href="?logout=true" class="logout-btn">Log Off</a>
            </span>
        </div>
        <div class="panel-body">
            <div class="panel-title">
                <span id="node-list-title">Live Nodes</span>
                <div class="panel-title-right">
                    <button type="button" id="node-scope-toggle" class="node-scope-toggle">Show All</button>
                    <span id="node-count">0</span>
                </div>
            </div>
            <div id="node-list" class="node-list">
                <div class="placeholder">Loading nodes...</div>
            </div>
        </div>
    </div>

    <div id="status-panel" class="panel">
        <div class="status-section">
            <h3>System Health</h3>
            <div id="system-health-body" class="status-muted">Loading health...</div>
        </div>
        <div class="status-section">
            <h3>Readiness</h3>
            <div id="gb-readiness-body" class="status-muted">Loading...</div>
            <div class="gb-device">
                <button type="button" id="gb-test-alarm" class="gb-link-btn">Test SOS alarm</button>
                <span id="gb-device-line" class="status-muted"></span>
            </div>
        </div>
        <?php if ($gb_stock_on): ?>
        <div class="status-section">
            <h3>Community Stock</h3>
            <div id="gb-stock-summary" class="status-muted">Loading...</div>
        </div>
        <?php endif; ?>
        <div class="status-section" id="gb-welfare-section" hidden>
            <h3>Welfare Check</h3>
            <div id="gb-welfare-body" class="status-muted"></div>
        </div>
        <div class="status-section">
            <h3>Weather & Alerts</h3>
            <div id="weather-body" class="status-muted">Loading weather...</div>
        </div>
    </div>

    <div id="sos-popup-container" class="sos-popup-container" aria-live="assertive" aria-atomic="true"></div>

    <div id="user-info-popup" class="user-info-popup" aria-live="polite">
        <div class="user-info-header">
            <span id="user-info-title">INFO</span>
            <div class="user-info-actions">
                <button type="button" id="user-info-minimize" class="user-info-close" aria-label="Minimize Info panel" title="Minimize">-</button>
                <button type="button" id="user-info-close" class="user-info-close" aria-label="Close Info panel" title="Close">&times;</button>
            </div>
        </div>
        <div id="user-info-body" class="user-info-body"></div>
    </div>

<?php if ($gb_stock_on): ?>
<?php require __DIR__ . '/map-items/mop_panels/stock.php'; ?>
<?php endif; ?>
<?php require __DIR__ . '/map-items/mop_panels/chat.php'; ?>
<?php require __DIR__ . '/map-items/mop_panels/actions.php'; ?>
<?php require __DIR__ . '/map-items/mop_panels/broadcasts.php'; ?>
<?php require __DIR__ . '/map-items/mop_panels/users.php'; ?>
<?php require __DIR__ . '/map-items/mop_panels/user_edit.php'; ?>
<?php require __DIR__ . '/map-items/mop_panels/broadcast_edit.php'; ?>
<?php require __DIR__ . '/map-items/mop_panels/confirm.php'; ?>
<?php require __DIR__ . '/map-items/mop_panels/dm_chat.php'; ?>
<?php require __DIR__ . '/map-items/mop_script.php'; ?>

    <input type="hidden" id="dm-target-node-id-input" value="">
</body>
</html>
