<?php
define('GB_MAP', true);  // lets map-items/map_tabs, map_actions and map_script.php run (only from here)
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

// GuardianBridge - Admin Panel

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
        error_log(sprintf('GuardianBridge Perf: map.php%s %.1fms', $is_ajax, $elapsed_ms));
    }
});

// --- AUTHENTICATION CONFIG ---
$admin_env = get_env_settings($env_file, ['ADMIN_USERNAME', 'ADMIN_PASSWORD_HASH']);
$admin_username = trim((string)($admin_env['ADMIN_USERNAME'] ?: 'admin'));
if ($admin_username === '') {
    $admin_username = 'admin';
}
$admin_password_hash = trim((string)($admin_env['ADMIN_PASSWORD_HASH'] ?? ''));
$admin_hash_info = password_get_info($admin_password_hash);
$is_admin_hash_configured = ($admin_password_hash !== '' && !empty($admin_hash_info['algo']));
$is_default_admin_password = false;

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
require_once __DIR__ . '/map-items/radio_fw_card.php';
require_once __DIR__ . '/map-items/radio_tab.php';
require_once __DIR__ . '/map-items/dispatcher_service_card.php';
require_once __DIR__ . '/map-items/nwr_stations.php';  // NOAA Weather Radio channels and stations
require_once __DIR__ . '/map-items/health_leds.php';   // health lights under the page title
require_once __DIR__ . '/map-items/weather_alerts.php'; // active weather alerts under the lights
require_once __DIR__ . '/map-items/sun_moon.php'; // sunrise/sunset, moonrise/moonset (Status > Weather)
require_once __DIR__ . '/map-items/gateway_maintenance.php';  // planned downtime (Dispatcher light)
require_once __DIR__ . '/map-items/upload_limits.php';  // upload size limits, in plain words
require_once __DIR__ . '/map-items/gb_live.php';  // live cards: tabs update without reloading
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
    header('Location: ' . strtok($_SERVER["REQUEST_URI"], '?'));
    exit;
}

// --- LOGIN LOGIC ---
$login_error = '';
$now_ts = time();
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login') {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $principal = ($username !== '') ? $username : '__EMPTY__';
    $client_ip = gb_login_client_ip();

    $lockout_message = gb_login_lockout_message('map', $principal, $client_ip, $now_ts);
    if ($lockout_message !== '') {
        $login_error = $lockout_message;
    } elseif (!$is_admin_hash_configured) {
        $login_error = 'ADMIN_PASSWORD_HASH is not configured. Set it in .env before signing in.';
    } else {
        if ($username === $admin_username && $password !== '' && password_verify($password, $admin_password_hash)) {
            $_SESSION['map_loggedin'] = true;
            gb_login_succeeded('map', $principal, $client_ip);
            session_regenerate_id(true);
            header('Location: ' . strtok($_SERVER["REQUEST_URI"], '?'));
            exit;
        } else {
            $login_error = 'Invalid username or password.';
            gb_login_failed('map', $principal, $client_ip, $now_ts);
        }
    }
}

// --- AUTHENTICATION GATE ---
$gb_live_tab = gb_live_requested();  // a tab asking for its current cards (gb_live.js)
if (!isset($_SESSION['map_loggedin']) || $_SESSION['map_loggedin'] !== true) {
    if ($gb_live_tab !== '') {
        gb_live_refuse_logged_out();  // a live request gets 403, never the sign-in page
    }
?>
<!DOCTYPE html>
<html lang="en" class="bg-[#131314]">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - GuardianBridge Control</title>
    <link rel="icon" type="image/x-icon" href="/map-items/map-logo.ico">
    <link href="/map-items/inter-font.css" rel="stylesheet">
    <style>
        body { font-family: 'Inter', sans-serif; background-color: #131314; }
        input[type="text"], input[type="password"] {
            background-color: #1E1F20; border: 1px solid #3C4043; color: #E3E3E3;
            padding: 0.6rem 0.85rem; border-radius: 0.5rem; width: 100%; transition: all 0.2s;
        }
        input:focus {
            outline: none; border-color: #89B3F8; box-shadow: 0 0 0 2px rgba(137, 179, 248, 0.3);
        }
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
                    GuardianBridge Control
                </h1>
                <p class="text-slate-400 mt-1">Administrator Login</p>
            </header>

            <?php if (!$is_admin_hash_configured): ?>
                <div class="bg-red-500/10 border border-red-500/20 text-red-300 px-4 py-3 rounded-lg relative mb-6 text-center">
                    <strong>Admin login disabled:</strong> <code class="bg-red-500/20 text-red-200 px-1 py-0.5 rounded text-sm">ADMIN_PASSWORD_HASH</code> is missing or invalid in <code class="bg-red-500/20 text-red-200 px-1 py-0.5 rounded text-sm">.env</code>.
                </div>
            <?php endif; ?>
            
            <?php if ($login_error): ?>
                <div class="bg-red-500/10 border border-red-500/20 text-red-300 px-4 py-3 rounded-lg relative mb-6 text-center" role="alert">
                    <?= htmlspecialchars($login_error) ?>
                </div>
            <?php endif; ?>

            <div class="bg-slate-900/70 border border-slate-700 text-slate-300 px-4 py-3 rounded-lg relative mb-6 text-center">
                Admin credentials are configured in <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-sm">.env</code>
                using <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-sm">ADMIN_USERNAME</code> and
                <code class="bg-slate-700/60 text-slate-200 px-1 py-0.5 rounded text-sm">ADMIN_PASSWORD_HASH</code>.
            </div>

            <?php $can_attempt_admin_login = $is_admin_hash_configured; ?>
            <form method="POST" class="space-y-6">
                <input type="hidden" name="action" value="login">
                <div>
                    <label for="username" class="block text-sm font-medium text-slate-400 mb-2">Username</label>
                    <input type="text" id="username" name="username" required <?= $can_attempt_admin_login ? '' : 'disabled' ?>>
                </div>
                <div>
                    <label for="password" class="block text-sm font-medium text-slate-400 mb-2">Password</label>
                    <input type="password" id="password" name="password" required <?= $can_attempt_admin_login ? '' : 'disabled' ?>>
                </div>
                <div>
                    <button type="submit" class="w-full py-2.5 px-4 rounded-lg font-semibold btn-primary" <?= $can_attempt_admin_login ? '' : 'disabled' ?>>Sign In</button>
                </div>
            </form>
        </div>
    </div>
</body>
</html>
<?php
    exit;
}

$audit_actor = trim((string)($admin_username ?: 'admin'));

// --- CONFIGURATION & FILE PATHS ---
$data_dir = $base_dir . '/data';
$subscribers_file = $data_dir . '/subscribers.json';
$dispatcher_file = $data_dir . '/dispatcher_jobs.json';
$weather_current_file = $data_dir . '/weather_current.json';
$weather_alerts_file = $data_dir . '/nws_alerts.json';
$weather_forecast_file = $data_dir . '/weather_forecast.json';
$dispatcher_status_file = $data_dir . '/dispatcher_status.json';
$weather_fetcher_lastrun_file = $data_dir . '/weather_fetcher.lastrun';
$email_processor_lastrun_file = $data_dir . '/email_processor.lastrun';
$sos_email_instructions_file = $data_dir . '/sos_email_instructions.txt';

// --- JOIN KIT (printable page for new users; admins only, after the login gate) ---
if (($_GET['view'] ?? '') === 'joinkit') {
    $kit = get_locked_json_file($data_dir . '/join_kit.json', null);
    $qr_svg = @file_get_contents($data_dir . '/join_qr.svg');
    $h = function ($v) { return htmlspecialchars((string)$v, ENT_QUOTES); };
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    ?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Join the GuardianBridge Emergency Mesh</title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: #000; background: #fff; max-width: 780px; margin: 24px auto; padding: 0 16px; line-height: 1.35; }
  h1 { font-size: 24px; margin: 0 0 4px; } h2 { font-size: 17px; margin: 18px 0 6px; border-bottom: 2px solid #000; }
  .top { display: flex; gap: 24px; align-items: flex-start; } .qr img { width: 230px; height: 230px; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; } td { border: 1px solid #999; padding: 4px 6px; vertical-align: top; }
  td:first-child { white-space: nowrap; font-family: monospace; font-weight: bold; }
  .url { font-family: monospace; font-size: 10px; word-break: break-all; } .warn { border: 2px solid #000; padding: 8px; margin-top: 14px; font-size: 14px; }
  .noprint { margin-bottom: 16px; } @media print { .noprint { display: none; } body { margin: 0 auto; } }
</style></head><body>
<div class="noprint"><button onclick="window.print()">Print</button> &nbsp; Keep printed copies private: the QR code lets anyone join this mesh channel.</div>
<?php if (!is_array($kit) || empty($kit['channel_url'])): ?>
  <p><strong>The join kit is not ready yet.</strong> The dispatcher creates it from the radio within a few minutes of starting. Reload this page shortly.</p>
<?php else: ?>
<h1>Join the GuardianBridge Emergency Mesh</h1>
<p>A radio network that keeps working when power, phones and internet are down. Set it up <strong>now</strong>, before you need it.</p>
<div class="top">
  <div class="qr"><?php if ($qr_svg !== false && $qr_svg !== ''): ?><img alt="Channel QR code" src="data:image/svg+xml;base64,<?= base64_encode($qr_svg) ?>"><?php endif; ?></div>
  <div>
    <h2>1. Set up your radio</h2>
    <ol>
      <li>Get a Meshtastic radio and install the Meshtastic app on your phone.</li>
      <li>In the app, scan this QR code (Channels &rarr; scan). It sets the channel and the radio settings.</li>
      <li>Check: region <strong><?= $h($kit['region']) ?></strong>, preset <strong><?= $h(str_replace('_', ' ', $kit['modem_preset'])) ?></strong>, channel <strong><?= $h($kit['channel_name']) ?></strong>.</li>
    </ol>
    <h2>2. Sign up with the gateway</h2>
    <p>Find <strong><?= $h($kit['gateway_long_name']) ?></strong> (<?= $h($kit['gateway_short_name']) ?>, node <?= $h($kit['gateway_node_id']) ?>) in your node list and send it a <strong>direct message</strong>:</p>
    <ol>
      <li><code>subscribe</code></li>
      <li><code>name/Your Name</code>, then <code>phone/1/your number</code> and <code>address/your address</code></li>
      <li><code>SOS TEST</code> to check the gateway hears you (nobody is alerted)</li>
    </ol>
  </div>
</div>
<h2>Emergency commands (direct message to the gateway)</h2>
<table>
  <tr><td>SOS [message]</td><td>Emergency: alerts responders with your location. SOSM = medical, SOSF = fire, SOSP = police.</td></tr>
  <tr><td>CLEAR</td><td>You are safe: ends your SOS.</td></tr>
  <tr><td>Y or OK</td><td>Answer a check-in ("Are you OK?") or a welfare check.</td></tr>
  <tr><td>HELP</td><td>During a welfare check: you need help (raises an SOS).</td></tr>
  <tr><td>SOS TEST</td><td>Test that the gateway hears you. Nobody is alerted.</td></tr>
</table>
<h2>Everyday commands</h2>
<table>
  <tr><td>gateway</td><td>Is the gateway working? (radio, internet, weather alerts, active SOS)</td></tr>
<?php if (gb_stock_enabled()): ?>
  <tr><td>stock</td><td>Community supplies: offer what you can spare, ask for what you need, reserve and pick up</td></tr>
<?php endif; ?>
  <tr><td>wx</td><td>Current weather forecast</td></tr>
  <tr><td>alerts on / off</td><td>Severe weather warnings (on by default)</td></tr>
  <tr><td>timer 60 / back</td><td>Safety timer: "check on me in 60 min". Send back when safe, or help is called</td></tr>
  <tr><td>suppress / unsuppress</td><td>Stop / restart the repeats of the alerts active now (new alerts and an "ended" message still come)</td></tr>
  <tr><td>weather on / off</td><td>Hourly weather</td></tr>
  <tr><td>forecasts on / off</td><td>Morning and evening forecasts</td></tr>
  <tr><td>status</td><td>Your settings</td></tr>
  <tr><td>help or ?</td><td>All commands</td></tr>
</table>
<div class="warn">Keep this card with your radio. In a disaster, charge your radio, keep it on, and stay on this channel. Responders can only find you if your radio shares its position and your name and address are set.</div>
<p class="url">Channel link (if you cannot scan): <?= $h($kit['channel_url']) ?></p>
<?php endif; ?>
</body></html>
<?php
    exit;
}

// --- NOAA WEATHER RADIO STATIONS (the NWS station listing, saved copy; admins only) ---
if (($_GET['view'] ?? '') === 'nwr_stations') {
    $h = function ($v) { return htmlspecialchars((string)$v, ENT_QUOTES); };
    $nwr_doc = gb_nwr_doc($base_dir);
    $nwr_list = is_array($nwr_doc) ? $nwr_doc['stations'] : [];
    $nwr_sections = gb_nwr_sections();
    $nwr_names = array_merge(...array_values($nwr_sections));
    $nwr_lat = is_numeric(gb_get_env_value('LATITUDE', '')) ? floatval(gb_get_env_value('LATITUDE', '')) : null;
    $nwr_lon = is_numeric(gb_get_env_value('LONGITUDE', '')) ? floatval(gb_get_env_value('LONGITUDE', '')) : null;
    $nwr_state = strtoupper((string)($_GET['state'] ?? ''));
    if (!isset($nwr_names[$nwr_state])) {  // default: the state of the nearest transmitter
        $nwr_near = ($nwr_lat !== null && $nwr_lon !== null) ? gb_nwr_nearest($nwr_list, $nwr_lat, $nwr_lon, 1) : [];
        $nwr_state = $nwr_near ? $nwr_near[0]['station']['state'] : 'AL';
        $nwr_state = isset($nwr_names[$nwr_state]) ? $nwr_state : 'AL';
    }
    $nwr_in = array_values(array_filter($nwr_list, function ($s) use ($nwr_state) { return ($s['state'] ?? '') === $nwr_state; }));
    // transmitters elsewhere that also serve counties of this state (DC has none of its own)
    $nwr_from = array_values(array_filter($nwr_list, function ($s) use ($nwr_state) {
        if (($s['state'] ?? '') === $nwr_state) { return false; }
        foreach ($s['counties'] ?? [] as $c) { if (($c['st'] ?? '') === $nwr_state) { return true; } }
        return false;
    }));
    $nwr_mine = array_values(array_filter(array_map('trim', explode(',', (string)gb_get_env_value('SAME_FIPS_CODES', ''))), function ($c) { return $c !== ''; }));
    $nwr_flash = (!empty($_SESSION['gb_flash']) && is_array($_SESSION['gb_flash'])) ? $_SESSION['gb_flash'] : null;  // result of "Apply"
    unset($_SESSION['gb_flash']);
    $nwr_shown = [];
    $nwr_rows = function ($stations, $only_state = '') use ($h, $nwr_lat, $nwr_lon, $nwr_mine, &$nwr_shown) {
        foreach ($stations as $s) {
            $counties = array_filter($s['counties'] ?? [], function ($c) use ($only_state) { return $only_state === '' || ($c['st'] ?? '') === $only_state; });
            $miles = ($nwr_lat !== null && $nwr_lon !== null && $s['lat'] !== null) ? round(gb_nwr_distance_miles($nwr_lat, $nwr_lon, $s['lat'], $s['lon'])) . ' mi ' . gb_nwr_bearing($nwr_lat, $nwr_lon, $s['lat'], $s['lon']) : '';
            echo '<tr><td><b>' . $h($s['callsign']) . '</b></td><td>' . $h($s['site']) . ($s['location'] !== '' && $s['location'] !== $s['site'] ? '<br><small>' . $h($s['location']) . '</small>' : '')
                . ', ' . $h($s['state']) . '</td><td>' . $h(gb_nwr_channel_label($s['freq'])) . '</td><td class="num">' . ($s['power_w'] !== null ? intval($s['power_w']) . ' W' : '')
                . '</td><td class="' . gb_nwr_status_class($s['status']) . '">' . $h(ucwords(strtolower($s['status']))) . '</td><td>' . $h($s['wfo']) . '</td><td class="num">' . $h($miles) . '</td><td>';
            echo implode(' ', array_map(function ($c) use ($h, $nwr_mine, &$nwr_shown) {
                $nwr_shown[$c['same']] = true;
                return '<label class="pick"><input type="checkbox" name="codes[]" value="' . $h($c['same']) . '" data-same-code="' . $h($c['same']) . '"'
                    . (in_array($c['same'], $nwr_mine, true) ? ' checked' : '') . '> ' . $h(gb_nwr_county_label($c, false)) . ' <code>' . $h($c['same']) . '</code></label>';
            }, $counties));
            echo '</td></tr>';
        }
    };
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    ?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NOAA Weather Radio stations: <?= $h($nwr_names[$nwr_state]) ?></title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: #111; background: #fff; margin: 20px; line-height: 1.35; }
  h1 { font-size: 22px; margin: 0 0 6px; } h2 { font-size: 17px; margin: 20px 0 6px; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; } th, td { border: 1px solid #aaa; padding: 4px 6px; vertical-align: top; text-align: left; }
  th { background: #e5e7eb; } td.num { white-space: nowrap; } code { font-size: 12px; } small { color: #555; }
  .ok { color: #166534; } .warn { color: #b45309; font-weight: bold; } .bad { color: #b91c1c; font-weight: bold; }
  .noprint { margin-bottom: 12px; } @media print { .noprint { display: none; } .pick input { display: none; } }
  .pick { display: inline-block; margin: 0 10px 2px 0; white-space: nowrap; cursor: pointer; } .pick input { margin: 0 2px 0 0; vertical-align: middle; }
  .mine { position: sticky; top: 0; background: #fffbeb; border: 1px solid #d97706; padding: 8px 10px; margin: 10px 0; z-index: 1; }
  .msg { padding: 8px 10px; margin: 10px 0; border: 1px solid #16a34a; background: #f0fdf4; } .msg.err { border-color: #dc2626; background: #fef2f2; }
</style></head><body>
<h1>NOAA Weather Radio stations: <?= $h($nwr_names[$nwr_state]) ?></h1>
<?php if (!$nwr_list): ?>
<p><strong>The NWS station list is not available on this gateway.</strong> See <a href="<?= $h(GB_NWR_LISTING_URL) ?>"><?= $h(GB_NWR_LISTING_URL) ?></a>.</p>
<?php else: ?>
<form class="noprint" method="get" action="map.php">
  <input type="hidden" name="view" value="nwr_stations">
  <label for="nwr-state">State, district or territory</label>
  <select id="nwr-state" name="state" onchange="this.form.submit()">
    <?php foreach ($nwr_sections as $nwr_section => $nwr_members): ?>
    <optgroup label="<?= $h($nwr_section) ?>">
      <?php foreach ($nwr_members as $nwr_code => $nwr_name): ?><option value="<?= $h($nwr_code) ?>" <?= $nwr_code === $nwr_state ? 'selected' : '' ?>><?= $h($nwr_name) ?></option><?php endforeach; ?>
    </optgroup>
    <?php endforeach; ?>
  </select>
  <noscript><button type="submit">Show</button></noscript>
  &nbsp; <button type="button" onclick="window.print()">Print</button>
</form>
<p>Saved copy of the <a href="<?= $h(GB_NWR_LISTING_URL) ?>">NWS NOAA Weather Radio station listing</a>, downloaded <?= $h(substr((string)($nwr_doc['fetched_at'] ?? ''), 0, 10)) ?><?= !empty($nwr_doc['last_modified']) ? ' (NWS data of ' . $h($nwr_doc['last_modified']) . ')' : '' ?>; refreshed weekly, readable without internet.
  To set a station, use its frequency in MAP, Radio tab, NOAA Weather Radio receiver; to take only your county's alerts, tick its SAME code below.<?= $nwr_lat !== null ? ' Distances are from this gateway.' : '' ?></p>
<?php if ($nwr_flash && ($nwr_flash['message'] ?? '') !== ''): ?><p class="msg"><?= $h($nwr_flash['message']) ?></p><?php endif; ?>
<?php if ($nwr_flash && ($nwr_flash['error'] ?? '') !== ''): ?><p class="msg err"><?= $h($nwr_flash['error']) ?></p><?php endif; ?>
<form method="post" action="map.php" id="nwr-same-form">
<input type="hidden" name="action" value="nwr_same_codes"><input type="hidden" name="csrf_token" value="<?= $h($csrf_token) ?>">
<input type="hidden" name="return_view" value="nwr_stations"><input type="hidden" name="return_state" value="<?= $h($nwr_state) ?>">
<div class="mine noprint">
  <b>SAME Location Codes</b> (the NOAA receiver only passes on alerts for these; blank = every alert the station broadcasts):
  <span id="nwr-mine"><?= $nwr_mine ? $h(implode(', ', $nwr_mine)) : 'blank' ?></span><br>
  Tick the counties to alert for, then <button type="submit">Apply</button>. Codes chosen under other states are kept.
  A code starting with 1-9 is part of a county (e.g. 8 = south); a whole-county code (starting with 0) covers every part.
</div>
<p>Number of stations in <?= $h($nwr_names[$nwr_state]) ?>: <?= count($nwr_in) ?></p>
<?php if ($nwr_in): ?>
<table><thead><tr><th>Call sign</th><th>Site</th><th>Frequency</th><th>Power</th><th>Status</th><th>Forecast office</th><th>Distance</th><th>Counties served (SAME code)</th></tr></thead><tbody>
<?php $nwr_rows($nwr_in); ?>
</tbody></table>
<?php endif; ?>
<?php if ($nwr_from): ?>
<h2><?= $nwr_in ? 'Also serving ' . $h($nwr_names[$nwr_state]) . ' from neighbouring areas' : $h($nwr_names[$nwr_state]) . ' is served from neighbouring areas' ?> (<?= count($nwr_from) ?>)</h2>
<table><thead><tr><th>Call sign</th><th>Site</th><th>Frequency</th><th>Power</th><th>Status</th><th>Forecast office</th><th>Distance</th><th>Counties served here (SAME code)</th></tr></thead><tbody>
<?php $nwr_rows($nwr_from, $nwr_state); ?>
</tbody></table>
<?php endif; ?>
<?php foreach (array_keys($nwr_shown) as $nwr_code): ?><input type="hidden" name="shown[]" value="<?= $h($nwr_code) ?>"><?php endforeach; ?>
</form>
<script>
// one code can appear under several stations: keep every copy of it ticked the same way
document.querySelectorAll('[data-same-code]').forEach(function (box) {
  box.addEventListener('change', function () {
    document.querySelectorAll('[data-same-code="' + box.dataset.sameCode + '"]').forEach(function (other) { other.checked = box.checked; });
  });
});
</script>
<?php endif; ?>
</body></html>
<?php
    exit;
}

// --- PAPER ROSTER (printable; admins only, after the login gate) ---
// The go-bag copy: everything operators need if the server or power is lost.
if (($_GET['view'] ?? '') === 'roster') {
    $h = function ($v) { return htmlspecialchars((string)$v, ENT_QUOTES); };
    $subs = [];
    $statuses = [];
    try { $subs = gb_load_subscribers(); $statuses = gb_load_node_statuses(); } catch (Throwable $e) { }
    $kit = get_locked_json_file($data_dir . '/join_kit.json', null);
    $addr = function ($a) {
        if (is_array($a)) { return trim(implode(', ', array_filter([$a['street'] ?? '', $a['city'] ?? '', trim(($a['state'] ?? '') . ' ' . ($a['zip'] ?? ''))]))); }
        return trim((string)$a);
    };
    $label = function ($nid) use ($subs) {
        $s = $subs[$nid] ?? [];
        return trim((string)($s['full_name'] ?? '')) ?: (trim((string)($s['name'] ?? '')) ?: (string)$nid);
    };
    $tags_of = function ($s) { return array_values(array_unique(array_map(function ($t) { return strtoupper(trim((string)$t)); }, is_array($s['tags'] ?? null) ? $s['tags'] : []))); };
    $phones = function ($s) { return implode(' / ', array_filter([trim((string)($s['phone_1'] ?? '')), trim((string)($s['phone_2'] ?? ''))])); };
    $coord = function ($lat, $lon) { return (is_numeric($lat) && is_numeric($lon) && (floatval($lat) != 0.0 || floatval($lon) != 0.0)) ? sprintf('%.5f, %.5f', $lat, $lon) : ''; };
    uasort($subs, function ($a, $b) { return strcasecmp((string)($a['full_name'] ?? $a['name'] ?? ''), (string)($b['full_name'] ?? $b['name'] ?? '')); });
    $roles = ['SOS' => 'SOS (general)', 'SOSM' => 'SOSM (medical)', 'SOSF' => 'SOSF (fire)', 'SOSP' => 'SOSP (police)', 'ADMIN' => 'Admin'];
    $by_role = array_fill_keys(array_keys($roles), []);
    foreach ($subs as $nid => $s) {
        if (!empty($s['blocked'])) { continue; }
        foreach ($tags_of($s) as $t) { if (isset($by_role[$t])) { $by_role[$t][] = $nid; } }
    }
    gb_audit_map_log('view_roster', count($subs) . ' subscribers');
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    ?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>GuardianBridge Roster</title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: #000; background: #fff; max-width: 1000px; margin: 24px auto; padding: 0 16px; font-size: 12px; line-height: 1.3; }
  h1 { font-size: 22px; margin: 0 0 2px; } h2 { font-size: 15px; margin: 16px 0 6px; border-bottom: 2px solid #000; }
  table { border-collapse: collapse; width: 100%; } td, th { border: 1px solid #999; padding: 3px 5px; vertical-align: top; text-align: left; }
  th { background: #eee; } tr { page-break-inside: avoid; } .muted { color: #555; } .mono { font-family: monospace; }
  .gap { font-weight: bold; } ol { margin: 4px 0 0 18px; padding: 0; } li { margin-bottom: 3px; }
  .noprint { margin-bottom: 14px; } @media print { .noprint { display: none; } body { margin: 0 auto; } }
</style></head><body>
<div class="noprint"><button onclick="window.print()">Print</button> &nbsp; Contains personal information: keep printed copies in the go-bag, private. Reprint after adding people or changing details.</div>
<h1>GuardianBridge Roster</h1>
<p class="muted">Printed <?= $h(gb_local_date('Y-m-d H:i T')) ?>. <?= count($subs) ?> subscriber(s). Gateway <?= $h(is_array($kit) ? (($kit['gateway_long_name'] ?? '') . ' ' . ($kit['gateway_node_id'] ?? '')) : '') ?>.</p>

<h2>Responders</h2>
<table><tr><th style="width:150px">Role</th><th>Who (phone)</th></tr>
<?php foreach ($roles as $tag => $title): ?>
  <tr><td><?= $h($title) ?></td><td><?php if (empty($by_role[$tag])): ?><span class="gap">Nobody<?= $tag !== 'ADMIN' && $tag !== 'SOS' ? ': these SOS calls go to all SOS responders and admins' : '' ?></span><?php else: ?><?= $h(implode('; ', array_map(function ($nid) use ($subs, $label, $phones) { $p = $phones($subs[$nid]); return $label($nid) . ($p !== '' ? " ({$p})" : ' (no phone)'); }, $by_role[$tag]))) ?><?php endif; ?></td></tr>
<?php endforeach; ?>
</table>

<h2>Everyone</h2>
<table>
  <tr><th>Name / node</th><th>Phones</th><th>Address</th><th>Location (lat, lon)</th><th>Emergency contact / notes</th><th>Tags</th></tr>
<?php foreach ($subs as $nid => $s):
    $st = $statuses[$nid] ?? [];
    $home = $coord($s['address_lat'] ?? null, $s['address_lon'] ?? null);
    $radio = $coord($st['latitude'] ?? null, $st['longitude'] ?? null);
    $heard = !empty($st['lastHeard']) && is_numeric($st['lastHeard']) ? gb_local_date('Y-m-d H:i', intval($st['lastHeard'])) : '';
    $notes = array_filter([trim((string)($s['poc_info'] ?? '')), trim((string)($s['ops_notes'] ?? '')), trim((string)($s['notes'] ?? ''))]);
?>
  <tr>
    <td><strong><?= $h($label($nid)) ?></strong><?= !empty($s['blocked']) ? ' <em>(blocked)</em>' : '' ?><br><span class="mono"><?= $h($nid) ?></span><?php if (trim((string)($s['name'] ?? '')) !== '' && trim((string)($s['name'] ?? '')) !== $label($nid)): ?><br><span class="muted">radio: <?= $h($s['name']) ?></span><?php endif; ?></td>
    <td><?= $h($phones($s)) ?: '<span class="gap">none</span>' ?><?php if (trim((string)($s['email'] ?? '')) !== ''): ?><br><?= $h($s['email']) ?><?php endif; ?></td>
    <td><?= $h($addr($s['address'] ?? '')) ?: '<span class="gap">none</span>' ?></td>
    <td class="mono"><?php if ($home !== ''): ?>home <?= $h($home) ?><br><?php endif; ?><?php if ($radio !== ''): ?>radio <?= $h($radio) ?><?php endif; ?><?php if ($home === '' && $radio === ''): ?><span class="gap">none</span><?php endif; ?><?php if ($heard !== ''): ?><br><span class="muted">heard <?= $h($heard) ?></span><?php endif; ?></td>
    <td><?= nl2br($h(implode("\n", $notes))) ?></td>
    <td><?= $h(implode(' ', $tags_of($s))) ?></td>
  </tr>
<?php endforeach; ?>
<?php if (!$subs): ?><tr><td colspan="6">No subscribers.</td></tr><?php endif; ?>
</table>

<h2>Mesh settings (to set up a replacement radio by hand)</h2>
<?php if (is_array($kit)): ?>
<p>Region <strong><?= $h($kit['region'] ?? '') ?></strong>, preset <strong><?= $h(str_replace('_', ' ', (string)($kit['modem_preset'] ?? ''))) ?></strong>, channel <strong><?= $h($kit['channel_name'] ?? '') ?></strong>. The channel key is on the Join Kit QR code and in the radio backup on the USB drive (GuardianBridge-backups).</p>
<?php else: ?><p class="muted">Not available yet (the dispatcher writes it after connecting to the radio).</p><?php endif; ?>

<h2>If the gateway is down</h2>
<ol>
  <li>Check power and the USB cable to the gateway radio, then on the server: <span class="mono">sudo systemctl restart guardianbridge</span>. Status: <span class="mono">systemctl status guardianbridge guardianbridge-noaa</span>.</li>
  <li>Without the gateway, radios still talk to each other directly on the channel above. Responders: watch the channel and use this list to reach people by phone or in person.</li>
  <li>Spare radio: load the radio backup from the USB drive (runbook section 7), plug it in and restart the service.</li>
  <li>Restore the database from the USB drive or <span class="mono">/opt/GuardianBridge/AutoBackUp</span> (runbook section 8).</li>
  <li>When it is back: MAP &gt; Welfare &gt; Start Welfare Check to find out who is OK.</li>
</ol>
<p class="muted">User commands (direct message to the gateway): SOS / SOSM / SOSF / SOSP [text], CLEAR, OK, HELP, SOS TEST, gateway, wx, status. Responders: ACK, RESPONDING, active.</p>
</body></html>
<?php
    exit;
}

// --- INCIDENT REPORTS (printable; admins only, after the login gate) ---
if (($_GET['view'] ?? '') === 'report') {
    $h = function ($v) { return htmlspecialchars((string)$v, ENT_QUOTES); };
    $fmt = function ($ts) { return $ts ? gb_local_date('Y-m-d H:i:s', intval($ts)) : '—'; };
    $iso_ts = function ($iso) { $t = is_string($iso) && $iso !== '' ? strtotime($iso) : false; return $t === false ? null : $t; };
    $dur = function ($seconds) {
        if ($seconds === null || $seconds < 0) { return '—'; }
        $m = intdiv(intval($seconds), 60);
        return $m < 60 ? "{$m} min" : intdiv($m, 60) . ' h ' . ($m % 60) . ' min';
    };
    $subs = [];
    $statuses = [];
    try { $subs = gb_load_subscribers(); $statuses = gb_load_node_statuses(); } catch (Throwable $e) { }
    $person = function ($node_id) use ($subs) {
        $s = $subs[$node_id] ?? [];
        $label = trim((string)($s['full_name'] ?? '')) ?: trim((string)($s['name'] ?? ''));
        return $label !== '' ? "{$label} ({$node_id})" : (string)$node_id;
    };
    $addr = function ($a) {
        if (is_array($a)) { return trim(implode(', ', array_filter([$a['street'] ?? '', $a['city'] ?? '', trim(($a['state'] ?? '') . ' ' . ($a['zip'] ?? ''))]))); }
        return trim((string)$a);
    };
    $report = null;
    $kind = isset($_GET['sos']) ? 'sos' : (isset($_GET['welfare']) ? 'welfare' : '');
    try {
        if ($kind === 'sos') { $report = gb_load_sos_log_by_id($_GET['sos']); }
        if ($kind === 'welfare') { $report = gb_load_welfare_check($_GET['welfare']); }
    } catch (Throwable $e) { $report = null; }
    gb_audit_map_log('view_incident_report', $kind . ':' . intval($_GET[$kind] ?? 0));
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    ?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>GuardianBridge Incident Report</title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: #000; background: #fff; max-width: 900px; margin: 24px auto; padding: 0 16px; font-size: 13px; line-height: 1.35; }
  h1 { font-size: 22px; margin: 0 0 2px; } h2 { font-size: 15px; margin: 18px 0 6px; border-bottom: 2px solid #000; }
  table { border-collapse: collapse; width: 100%; } td, th { border: 1px solid #999; padding: 4px 6px; vertical-align: top; text-align: left; }
  th { background: #eee; } .k { width: 190px; font-weight: bold; background: #f6f6f6; }
  .drill { border: 3px dashed #000; padding: 6px 10px; font-weight: bold; font-size: 15px; margin: 8px 0; }
  .muted { color: #555; } .help { font-weight: bold; } .sign td { height: 34px; }
  .noprint { margin-bottom: 14px; } @media print { .noprint { display: none; } body { margin: 0 auto; } }
</style></head><body>
<div class="noprint"><button onclick="window.print()">Print</button> &nbsp; Contains personal information: handle and store accordingly.</div>
<?php if (!is_array($report)): ?>
  <p><strong>Report not found.</strong> The record may have been cleared from the log.</p>
<?php elseif ($kind === 'sos'):
    $node = (string)($report['node_id'] ?? '');
    $ui = is_array($report['user_info'] ?? null) ? $report['user_info'] : [];
    $sub = $subs[$node] ?? [];
    $start = $iso_ts($report['timestamp'] ?? null) ?: intval($report['created_at'] ?? 0);
    $end = $iso_ts($report['cleared_at'] ?? null);
    $acks = array_map('strval', (array)($report['acknowledged_by'] ?? []));
    $resp = array_map('strval', (array)($report['responding_list'] ?? []));
    $involved = array_values(array_unique(array_merge([$node], $acks, $resp)));
    $win_from = $start - 300;
    $win_to = ($end ?: time()) + 600;
    $chat = gb_load_chat_between($win_from, $win_to);
    $oldest_chat = gb_oldest_chat_ts();
    $name_needles = array_filter([$node, trim((string)($ui['name'] ?? '')), trim((string)($sub['name'] ?? ''))]);
    $timeline = [];
    $timeline[] = [$start, 'SOS received', ($report['sos_type'] ?? 'SOS') . ' from ' . $person($node) . (trim((string)($report['message_payload'] ?? '')) !== '' ? ': "' . $report['message_payload'] . '"' : '')];
    foreach ($chat as $m) {
        $from = (string)($m['from'] ?? '');
        $text = (string)($m['text'] ?? '');
        $relevant = in_array($from, $involved, true);
        if (!$relevant && strtoupper($from) === 'GATEWAY') {
            foreach ($name_needles as $needle) { if ($needle !== '' && stripos($text, $needle) !== false) { $relevant = true; break; } }
        }
        if ($relevant) {
            $timeline[] = [intval($m['created_at']), strtoupper($from) === 'GATEWAY' ? 'Gateway sent' : 'From ' . $person($from) . (!empty($m['is_dm']) ? ' (DM)' : ''), $text];
        }
    }
    foreach (gb_load_audit_between($win_from, $win_to, $involved) as $a) {
        $timeline[] = [intval($a['created_at']), 'Panel action', $a['action'] . ' by ' . $a['actor'] . ' (' . strtoupper($a['panel']) . ')'];
    }
    if ($end) {
        $timeline[] = [$end, 'SOS cleared', 'by ' . ($report['cleared_by'] ?? 'unknown') . (!empty($report['cleared_reason']) ? ' (' . $report['cleared_reason'] . ')' : '')];
    }
    usort($timeline, function ($a, $b) { return $a[0] <=> $b[0]; });
    $lat = $report['latitude'] ?? null; $lon = $report['longitude'] ?? null;
?>
<h1>SOS Incident Report #<?= intval($report['id']) ?></h1>
<p class="muted">Generated <?= $h(gb_local_date('Y-m-d H:i T')) ?> by <?= $h($audit_actor) ?> from GuardianBridge MAP.</p>
<?php if (!empty($report['drill'])): ?><div class="drill">TEST DRILL: not a real emergency.</div><?php endif; ?>
<h2>Summary</h2>
<table>
  <tr><td class="k">Status</td><td><?= !empty($report['active']) ? '<strong>STILL ACTIVE</strong>' : 'Cleared' ?></td></tr>
  <tr><td class="k">Type</td><td><?= $h($report['sos_type'] ?? 'SOS') ?></td></tr>
  <tr><td class="k">Person</td><td><?= $h($person($node)) ?></td></tr>
  <tr><td class="k">Phone</td><td><?= $h(implode(' / ', array_filter([$sub['phone_1'] ?? ($ui['phone_1'] ?? ''), $sub['phone_2'] ?? ($ui['phone_2'] ?? '')])) ?: 'not on file') ?></td></tr>
  <tr><td class="k">Address</td><td><?= $h($addr($sub['address'] ?? ($ui['address'] ?? '')) ?: 'not on file') ?></td></tr>
  <tr><td class="k">Location at SOS</td><td><?= is_numeric($lat) && is_numeric($lon) ? $h(sprintf('%.5f, %.5f', $lat, $lon)) : 'not reported' ?></td></tr>
  <tr><td class="k">Message</td><td><?= $h(trim((string)($report['message_payload'] ?? '')) ?: '—') ?></td></tr>
  <tr><td class="k">Started</td><td><?= $h($fmt($start)) ?></td></tr>
  <tr><td class="k">Cleared</td><td><?= $end ? $h($fmt($end) . ' by ' . ($report['cleared_by'] ?? 'unknown') . (!empty($report['cleared_reason']) ? ' (' . $report['cleared_reason'] . ')' : '')) : '—' ?></td></tr>
  <tr><td class="k">Duration</td><td><?= $h($dur(($end ?: time()) - $start)) ?><?= $end ? '' : ' so far' ?></td></tr>
  <tr><td class="k">Acknowledged by</td><td><?= $h($acks ? implode(', ', array_map($person, $acks)) : 'nobody') ?></td></tr>
  <tr><td class="k">Responding</td><td><?= $h($resp ? implode(', ', array_map($person, $resp)) : 'nobody') ?></td></tr>
  <tr><td class="k">Check-ins sent</td><td><?= intval($report['checkin_attempts'] ?? 0) ?><?= !empty($report['last_checkin_time']) ? ' (last ' . $h($report['last_checkin_time']) . ')' : '' ?></td></tr>
  <tr><td class="k">Escalated network-wide</td><td><?= !empty($report['escalated_no_ack']) ? 'Yes: no responder acknowledged in time' : 'No' ?><?= !empty($report['escalated_unresponsive']) ? '; sender stopped answering check-ins' : '' ?></td></tr>
</table>
<h2>Timeline</h2>
<?php if ($oldest_chat !== null && $oldest_chat > $win_from): ?>
  <p class="muted">The message log keeps only recent messages (oldest kept: <?= $h($fmt($oldest_chat)) ?>), so earlier messages for this incident are not shown.</p>
<?php endif; ?>
<table><tr><th style="width:150px">Time</th><th style="width:200px">Event</th><th>Details</th></tr>
<?php foreach ($timeline as [$ts, $what, $detail]): ?>
  <tr><td><?= $h($fmt($ts)) ?></td><td><?= $h($what) ?></td><td><?= $h($detail) ?></td></tr>
<?php endforeach; ?>
</table>
<?php if (trim((string)($sub['ops_notes'] ?? '')) !== ''): ?>
<h2>Operator notes for this person</h2><p><?= nl2br($h($sub['ops_notes'])) ?></p>
<?php endif; ?>
<?php else:
    $resp_rows = $report['responses'] ?? [];
    $order = ['help' => 0, 'pending' => 1, 'ok' => 2];
    usort($resp_rows, function ($a, $b) use ($order) { return ($order[$a['status']] ?? 3) <=> ($order[$b['status']] ?? 3); });
    $counts = ['ok' => 0, 'resolved' => 0, 'help' => 0, 'pending' => 0];
    foreach ($resp_rows as $r) { $counts[$r['status']] = ($counts[$r['status']] ?? 0) + 1; }
?>
<h1>Welfare Check Report #<?= intval($report['id']) ?></h1>
<p class="muted">Generated <?= $h(gb_local_date('Y-m-d H:i T')) ?> by <?= $h($audit_actor) ?> from GuardianBridge MAP.</p>
<h2>Summary</h2>
<table>
  <tr><td class="k">Started</td><td><?= $h($fmt($report['started_at']) . ' by ' . $report['started_by']) ?></td></tr>
  <tr><td class="k">Closed</td><td><?= !empty($report['closed_at']) ? $h($fmt($report['closed_at']) . ' by ' . ($report['closed_by'] ?? '')) : '<strong>STILL OPEN</strong>' ?></td></tr>
  <tr><td class="k">Message sent</td><td><?= $h($report['message']) ?></td></tr>
  <tr><td class="k">Result</td><td><span class="help"><?= $counts['help'] ?> need help</span>, <?= $counts['pending'] ?> no answer, <?= $counts['ok'] ?> OK, <?= $counts['resolved'] ?> resolved (<?= count($resp_rows) ?> asked)</td></tr>
</table>
<h2>People</h2>
<table><tr><th>Status</th><th>Person</th><th>Phone</th><th>Address</th><th>Answered</th><th>Last heard</th><th>Last known location</th></tr>
<?php foreach ($resp_rows as $r):
    $nid = (string)$r['node_id']; $s = $subs[$nid] ?? []; $ns = $statuses[$nid] ?? [];
    $loc = (isset($ns['latitude'], $ns['longitude']) && is_numeric($ns['latitude'])) ? sprintf('%.5f, %.5f', $ns['latitude'], $ns['longitude']) : '—';
?>
  <tr<?= $r['status'] === 'help' ? ' class="help"' : '' ?>>
    <td><?= $h(['resolved' => 'HELP RESOLVED', 'help' => 'NEEDS HELP', 'pending' => 'No answer', 'ok' => 'OK'][$r['status']] ?? $r['status']) ?>
        <?php if (!empty($r['resolved_at'])): ?><?= $h($fmt($r['resolved_at']) . ' by ' . $r['resolved_by']) ?><?php endif; ?></td>
    <td><?= $h($person($nid)) ?></td><td><?= $h($s['phone_1'] ?? '') ?></td><td><?= $h($addr($s['address'] ?? '')) ?></td>
    <td><?= $h($r['responded_at'] ? $fmt($r['responded_at']) : '—') ?></td>
    <td><?= $h(isset($ns['lastHeard']) && is_numeric($ns['lastHeard']) ? $fmt($ns['lastHeard']) : '—') ?></td><td><?= $h($loc) ?></td>
  </tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
<?php if (is_array($report)): ?>
<h2>Review</h2>
<table class="sign"><tr><td class="k">Prepared by</td><td></td><td class="k">Date</td><td></td></tr>
<tr><td class="k">Reviewed by</td><td></td><td class="k">Date</td><td></td></tr>
<tr><td class="k">Follow-up actions</td><td colspan="3" style="height:70px"></td></tr></table>
<?php endif; ?>
</body></html>
<?php
    exit;
}

$manageable_settings = [
    'LATITUDE', 'LONGITUDE', 'LOG_LEVEL', 'MESHTASTIC_PORT',
    'EMAIL_USER', 'EMAIL_PASS', 'SMTP_SERVER', 'SMTP_PORT', 'IMAP_SERVER', 'IMAP_PORT',
    'TRASH_FOLDER_NAME', 'MAX_EMAIL_BODY_LEN', 'STALE_NODE_MINUTES',
    'POLLING_INTERVAL_MS', 'CHAT_POLLING_INTERVAL_MS',
    'WEATHER_ALERT_INTERVAL_MINS', 'WEATHER_UPDATE_INTERVAL_MINS', 'WEATHER_DATA_MAX_AGE_MINUTES',
    'FORECAST_MORNING_SEND_TIME', 'FORECAST_AFTERNOON_SEND_TIME', 'SUN_MOON_TIMES',
    // New SOS Settings
    'SOS_EMAIL_ENABLED', 'SOS_EMAIL_RECIPIENTS',
    'SOSM_EMAIL_ENABLED', 'SOSM_EMAIL_RECIPIENTS',
    'SOSF_EMAIL_ENABLED', 'SOSF_EMAIL_RECIPIENTS',
    'SOSP_EMAIL_ENABLED', 'SOSP_EMAIL_RECIPIENTS',
    'SOS_ACK_TIMEOUT_MINS', 'SOS_CHECKIN_INTERVAL_MINS', 'SOS_CHECKIN_MAX_ATTEMPTS', 'TEMP_GROUP_TTL_DAYS',
    'PUBLIC_CHANNEL_SOS_ENABLED',
    'AUTO_BACKUP_INTERVAL_HOURS',
    // NOAA Weather Radio receiver and admin notifications
    'NOAA_SDR_ENABLED', 'NOAA_FREQUENCY_MODE', 'NOAA_FREQUENCY_MHZ', 'SAME_FIPS_CODES',
    'STOCK_ENABLED', 'STOCK_RESTRICTED_WORDS', 'STOCK_RESERVE_HOURS', 'STOCK_OFFER_HOURS', 'STOCK_NEED_HOURS', 'STOCK_BORROW_DAYS', 'STOCK_MODE_TIMEOUT_MINUTES',
    'ADMIN_ALERT_EMAILS', 'ADMIN_HEARTBEAT_TIME',
    // Rate limiting
    'COMMAND_BURST_LIMIT', 'COMMAND_BURST_WINDOW_SECONDS', 'COMMAND_COOLDOWN_SECONDS', 'MIN_SEND_INTERVAL_SECONDS',
    'EMAIL_RATE_LIMIT_MAX', 'EMAIL_RATE_LIMIT_WINDOW_SECONDS',
    'OUTGOING_EMAIL_QUARANTINE_MAX',
    // Audit retention controls
    'AUDIT_RETENTION_DAYS', 'AUDIT_MAX_ROWS'
];

// --- HELPER FUNCTIONS ---

/**
 * [NEW] Safely reads and decodes a JSON file using a shared lock to prevent race conditions.
 *
 * @param string $file_path The path to the JSON file.
 * @param mixed $default_value The value to return on failure.
 * @return mixed The decoded JSON data as an associative array, or the default value.
 */
function get_locked_json_file($file_path, $default_value = []) {
    if (!is_readable($file_path)) {
        return $default_value;
    }

    $attempts = 3;
    for ($i = 0; $i < $attempts; $i++) {
        $fp = @fopen($file_path, 'r');
        if (!$fp) {
            return $default_value;
        }

        $data = $default_value;
        if (flock($fp, LOCK_SH)) {
            $content = stream_get_contents($fp);
            flock($fp, LOCK_UN);
            if ($content !== false && !empty(trim($content))) {
                $decoded = json_decode($content, true);
                if (json_last_error() === JSON_ERROR_NONE) {
                    fclose($fp);
                    return $decoded;
                }
            } else {
                fclose($fp);
                return $default_value;
            }
        }
        fclose($fp);
        usleep(50000);
    }

    return $default_value;
}

function get_iso_age_seconds($iso_value, $fallback_path = null) {
    if (is_string($iso_value) && $iso_value !== '') {
        try {
            $dt = new DateTime($iso_value);
            return time() - $dt->getTimestamp();
        } catch (Exception $e) {
            // fall through to file mtime
        }
    }
    if ($fallback_path && file_exists($fallback_path)) {
        return time() - filemtime($fallback_path);
    }
    return null;
}

function format_age_string($age_seconds) {
    if ($age_seconds === null) return 'Unknown';
    if ($age_seconds < 60) return ($gb_n = (int)$age_seconds) . ($gb_n === 1 ? ' second ago' : ' seconds ago');
    if ($age_seconds < 3600) return ($gb_n = (int)round($age_seconds / 60)) . ($gb_n === 1 ? ' minute ago' : ' minutes ago');
    return ($gb_n = (int)round($age_seconds / 3600)) . ($gb_n === 1 ? ' hour ago' : ' hours ago');
}

function gb_pick_forecast_period($forecast_data) {
    if (!is_array($forecast_data)) {
        return null;
    }
    $periods = $forecast_data['periods'] ?? null;
    if (!is_array($periods) || empty($periods)) {
        return null;
    }

    $now_ts = time();
    $next_period = null;
    $next_start_ts = null;

    foreach ($periods as $period) {
        if (!is_array($period)) {
            continue;
        }
        $start_ts = strtotime((string)($period['startTime'] ?? ''));
        $end_ts = strtotime((string)($period['endTime'] ?? ''));
        if ($start_ts !== false && $end_ts !== false && $now_ts >= $start_ts && $now_ts < $end_ts) {
            return $period;
        }
        if ($start_ts !== false && $start_ts > $now_ts && ($next_start_ts === null || $start_ts < $next_start_ts)) {
            $next_start_ts = $start_ts;
            $next_period = $period;
        }
    }

    if (is_array($next_period)) {
        return $next_period;
    }
    foreach ($periods as $period) {
        if (is_array($period)) {
            return $period;
        }
    }
    return null;
}

function gb_format_forecast_summary($period) {
    if (!is_array($period)) {
        return 'No forecast data available.';
    }
    $name = trim((string)($period['name'] ?? 'Forecast'));
    if ($name === '') {
        $name = 'Forecast';
    }
    $short = trim((string)($period['shortForecast'] ?? 'Unavailable'));
    if ($short === '') {
        $short = 'Unavailable';
    }

    $temp_part = '';
    if (isset($period['temperature']) && $period['temperature'] !== '' && $period['temperature'] !== null) {
        $unit = trim((string)($period['temperatureUnit'] ?? 'F'));
        $temp_part = ', ' . trim((string)$period['temperature']) . $unit;
    }

    return $name . ': ' . $short . $temp_part;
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
    if (!gb_enqueue_command_job($command_data, 'map.php:webui', '', 5, $queue_result)) {
        return false;
    }
    $command_id = (string)($queue_result['command_id'] ?? '');
    $job_id = intval($queue_result['job_id'] ?? 0);
    $queued_filename = $job_id > 0 ? ('db_job_' . $job_id) : 'db_job';
    return true;
}

// --- Radio tab -------------------------------------------------------------------------
// MAP never talks to the radio: the dispatcher owns its serial port. Changes are queued as
// one-attempt 'radio' jobs (a retried reboot or restore could loop) and applied, checked and
// backed up by dispatcher/radio.py, which publishes data/radio_status.json for this tab.

function gb_queue_radio_command(array $data, $actor) {
    $data['command'] = 'radio';
    $data['requested_by_panel'] = 'map';
    $data['requested_by_actor'] = $actor;
    $data['requested_at'] = gmdate('c');
    $result = null;
    return gb_enqueue_command_job($data, 'map.php:radio', '', 1, $result);
}

/** Form fields -> typed values for one settings section, using the schema the dispatcher published. */
function gb_radio_values_from_form(array $schema_fields, array $posted, array $locked, $prefix, &$error) {
    $values = [];
    foreach ($schema_fields as $field) {
        $name = (string)($field['name'] ?? '');
        $type = (string)($field['type'] ?? '');
        if ($name === '' || in_array($prefix . $name, $locked, true) || !array_key_exists($name, $posted)) {
            continue;
        }
        $raw = $posted[$name];
        if (is_array($raw)) { $raw = end($raw); }
        $raw = (string)$raw;
        switch ($type) {
            case 'bool':
                $values[$name] = ($raw === 'true' || $raw === '1' || $raw === 'on');
                break;
            case 'int':
                $raw = trim($raw);
                if ($raw === '') { $raw = '0'; }
                if (!preg_match('/^-?\d{1,20}$/', $raw)) { $error = "{$name}: whole number expected."; return null; }
                $values[$name] = (strlen($raw) > 15) ? $raw : intval($raw);
                break;
            case 'float':
                $raw = trim($raw);
                if ($raw === '') { $raw = '0'; }
                if (!is_numeric($raw)) { $error = "{$name}: number expected."; return null; }
                $values[$name] = (float)$raw;
                break;
            case 'enum':
                $options = is_array($field['options'] ?? null) ? $field['options'] : [];
                if (!in_array($raw, $options, true)) { $error = "{$name}: unknown option."; return null; }
                $values[$name] = $raw;
                break;
            case 'bytes':
                $raw = trim($raw);
                if ($raw !== '' && base64_decode($raw, true) === false) { $error = "{$name}: base64 expected."; return null; }
                $values[$name] = $raw;
                break;
            case 'json':
                $raw = trim($raw);
                $decoded = json_decode($raw === '' ? 'null' : $raw, true);
                if ($raw !== '' && json_last_error() !== JSON_ERROR_NONE) { $error = "{$name}: invalid JSON (" . json_last_error_msg() . ")."; return null; }
                if ($decoded !== null) { $values[$name] = $decoded; }
                break;
            default:
                $values[$name] = str_replace(["\r", "\n", "\0"], '', $raw);
        }
    }
    return $values;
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

function get_env_settings($file_path, $whitelist) {
    $env_values = [];
    if (is_readable($file_path)) {
        $lines = file($file_path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        foreach ($lines as $line) {
            if (strpos(trim($line), '#') === 0) continue;
            if (strpos($line, '=') === false) continue;
            list($key, $value) = explode('=', $line, 2);
            $key = trim($key);
            if (in_array($key, $whitelist)) {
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
function save_env_settings($file_path, $new_settings, $whitelist, &$error_detail = '') {
    // A line break in a value would add a stray line to .env.
    foreach ($new_settings as $k => $v) {
        $new_settings[$k] = str_replace(["\r", "\n", "\0"], '', (string)$v);
    }
    $error_detail = '';
    if (!is_file($file_path)) {
        $error_detail = ".env file not found: " . $file_path;
        error_log("GuardianBridge Error: " . $error_detail);
        return false;
    }
    if (!is_readable($file_path)) {
        $error_detail = ".env file is not readable: " . $file_path;
        error_log("GuardianBridge Error: " . $error_detail);
        return false;
    }
    if (!is_writable($file_path)) {
        $error_detail = ".env file is not writable: " . $file_path;
        error_log("GuardianBridge Error: " . $error_detail);
        return false;
    }

    $lines = file($file_path, FILE_IGNORE_NEW_LINES);
    $updated_lines = [];
    $settings_to_update = $new_settings;

    foreach ($lines as $line) {
        $trimmed_line = trim($line);
        if (empty($trimmed_line) || $trimmed_line[0] === '#') {
            $updated_lines[] = $line;
            continue;
        }

        $parts = explode('=', $line, 2);
        $key = trim($parts[0]);

        if (in_array($key, $whitelist) && array_key_exists($key, $settings_to_update)) {
            // Update existing manageable setting
            $updated_lines[] = $key . '=' . $settings_to_update[$key];
            unset($settings_to_update[$key]); // Mark as updated
        } else {
            // Preserve non-manageable setting or comment
            $updated_lines[] = $line;
        }
    }

    // Add any new settings that were not found in the original file
    foreach ($settings_to_update as $key => $value) {
        if (in_array($key, $whitelist)) {
            $updated_lines[] = $key . '=' . $value;
        }
    }

    if (!gb_atomic_write($file_path, implode("\n", $updated_lines) . "\n", $write_detail)) {
        $error_detail = "Failed to write to .env file: " . $file_path . " (" . $write_detail . ")";
        error_log("GuardianBridge Error: " . $error_detail);
        return false;
    }
    return true;
}
function get_file_age_string($file_path) {
    if (!file_exists($file_path)) return '<span class="text-slate-500">Unknown</span>';
    $age_seconds = time() - filemtime($file_path);
    if ($age_seconds < 60) return ($gb_n = (int)$age_seconds) . ($gb_n === 1 ? ' second ago' : ' seconds ago');
    if ($age_seconds < 3600) return ($gb_n = (int)round($age_seconds / 60)) . ($gb_n === 1 ? ' minute ago' : ' minutes ago');
    return ($gb_n = (int)round($age_seconds / 3600)) . ($gb_n === 1 ? ' hour ago' : ' hours ago');
}
function get_age_string_from_timestamp($timestamp) {
    if (empty($timestamp)) return '<span class="text-slate-500">Never</span>';
    $age_seconds = time() - $timestamp;
    
    if ($age_seconds < 60) return round($age_seconds) . 's ago';
    if ($age_seconds < 3600) return round($age_seconds / 60) . 'm ago';
    if ($age_seconds < 86400) return round($age_seconds / 3600) . 'h ago';
    return round($age_seconds / 86400) . 'd ago';
}

function gb_audit_map_log($action, $target = '', $details = []) {
    global $audit_actor;
    try {
        gb_log_audit($audit_actor, 'map', $action, $target, $details);
    } catch (Throwable $e) {
        error_log('GuardianBridge Warning: failed to write map audit log: ' . $e->getMessage());
    }
}

function gb_list_auto_backup_files($backup_dir) {
    $pattern = rtrim((string)$backup_dir, "/\\") . '/guardianbridge_db_*.db';
    $paths = glob($pattern);
    if (!is_array($paths) || count($paths) === 0) {
        return [];
    }

    $files = [];
    foreach ($paths as $path) {
        if (!is_file($path) || !is_readable($path)) {
            continue;
        }
        $name = basename((string)$path);
        if (!preg_match('/^guardianbridge_db_\d{8}_\d{6}\.db$/', $name)) {
            continue;
        }
        $files[] = [
            'name' => $name,
            'path' => (string)$path,
            'mtime' => intval(@filemtime($path) ?: 0),
            'size' => intval(@filesize($path) ?: 0),
        ];
    }

    usort($files, function ($a, $b) {
        $a_mtime = intval($a['mtime'] ?? 0);
        $b_mtime = intval($b['mtime'] ?? 0);
        if ($a_mtime === $b_mtime) {
            return strcmp((string)($b['name'] ?? ''), (string)($a['name'] ?? ''));
        }
        return $b_mtime <=> $a_mtime;
    });

    return $files;
}

function gb_find_latest_db_backup($backup_dir) {
    $files = gb_list_auto_backup_files($backup_dir);
    if (count($files) === 0) {
        return '';
    }
    return (string)($files[0]['path'] ?? '');
}

function gb_resolve_auto_backup_selection($backup_dir, $selected_name) {
    $selected_name = trim((string)$selected_name);
    if ($selected_name === '') {
        return '';
    }
    $backup_dir_real = realpath($backup_dir);
    if ($backup_dir_real === false) {
        return '';
    }

    $candidate = $backup_dir_real . DIRECTORY_SEPARATOR . basename($selected_name);
    $candidate_real = realpath($candidate);
    if ($candidate_real === false || !is_file($candidate_real) || !is_readable($candidate_real)) {
        return '';
    }

    $prefix = rtrim($backup_dir_real, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (strpos($candidate_real, $prefix) !== 0) {
        return '';
    }

    if (strtolower(pathinfo($candidate_real, PATHINFO_EXTENSION)) !== 'db') {
        return '';
    }
    return $candidate_real;
}

// --- FORM PROCESSING ---
$message = '';
$error = '';

require __DIR__ . '/map-items/map_actions/ajax.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['ajax'])) {
    // 1. VERIFY CSRF TOKEN (a form too large for PHP arrives empty: say so instead)
    if (gb_post_too_large($_SERVER, $_POST, $_FILES)) {
        $error = gb_upload_error_text(UPLOAD_ERR_INI_SIZE);
    } elseif (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $error = "Invalid security token. Please refresh the page and try again.";
    } else {
        // 2. Process Actions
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

        require __DIR__ . '/map-items/map_actions/sos_chat.php';

        require __DIR__ . '/map-items/map_actions/users.php';

        require __DIR__ . '/map-items/map_actions/broadcasts.php';

        require __DIR__ . '/map-items/map_actions/settings.php';

        require __DIR__ . '/map-items/map_actions/status.php';

        require __DIR__ . '/map-items/map_actions/welfare.php';

        require __DIR__ . '/map-items/map_actions/radio.php';

        require __DIR__ . '/map-items/map_actions/maintenance.php';

        if (empty($error) && $action !== '') {
            $target = '';
            $details = [];
            if ($action === 'update_user' || $action === 'clear_user_password' || $action === 'delete_user') {
                $target = (string)($_POST['node_id'] ?? '');
            } elseif ($action === 'add_user') {
                $target = (string)($_POST['new_node_id'] ?? '');
            } elseif ($action === 'admin_clear_sos') {
                $target = (string)($_POST['node_id'] ?? '');
            } elseif ($action === 'save_broadcast_job' || $action === 'delete_broadcast_job') {
                $target = (string)($_POST['job_index'] ?? '');
            } elseif ($action === 'add_broadcast_job') {
                $target = (string)($_POST['new_broadcast_name'] ?? '');
            } elseif ($action === 'db_maintenance') {
                $target = (string)($_POST['maintenance_action'] ?? '');
            } elseif ($action === 'requeue_dead_letter_command' || $action === 'delete_dead_letter_command') {
                $target = (string)($_POST['dead_letter_id'] ?? '');
            } elseif ($action === 'clear_dead_letter_commands') {
                $target = 'all';
            } elseif ($action === 'update_auto_backup_interval') {
                $target = (string)($_POST['auto_backup_interval_hours'] ?? '');
            }
            if ($action === 'update_settings') {
                $details['settings_count'] = count($_POST['settings'] ?? []);
            }
            if (!empty($gb_audit_extra)) {
                $details = array_merge($details, $gb_audit_extra);
            }
            gb_audit_map_log($action, $target, $details);
        }
    }
}

// Post/Redirect/Get: after any action, show the result on a fresh page load. Refreshing the
// page then never repeats the action (a broadcast, a stand-down, a delete), and the admin
// comes back to the tab the action was on. (Downloads and AJAX requests exit earlier.)
$gb_stock_on = gb_stock_enabled();  // Community Stock turned off: no Stock tab at all
define('GB_MAP_TABS', array_values(array_diff(['status', 'nodes', 'sos', 'chat', 'actions', 'welfare', 'stock', 'broadcasts', 'users', 'radio', 'settings', 'help'], $gb_stock_on ? [] : ['stock'])));
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['ajax'])) {
    $gb_return_tab = (string)($_POST['return_tab'] ?? '');
    $_SESSION['gb_flash'] = ['message' => (string)$message, 'error' => (string)$error];
    $gb_target = strtok((string)($_SERVER['REQUEST_URI'] ?? 'map.php'), '?') ?: 'map.php';
    $gb_return_state = strtoupper((string)($_POST['return_state'] ?? ''));
    if (($_POST['return_view'] ?? '') === 'nwr_stations' && preg_match('/^[A-Z]{2}$/', $gb_return_state)) {
        $gb_target .= '?view=nwr_stations&state=' . $gb_return_state;  // back to the same page of the listing
    } elseif (in_array($gb_return_tab, GB_MAP_TABS, true)) {
        $gb_target .= '#' . $gb_return_tab;
    }
    header('Location: ' . $gb_target, true, 303);
    exit;
}
if ($gb_live_tab === '' && !empty($_SESSION['gb_flash']) && is_array($_SESSION['gb_flash'])) {
    // A live request must not take the result message meant for the next full page.
    $message = (string)($_SESSION['gb_flash']['message'] ?? '');
    $error = (string)($_SESSION['gb_flash']['error'] ?? '');
    unset($_SESSION['gb_flash']);
}


// --- DATA FOR DISPLAY ---
$queue_preview_limit = 25;
$dead_letter_preview_limit = 25;
$audit_preview_limit = 30;
$settings = get_env_settings($env_file, $manageable_settings);
$auto_backup_dir = $base_dir . '/AutoBackUp';
$auto_backup_files = gb_list_auto_backup_files($auto_backup_dir);
$gateway_lat = $settings['LATITUDE'] ?? 30.0000;
$gateway_lon = $settings['LONGITUDE'] ?? -90.0000;
$node_statuses = [];
$subscribers = [];
$dispatcher_jobs = get_dispatcher_jobs($dispatcher_file);
$weather_current = get_locked_json_file($weather_current_file, []);
$weather_alerts = get_locked_json_file($weather_alerts_file, []);
$weather_forecast = get_locked_json_file($weather_forecast_file, []);
$gb_cnt = [];
foreach (['chat', 'sos_closed', 'sos_active', 'email_queue', 'email_quarantine', 'dead_letters'] as $gb_k) { $gb_cnt[$gb_k] = gb_count_rows($gb_k); }
$outgoing_emails = gb_load_outgoing_emails($queue_preview_limit);
$outgoing_quarantine = gb_load_outgoing_emails_quarantine($queue_preview_limit);
$failed_dms = gb_load_failed_dm_queue($queue_preview_limit);
$command_dead_letters = gb_load_command_dead_letters($dead_letter_preview_limit);
$recent_audit_entries = gb_load_audit_logs($audit_preview_limit);
$outgoing_email_count = count($outgoing_emails);
$outgoing_quarantine_count = count($outgoing_quarantine);
$failed_dm_count = count($failed_dms);
$command_dead_letter_count = count($command_dead_letters);
$dispatcher_status = get_locked_json_file($dispatcher_status_file, null);
$dispatcher_status = is_array($dispatcher_status) ? $dispatcher_status : [];
$dispatcher_metrics = is_array($dispatcher_status['metrics'] ?? null) ? $dispatcher_status['metrics'] : [];
$weather_data_max_age_minutes = intval($settings['WEATHER_DATA_MAX_AGE_MINUTES'] ?? 120);
$weather_age_seconds = get_iso_age_seconds($weather_current['timestamp'] ?? null, $weather_current_file);
$weather_is_stale = $weather_age_seconds !== null && $weather_age_seconds > ($weather_data_max_age_minutes * 60);
$weather_age_label = format_age_string($weather_age_seconds);
$weather_station_id = $weather_current['station_id'] ?? null;
$weather_forecast_period = gb_pick_forecast_period($weather_forecast);
$weather_forecast_summary = gb_format_forecast_summary($weather_forecast_period);
$weather_sun_moon = strtolower((string)($settings['SUN_MOON_TIMES'] ?? 'True')) !== 'false' ? gb_sun_moon_items($data_dir) : [];
$db_counts = [
    'dispatcher_jobs' => count($dispatcher_jobs),
    'outgoing_emails' => count($outgoing_emails),
    'failed_dm_queue' => count($failed_dms),
];
$days_of_week = ['MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN'];
$sos_instructions_content = is_readable($sos_email_instructions_file) ? file_get_contents($sos_email_instructions_file) : '';
$active_sos_node_id = null;

$setting_descriptions = [
    'LATITUDE' => 'The geographical latitude of the gateway (e.g., 40.7128). Required for fetching accurate local weather data.',
    'LONGITUDE' => 'The geographical longitude of the gateway (e.g., -74.0060). Required for fetching accurate local weather data.',
    'LOG_LEVEL' => 'Controls logging detail. Recommended: INFO, DEBUG, WARNING, or ERROR. DEBUG is most verbose.',
    'SERVER_NAME' => 'Server identity shown by the mesh hello/hi command response.',
    'SERVER_VERSION' => 'Server software version shown by the mesh hello/hi command response.',
    'MESHTASTIC_PORT' => "Device path for the Meshtastic radio (e.g., /dev/ttyUSB0). Set to 'None' for auto-detection.",
    'EMAIL_USER' => 'The full email address for the gateway (e.g., your-gateway@example.com).',
    'EMAIL_PASS' => 'The 16-character "App Password" for the email account, not your main password.',
    'SMTP_SERVER' => 'SMTP server for outgoing emails (e.g., smtp.gmail.com).',
    'SMTP_PORT' => 'SMTP server port, typically 587 (STARTTLS).',
    'IMAP_SERVER' => 'IMAP server for incoming emails (e.g., imap.gmail.com).',
    'IMAP_PORT' => 'IMAP server port, almost always 993 for SSL/TLS.',
    'TRASH_FOLDER_NAME' => 'The exact name of the trash folder on your email server (e.g., "[Gmail]/Trash").',
    'MAX_EMAIL_BODY_LEN' => 'Maximum email body length for relays in either direction, subject to radio payload limits.',
    'STALE_NODE_MINUTES' => 'Minutes before a node is marked stale in the Live Node List.',
    'POLLING_INTERVAL_MS' => 'Status/map polling interval in milliseconds. Recommended: 5000+.',
    'CHAT_POLLING_INTERVAL_MS' => 'Chat polling interval in milliseconds. Recommended: 1000+.',
    'WEATHER_ALERT_INTERVAL_MINS' => 'How often, in minutes, to re-broadcast an ongoing NWS alert. Recommended: 15-30.',
    'WEATHER_UPDATE_INTERVAL_MINS' => 'How often, in minutes, to broadcast current weather conditions. Recommended: 30-60.',
    'WEATHER_DATA_MAX_AGE_MINUTES' => 'Max age (minutes) before weather data is marked stale or skipped.',
    'FORECAST_MORNING_SEND_TIME' => 'Time to broadcast the morning forecast (24-hour format, e.g., 07:00).',
    'FORECAST_AFTERNOON_SEND_TIME' => 'Time to broadcast the afternoon forecast (24-hour format, e.g., 16:30).',
    'SUN_MOON_TIMES' => 'Add sunrise/sunset and moonrise/moonset to the forecast broadcasts and the wx reply. Times come from the U.S. Naval Observatory, downloaded once a year for the gateway location and kept for offline use. Restart the dispatcher after changing.',
    'COMMAND_BURST_LIMIT' => 'Max commands per sender within the burst window. Set to 0 to disable burst limiting.',
    'COMMAND_BURST_WINDOW_SECONDS' => 'Burst window size in seconds for command limiting.',
    'COMMAND_COOLDOWN_SECONDS' => 'Minimum delay between accepted commands from the same sender. Set to 0 to disable.',
    'MIN_SEND_INTERVAL_SECONDS' => 'Minimum spacing between outbound mesh sends. Lower values improve responsiveness but can increase radio congestion.',
    'COMMAND_RECEIPT_TTL_HOURS' => 'Hours to retain processed command receipts for duplicate suppression. Older receipts are pruned.',
    'EMAIL_RATE_LIMIT_MAX' => 'Max inbound emails per sender within the email window. Set to 0 to disable email limiting.',
    'EMAIL_RATE_LIMIT_WINDOW_SECONDS' => 'Email rate limit window size in seconds.',
    'OUTGOING_EMAIL_QUARANTINE_MAX' => 'Max rows retained in the outgoing email quarantine table (invalid email rows).',
    'AUDIT_RETENTION_DAYS' => 'Delete audit rows older than this many days. Set to 0 to disable age-based pruning.',
    'AUDIT_MAX_ROWS' => 'Hard cap for audit rows. Oldest rows are removed when exceeded. Set to 0 to disable count-based pruning.',
    // New SOS Descriptions
    'SOS_EMAIL_ENABLED' => 'Enable email notifications for general (SOS) alerts.',
    'NOAA_SDR_ENABLED' => 'Decode NOAA Weather Radio alerts with an RTL-SDR dongle when one is attached (works without internet).',
    'NOAA_FREQUENCY_MODE' => 'auto = scan and use the strongest NOAA station; manual = always use NOAA_FREQUENCY_MHZ.',
    'NOAA_FREQUENCY_MHZ' => 'NOAA Weather Radio frequency used when a station is chosen: 162.400, 162.425, 162.450, 162.475, 162.500, 162.525 or 162.550 MHz, fine-tuned by up to 0.010 MHz in 0.001 steps.',
    'SAME_FIPS_CODES' => 'Comma-separated 6-digit SAME location codes to accept (e.g. 019163). Blank = accept every alert the station sends.',
    'ADMIN_ALERT_EMAILS' => 'Extra email addresses for gateway health notices. ADMIN-tagged subscribers with an email always receive them.',
    'ADMIN_HEARTBEAT_TIME' => 'Time (HH:MM, 24h) of the daily gateway status message to admins. Blank = 08:00, off = disabled.',
    'PUBLIC_CHANNEL_SOS_ENABLED' => 'Treat SOS, SOSM, SOSF or SOSP sent on the public channel (not as a DM to the gateway) as a real SOS.',
    'STOCK_ENABLED' => 'Community stock: members can offer, request, reserve and hand over supplies with the STOCK command.',
    'STOCK_RESERVE_HOURS' => 'Hours a reservation is held before the item is available again (default 4).',
    'STOCK_OFFER_HOURS' => 'Hours an offer is listed when the member does not say how long (default 24).',
    'STOCK_NEED_HOURS' => 'Hours a request stays open when the member does not say (default 72).',
    'STOCK_BORROW_DAYS' => 'Days after pickup that a borrowed item is due back (default 7).',
    'STOCK_MODE_TIMEOUT_MINUTES' => 'Minutes of quiet after which stock mode ends (default 10).',
    'STOCK_RESTRICTED_WORDS' => 'Comma-separated words that may not be offered or requested (e.g. firearm, ammunition, prescription).',
    'SOS_EMAIL_RECIPIENTS' => 'Comma-separated list of emails to receive general SOS alerts.',
    'SOSM_EMAIL_ENABLED' => 'Enable email notifications for Medical (SOSM) alerts.',
    'SOSM_EMAIL_RECIPIENTS' => 'Comma-separated list of emails to receive Medical SOS alerts.',
    'SOSF_EMAIL_ENABLED' => 'Enable email notifications for Fire (SOSF) alerts.',
    'SOSF_EMAIL_RECIPIENTS' => 'Comma-separated list of emails to receive Fire SOS alerts.',
    'SOSP_EMAIL_ENABLED' => 'Enable email notifications for Police (SOSP) alerts.',
    'SOSP_EMAIL_RECIPIENTS' => 'Comma-separated list of emails to receive Police SOS alerts.',
    'SOS_ACK_TIMEOUT_MINS' => 'Minutes to wait for a responder ACK before broadcasting an SOS alert network-wide.',
    'SOS_CHECKIN_INTERVAL_MINS' => 'Minutes between automated check-in pings to a user in an active SOS.',
    'SOS_CHECKIN_MAX_ATTEMPTS' => 'Number of unanswered check-in pings before escalating an SOS to "UNRESPONSIVE".',
    'TEMP_GROUP_TTL_DAYS' => 'Temporary group expiry window in days since last activity (join/leave/send). Default: 14.',
    'AUTO_BACKUP_INTERVAL_HOURS' => 'How many hours between automatic DB backups to /opt/GuardianBridge/AutoBackUp. Set to 0 to disable.'
];

// --- LIVE CARDS: one tab's current HTML for gb_live.js (read-only, no page around it) ---
// (The Radio tab has its own in-place updates: api_radio_tab.php.)
define('GB_MAP_LIVE_TABS', array_values(array_intersect(['status', 'sos', 'welfare', 'users', 'actions', 'broadcasts'], GB_MAP_TABS)));
if ($gb_live_tab !== '') {
    session_write_close();  // do not hold the session lock while rendering
    if (!in_array($gb_live_tab, GB_MAP_LIVE_TABS, true)) {
        http_response_code(404);
        exit;
    }
    $gb_wx = gb_active_weather_alerts($data_dir);  // set by the page header in a full view
    ob_start();
    require __DIR__ . '/map-items/map_tabs/' . $gb_live_tab . '.php';
    gb_live_send(ob_get_clean());
}
?>
<!DOCTYPE html>
<html lang="en" class="bg-[#131314]">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GuardianBridge Admin Panel</title>
    <link rel="icon" type="image/x-icon" href="/map-items/map-logo.ico">
    <link href="/map-items/inter-font.css" rel="stylesheet">
    <link rel="stylesheet" href="/map-items/leaflet.css"/>
    <script src="/map-items/leaflet.js"></script>    
    <script defer src="/map-items/noaa_audio.js?v=<?= @filemtime(__DIR__ . '/map-items/noaa_audio.js') ?: 1 ?>"></script>
    <script defer src="/map-items/wx_alert_popup.js?v=<?= @filemtime(__DIR__ . '/map-items/wx_alert_popup.js') ?: 1 ?>"></script>
    <?php if ($gb_stock_on): ?><script src="/map-items/stock_view.js?v=<?= @filemtime(__DIR__ . '/map-items/stock_view.js') ?: 1 ?>"></script><?php endif; ?>
    <script src="/map-items/gb_live.js?v=<?= @filemtime(__DIR__ . '/map-items/gb_live.js') ?: 1 ?>"></script>
    <style>
        body { font-family: 'Inter', sans-serif; background-color: #131314; }
        .tab-button { position: relative; transition: color 0.2s; cursor: pointer; }
        /* Readiness rows: one flowing line of text; wrapped lines line up under the text, not the dot. */
        #readiness-card p.flex { display: block; padding-left: 1.55rem; text-indent: -1.55rem; }
        #readiness-card p.flex > span { text-indent: 0; }
        /* Tailwind's base styles load later and zero select padding; the toolbar id outranks them. */
        #users-toolbar select { padding: 0.6rem 0.85rem; width: auto; }
        .tab-button.active { color: #E3E3E3; }
        .tab-button:not(.active) { color: #8E918F; }
        .tab-button.active::after { content: ''; position: absolute; bottom: -1px; left: 0; right: 0; height: 3px; background-image: 
linear-gradient(to right, #89B3F8, #A58AFB, #F485A5); }
        input[type="text"], input[type="email"], input[type="number"], input[type="time"], input[type="datetime-local"], input[type="password"], select, textarea { background-color: #1E1F20; border: 1px solid #3C4043; color: #E3E3E3; padding: 0.6rem 0.85rem; border-radius: 0.5rem; width: 100%; transition: all 0.2s; }
        input:focus, select:focus, textarea:focus { outline: none; border-color: #89B3F8; box-shadow: 0 0 0 2px rgba(137, 179, 248, 0.3); }
        input::placeholder, textarea::placeholder { color: #8E918F; }
        /* map.css (loaded later) resets textarea padding; body raises this rule above that reset. */
        body textarea { padding: 0.6rem 0.85rem; }
        input[type="checkbox"] { background-color: #3C4043; border-color: #8E918F; border-radius: 4px; }
        input[type="checkbox"]:checked { background-image: linear-gradient(to right, #89B3F8, #A58AFB); border-color: transparent; }
        .btn { padding: 9px 18px; border-radius: 8px; font-weight: 600; transition: all 0.2s; cursor: pointer; border: 1px solid transparent; }
        .btn-sm { padding: 5px 10px; font-size: 0.875rem; }
        .btn-primary { background-color: #89B3F8; color: #131314; }
        .btn-primary:hover { background-color: #A58AFB; }
        .btn-secondary { background-color: #3C4043; color: #E3E3E3; }
        .btn-secondary:hover { background-color: #525355; }
        .btn-red { background-color: #F28B82; color: #131314; }
        .btn-red:hover { background-color: #F485A5; }
        .btn-green { background-color: #81C995; color: #131314; }
        .btn-green:hover { background-color: #A5D6A7; }
        .status-ok { color: #81C995; }
        .status-fail { color: #F28B82; }
        .status-warn { color: #FDD663; }
        .status-unknown { color: #8E918F; }
        .card { background-color: #1E1F20; border-radius: 0.75rem; border: 1px solid #3C4043; }
        /* Small section heading inside a card, and label/value rows (Metrics & Queues, Actions queues). */
        .gb-subhead { font-size: 0.8rem; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: #9AA0A6; margin: 0 0 0.5rem; }
        .gb-kv { display: grid; grid-template-columns: 1fr auto; column-gap: 1.5rem; row-gap: 0.35rem; margin: 0; }
        .gb-kv dt { color: #BDC1C6; }
        .gb-kv dd { margin: 0; text-align: right; font-weight: 600; color: #F1F3F4; font-variant-numeric: tabular-nums; }
        .gb-queue-wrap + .gb-queue-wrap, [data-gb-live] + [data-gb-live] > .gb-queue-wrap { border-top: 1px solid #3C4043; }
        .gb-queue > summary { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: 0.7rem 0.25rem; cursor: pointer; color: #E3E3E3; font-weight: 500; list-style: none; }
        .gb-queue > summary::-webkit-details-marker { display: none; }
        .gb-queue > summary::before { content: "\25B8"; color: #8E918F; margin-right: 0.5rem; transition: transform 0.15s; }
        .gb-queue[open] > summary::before { transform: rotate(90deg); }
        .gb-queue > summary > span:first-child { flex: 1; }
        .gb-count { min-width: 2rem; text-align: center; padding: 0.1rem 0.55rem; border-radius: 999px; font-size: 0.85rem; font-weight: 700; background: #2D2E30; color: #9AA0A6; }
        .gb-count.gb-count-on { background: #FDD663; color: #131314; }
        /* "Add new" forms: fields in equal columns with the button at the end of the row; one column on phones. */
        .gb-add-form { display: grid; gap: 1rem; align-items: end; grid-template-columns: 1fr; }
        .gb-add-form > div > input { width: 100%; }
        @media (min-width: 900px) {
            .gb-add-form-4 { grid-template-columns: repeat(4, minmax(0, 1fr)) auto; }
            .gb-add-form-1 { grid-template-columns: minmax(0, 1fr) auto; }
        }
        .gb-queue-body { padding: 0.25rem 0.25rem 1rem 1.4rem; }
        /* "This page is not updating" warning (plain CSS so it shows even if styling fails to load). */
        #gb-stale-banner { position: sticky; top: 0; z-index: 1050; margin: 0 0 16px; padding: 10px 14px; border-radius: 8px; font-size: 15px; line-height: 1.4; color: #fff; background: #b91c1c; border: 2px solid #fecaca; box-shadow: 0 6px 24px rgba(0,0,0,0.5); }
        #gb-stale-banner[hidden] { display: none; }
        #gb-stale-banner.gb-amber { background: #92400e; border-color: #fcd34d; }
        #gb-stale-banner a { color: #fff; text-decoration: underline; font-weight: 700; margin-left: 6px; }
        
        /* Modal z-index fix */
        #dm-chat-modal, #user-edit-modal, #broadcast-edit-modal, #confirm-action-modal { z-index: 1050; }

        #map { height: 560px; border-radius: 0.75rem; border: 1px solid #3C4043; background-color: #3C4043; }
        /* Health lights under the title (map-items/health_leds.php): one strip of equal cells, like an
           instrument panel. Plain CSS so it shows even if map.css fails to load. */
        .gb-leds { display: grid; grid-template-columns: repeat(8, auto); margin: -12px 0 22px; background: #1E1F20; border: 1px solid #3C4043; border-radius: 12px; overflow: hidden; }
        .gb-led { position: relative; display: flex; flex-direction: column; align-items: flex-start; gap: 3px; min-width: 0; padding: 11px 14px 12px; background: transparent; border: 0; border-left: 1px solid #3C4043; color: inherit; text-align: left; cursor: pointer; transition: background .15s; font: inherit; }
        .gb-led:first-child { border-left: 0; }
        .gb-led:hover, .gb-led:focus-visible { background: #26282a; outline: none; }
        .gb-led:focus-visible { box-shadow: inset 0 0 0 2px #89B3F8; }
        .gb-led-label { display: flex; align-items: center; gap: 7px; max-width: 100%; color: #9AA0A6; font-size: 12px; font-weight: 500; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .gb-led-dot { width: 9px; height: 9px; border-radius: 50%; flex: none; background: #5f6368; }
        .gb-led-value { max-width: 100%; padding-left: 16px; color: #E3E3E3; font-size: 14px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .gb-led-ok .gb-led-dot { background: #34d399; box-shadow: 0 0 6px 1px rgba(52,211,153,.5); }
        .gb-led-warn .gb-led-dot { background: #fbbf24; box-shadow: 0 0 6px 1px rgba(251,191,36,.5); }
        .gb-led-warn .gb-led-value { color: #fcd34d; }
        .gb-led-bad { background: rgba(248,113,113,.08); }
        .gb-led-bad::before { content: ''; position: absolute; left: 0; right: 0; top: 0; height: 3px; background: #f87171; }
        .gb-led-bad .gb-led-dot { background: #f87171; box-shadow: 0 0 7px 2px rgba(248,113,113,.6); animation: gb-led-pulse 1.6s ease-in-out infinite; }
        .gb-led-bad .gb-led-value { color: #fca5a5; }
        .gb-led-off .gb-led-value { color: #9AA0A6; font-weight: 500; }
        .gb-leds.gb-leds-stale .gb-led { opacity: .45; }
        /* Weather radio button (map-items/noaa_audio.js) */
        .gb-radio-btn { white-space: nowrap; }
        .gb-radio-btn[data-state="playing"] { background: #1E3A2B; border-color: #81C995; color: #CEEAD6; }
        .gb-radio-btn[data-state="connecting"], .gb-radio-btn[data-state="waiting"] { background: #3A2F14; border-color: #FDD663; color: #FDE293; }
        .gb-radio-btn[data-state="resume"] { border-color: #8AB4F8; color: #D2E3FC; }
        /* "Clock may be wrong" under the lights (gb_clock_warning in health_leds.php); hidden when fine. */
        .gb-clock-warn { margin: -10px 0 22px; padding: 10px 14px 10px 40px; position: relative; border: 1px solid rgba(251,191,36,.45); border-radius: 12px; background: rgba(251,191,36,.08); color: #fde68a; font-size: 14px; line-height: 1.45; }
        .gb-clock-warn::before { content: '\23F1'; position: absolute; left: 14px; top: 9px; font-size: 16px; }
        .gb-clock-warn[hidden] { display: none; }
        /* Active weather alerts under the lights (map-items/weather_alerts.php); hidden when none. */
        .gb-wx-alerts { margin: -10px 0 22px; background: #1E1F20; border: 1px solid #3C4043; border-radius: 12px; padding: 10px 14px; }
        .gb-wx-alerts[hidden] { display: none; }
        .gb-wx-title { font-size: 12px; font-weight: 600; letter-spacing: .03em; text-transform: uppercase; color: #FDD663; margin-bottom: 6px; }
        .gb-wx-stale { margin-left: 8px; font-weight: 500; text-transform: none; letter-spacing: 0; color: #9AA0A6; }
        .gb-wx-alerts ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; }
        .gb-wx { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 10px; padding: 6px 10px; border-left: 4px solid #FDD663; border-radius: 6px; background: rgba(253,214,99,.07); }
        .gb-wx-bad { border-left-color: #F28B82; background: rgba(242,139,130,.10); }
        .gb-wx-warn { border-left-color: #FCAD70; background: rgba(252,173,112,.08); }
        .gb-wx-event { font-weight: 700; color: #E3E3E3; }
        .gb-wx-until { color: #E3E3E3; font-size: 14px; }
        .gb-wx-src { font-size: 11px; padding: 1px 6px; border-radius: 999px; background: #3C4043; color: #C4C7C5; }
        .gb-wx-headline { flex-basis: 100%; font-size: 13px; color: #9AA0A6; }
        .gb-wx-link { background: none; border: 0; padding: 0; color: inherit; font: inherit; text-align: left; text-decoration: underline dotted rgba(227,227,227,.45); text-underline-offset: 3px; cursor: pointer; }
        .gb-wx-link:hover { color: #FDD663; }  /* page not updating: the lights may be out of date */
        .gb-sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
        @keyframes gb-led-pulse { 50% { box-shadow: 0 0 2px 0 rgba(248,113,113,.3); } }
        @media (prefers-reduced-motion: reduce) { .gb-led-bad .gb-led-dot { animation: none; } }
        @media (max-width: 1300px) { .gb-leds { grid-template-columns: repeat(4, minmax(0, 1fr)); } .gb-led:nth-child(4n+1) { border-left: 0; } .gb-led:nth-child(n+5) { border-top: 1px solid #3C4043; } }
        .gb-led-short { display: none; }
        .gb-setting-group + .gb-setting-group { border-top: 1px solid #3C4043; padding-top: 1.5rem; }
        /* Settings: the Save button stays in view, with how many changes are not saved yet. */
        .gb-savebar { position: sticky; bottom: 0; z-index: 20; margin: 2rem -1.5rem 0; padding: 0.85rem 1.5rem;
            display: flex; align-items: center; justify-content: space-between; gap: 1rem;
            background: rgba(30, 31, 32, 0.96); border-top: 1px solid #3C4043; border-bottom: 1px solid #3C4043; backdrop-filter: blur(4px); }
        .gb-savebar.gb-dirty { border-top-color: #FDD663; }
        .gb-savebar.gb-dirty #settings-dirty-note { color: #FDD663; font-weight: 600; }
        /* Phones: tables marked gb-stack show each row as a labelled card instead of being cut off. */
        @media (max-width: 760px) {
            table.gb-stack, table.gb-stack tbody, table.gb-stack tr, table.gb-stack td { display: block; width: 100%; min-width: 0 !important; }
            table.gb-stack thead { display: none; }
            table.gb-stack tr { border: 1px solid #3C4043; border-radius: 10px; margin: 0 0 10px; padding: 6px 10px; }
            table.gb-stack td { position: relative; padding: 4px 0 !important; border: 0 !important; text-align: left !important; background: none !important; }
            table.gb-stack td[data-label] { padding-left: 34% !important; min-height: 1.6em; }
            table.gb-stack td[data-label]::before { content: attr(data-label); position: absolute; left: 0; top: 5px; width: 32%; color: #9AA0A6; font-family: Inter, system-ui, sans-serif; font-size: 12px; font-weight: 500; text-transform: none; letter-spacing: 0; }
            table.gb-stack td:empty { display: none; }
            .overflow-x-auto:has(> table.gb-stack) { overflow: visible; }
            .card > .flex.justify-between { flex-wrap: wrap; gap: 0.75rem; }  /* card titles keep their width; buttons go below */
        }
        /* Phones: one compact title row and a 4 x 2 grid of lights, so the page starts near the top. */
        @media (max-width: 760px) {
            .gb-leds { grid-template-columns: repeat(4, minmax(0, 1fr)); margin: -8px 0 14px; }
            .gb-wx-alerts { margin: -6px 0 14px; padding: 8px 10px; }
            .gb-led { border-left: 1px solid #3C4043; padding: 7px 7px 8px; gap: 2px; }
            .gb-led:nth-child(4n+1) { border-left: 0; }
            .gb-led:nth-child(n+5) { border-top: 1px solid #3C4043; }
            .gb-led-label { font-size: 11px; gap: 5px; }
            .gb-led-long { display: none; } .gb-led-short { display: inline; }
            .gb-led-value { font-size: 12px; line-height: 1.25; white-space: normal; overflow-wrap: anywhere; }
            .gb-header { flex-wrap: nowrap !important; margin-bottom: 1rem !important; gap: 0.5rem !important; }
            .gb-header img { height: 2.25rem; width: 2rem; }
            .gb-header h1 { font-size: 1.15rem !important; line-height: 1.5rem !important; white-space: nowrap; }
            .gb-header p { display: none; }
            .gb-header .btn { padding: 0.35rem 0.7rem; font-size: 0.8rem; }
            .gb-radio-btn .gb-radio-label { display: none; }  /* phone: icon only; state shows by colour */
            /* Title shrinks (never under the buttons): the buttons keep their size. */
            .gb-header > div:first-child { gap: 0.5rem !important; min-width: 0; }
            .gb-header > div:first-child > div { min-width: 0; }
            .gb-header h1 { font-size: 1.05rem !important; overflow: hidden; text-overflow: ellipsis; }
            .gb-header > div:last-child { flex-shrink: 0; gap: 0.35rem !important; }
        }
        .tab-count { display: inline-block; margin-left: 6px; padding: 1px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #3C4043; color: #E3E3E3; vertical-align: middle; }
        .leaflet-popup-content-wrapper, .leaflet-popup-tip { background: #1E1F20; color: #E3E3E3; border: 1px solid #525355; box-shadow: 0 3px 14px rgba(0,0,0,0.4); }
        .leaflet-tile-pane { filter: none; }
        .map-node-label { background-color: rgba(30, 31, 32, 0.8); color: #E3E3E3; border: 1px solid #525355; padding: 2px 5px; border-radius: 4px; white-space: nowrap; }
        .popup-hr { border-color: #3C4043; margin-top: 6px; margin-bottom: 6px; }
        .ops-notes-editor { margin-top: 8px; }
        .ops-notes-input {
            width: 100%;
            min-height: 78px;
            resize: vertical;
            background-color: #131314;
            border: 1px solid #3C4043;
            color: #E3E3E3;
            border-radius: 6px;
            padding: 0.5rem 0.6rem;
            font-size: 0.8rem;
            line-height: 1.35;
        }
        .ops-notes-input:focus {
            outline: none;
            border-color: #89B3F8;
            box-shadow: 0 0 0 2px rgba(137, 179, 248, 0.2);
        }
        .ops-notes-actions {
            margin-top: 6px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .ops-notes-save-btn {
            border: 1px solid #3C4043;
            background: #2a2b2d;
            color: #E3E3E3;
            border-radius: 6px;
            padding: 0.25rem 0.6rem;
            font-size: 0.75rem;
            cursor: pointer;
        }
        .ops-notes-save-btn:hover { background: #34363a; }
        .ops-notes-save-btn:disabled { opacity: 0.65; cursor: default; }
        .ops-notes-status { font-size: 0.75rem; color: #8E918F; }
        .ops-notes-status.ok { color: #81C995; }
        .ops-notes-status.err { color: #F28B82; }

        /* --- Chat Theme (Restored) --- */
        #chat-messages-container, #dm-chat-messages-container { display: flex; flex-direction: column; gap: 0.75rem; }
        .message { max-width: 80%; padding: 0.35rem 1rem; border-radius: 0.75rem; position: relative; border: 1px solid transparent; 
}
        .message-incoming { align-self: flex-start; border-top-left-radius: 0; border-left: 3px solid #89B3F8; background: linear-gradient(135deg, rgba(137, 179, 248, 0.1), rgba(137, 179, 248, 0.03)); border-color: rgba(137, 179, 248, 0.15); }
        .message-outgoing { align-self: flex-end; border-bottom-right-radius: 0; border-right: 3px solid #A58AFB; background: linear-gradient(135deg, rgba(165, 138, 251, 0.1), rgba(165, 138, 251, 0.03)); border-color: rgba(165, 138, 251, 0.15); }
        .message-system { align-self: center; max-width: 90%; text-align: center; background: rgba(227, 227, 227, 0.05); border: 1px 
dashed #525355; color: #8E918F; font-size: 0.9rem; font-style: italic; padding: 0.5rem 1rem; }
        .message-content { word-break: break-word; white-space: pre-wrap; line-height: 1.3; }
        .message-meta { font-size: 0.75rem; line-height: 1.1; color: #8E918F; margin-top: 0.2rem; }
        .message-username { font-weight: 600; line-height: 1.1; margin-bottom: 0.2rem; }
        .message-incoming .message-username { color: #89B3F8; }
        .message-outgoing .message-username { color: #A58AFB; }

        /* --- SOS BANNER --- */
        @keyframes flash-red { 0%, 100% { background-color: #dc2626; } 50% { background-color: #ef4444; } }
        #sos-banner { animation: flash-red 1s infinite; }
        /* Tab row: one line that scrolls sideways when it does not fit (phones), never wider than the page. */
        .gb-tabs { display: flex; flex-wrap: nowrap; overflow-x: auto; overflow-y: hidden; scrollbar-width: thin; -webkit-overflow-scrolling: touch; }
        .gb-tabs .tab-button { flex: 0 0 auto; white-space: nowrap; }
        .gb-tabs .tab-button.active::after { bottom: 0; }
        #sos-banner { max-width: 100vw; box-sizing: border-box; }
        #sos-banner-text { min-width: 0; overflow-wrap: anywhere; }
        @media (max-width: 640px) {
            .gb-header { flex-wrap: wrap; gap: 0.75rem; margin-bottom: 1.5rem; }
            .gb-header h1 { font-size: 1.6rem; line-height: 2rem; }
            .gb-tabs .tab-button { padding-left: 0.9rem; padding-right: 0.9rem; }
            .card { padding: 1rem; }
            code, p, li, dd { overflow-wrap: anywhere; }
            select, input, textarea { max-width: 100%; }
            #sos-banner { font-size: 0.95rem; }
        }
        /* Styles for content loaded from help.html */
        .help-content h2 { font-size: 1.5rem; font-weight: bold; color: #E3E3E3; border-bottom: 1px solid #3C4043; padding-bottom: 0.5rem; margin-top: 2rem; }
        .help-content h3 { font-size: 1.25rem; font-weight: bold; color: #E3E3E3; margin-top: 1.5rem; }
        .help-content h4 { font-size: 1.1rem; font-weight: bold; color: #89B3F8; margin-top: 1.5rem; }
        .help-content ul { list-style-type: disc; padding-left: 2rem; }
        .help-content ol { list-style-type: decimal; padding-left: 2rem; }
        .help-content li { margin-bottom: 0.5rem; }
        .help-content code { background-color: #3C4043; color: #F485A5; padding: 0.2rem 0.4rem; border-radius: 4px; font-family: monospace; }
        .help-content pre { background-color: #131314; border: 1px solid #3C4043; padding: 1rem; border-radius: 0.5rem; overflow-x: auto; }
        .help-content pre code { background-color: transparent; padding: 0; }
        .help-content table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
        .help-content th, .help-content td { border: 1px solid #3C4043; padding: 0.75rem; text-align: left; }
        .help-content th { background-color: #2a2b2d; }
        .help-content a { color: #89B3F8; text-decoration: none; }
        .help-content a:hover { text-decoration: underline; }
    </style>
    <link rel="stylesheet" href="/map-items/map.css?v=<?= intval(@filemtime(__DIR__ . '/map-items/map.css')) ?>"><!-- after the page styles, where the Tailwind runtime it replaces put its rules; built by scripts/build_map_css.mjs -->
</head>
<body class="text-slate-300 p-4 md:p-8">
    <?php if ($is_default_admin_password): ?>
        <div class="bg-yellow-500/10 border border-yellow-500/20 text-yellow-300 px-4 py-3 rounded-lg mb-6 text-center">
            <strong>Security warning:</strong> The admin password is still the default. Update it in <code class="bg-yellow-400/10 text-yellow-200 px-1 py-0.5 rounded text-sm">.env</code>.
        </div>
    <?php endif; ?>
    <div id="sos-banner" style="display: none;" class="fixed top-0 left-0 w-full text-white text-center p-3 z-[1100] font-bold text-lg flex justify-between items-center">
        <span id="sos-banner-text" class="flex-grow text-center"></span>
        <button id="sos-banner-close" class="text-white text-3xl font-bold px-4 leading-none">&times;</button>
    </div>
    
    <div class="max-w-7xl mx-auto">
        <div id="gb-stale-banner" role="alert" hidden></div>
        <header class="gb-header mb-10 flex justify-between items-center">
            <div class="flex items-center gap-4">
                <img src="/map-items/map-logo.png" alt="Gateway Logo" class="h-14 w-12">
                <div>
                    <h1 class="text-4xl font-bold bg-gradient-to-r from-blue-400 via-purple-400 to-red-400 bg-clip-text text-transparent">GuardianBridge Control</h1>
                    <p class="text-slate-400 mt-1">Administrator Panel for GuardianBridge</p>
                </div>
            </div>
            <div class="flex items-center gap-2">
                <button type="button" class="btn btn-secondary gb-radio-btn" data-gb-radio aria-pressed="false"><span aria-hidden="true">&#128251;</span> <span class="gb-radio-label">Weather radio</span></button>
                <a href="?logout=true" class="btn btn-secondary">Logout</a>
            </div>
        </header>
        <?php $gb_leds = gb_health_leds($data_dir, $dispatcher_status, gb_gateway_maintenance($data_dir)); ?>
        <nav class="gb-leds" id="gb-health-leds" aria-label="System health"><?= gb_health_leds_html($gb_leds) ?></nav>
        <?php $gb_clock = gb_clock_warning($dispatcher_status); ?>
        <div class="gb-clock-warn" id="gb-clock-warning" role="alert"<?= $gb_clock !== '' ? '' : ' hidden' ?>><?= htmlspecialchars($gb_clock, ENT_QUOTES, 'UTF-8') ?></div>
        <?php $gb_wx = gb_active_weather_alerts($data_dir); ?>
        <section class="gb-wx-alerts" id="gb-active-alerts" aria-label="Active weather alerts" aria-live="polite"<?= $gb_wx['alerts'] ? '' : ' hidden' ?>><?= gb_active_weather_alerts_html($gb_wx) ?></section>

        <?php if ($message): ?>
            <div class="bg-green-500/10 border border-green-500/20 text-green-300 px-4 py-3 rounded-lg relative mb-6 flex justify-between items-start" role="alert">
                <div><?= htmlspecialchars($message) ?></div>
                <button class="ml-4 -mt-1 -mr-1 text-2xl text-green-300/60 hover:text-green-300" onclick="this.parentElement.style.display='none'">&times;</button>
            </div>
        <?php endif; ?>
        <?php if ($error): ?>
            <div class="bg-red-500/10 border border-red-500/20 text-red-300 px-4 py-3 rounded-lg relative mb-6 flex justify-between items-start" role="alert">
                <div><?= htmlspecialchars($error) ?></div>
                <button class="ml-4 -mt-1 -mr-1 text-2xl text-red-300/60 hover:text-red-300" onclick="this.parentElement.style.display='none'">&times;</button>
            </div>
        <?php endif; ?>

        <div class="gb-tabs border-b border-slate-700/50 mb-6" role="tablist">
            <?php /* Incident (Status, SOS, Nodes, Chat), people (Welfare, Users, Stock, Broadcasts), admin (Actions, Radio, Settings, Help). */ ?>
            <a data-tab="status" class="tab-button py-3 px-6 font-medium active">Status</a>
            <?php $gb_active_sos_count = 0; try { $gb_active_sos_count = count(gb_load_active_sos_logs()); } catch (Throwable $e) { error_log('GuardianBridge MAP: active SOS count failed: ' . $e->getMessage()); } ?>
            <a data-tab="sos" class="tab-button py-3 px-6 font-medium" id="sos-tab-button">SOS<span id="sos-tab-badge" class="ml-2 inline-block bg-red-600 text-white text-xs font-bold rounded-full px-2 py-0.5 align-middle animate-pulse"<?= $gb_active_sos_count > 0 ? '' : ' style="display: none;"' ?>><?= intval($gb_active_sos_count) ?></span></a>
            <a data-tab="nodes" class="tab-button py-3 px-6 font-medium" id="nodes-tab-button">Nodes<span id="nodes-tab-count" class="tab-count" hidden></span></a>
            <a data-tab="chat" class="tab-button py-3 px-6 font-medium">Chat</a>
            <a data-tab="welfare" class="tab-button py-3 px-6 font-medium">Welfare</a>
            <a data-tab="users" class="tab-button py-3 px-6 font-medium">Users</a>
            <?php if ($gb_stock_on): ?><a data-tab="stock" class="tab-button py-3 px-6 font-medium">Stock</a><?php endif; ?>
            <a data-tab="broadcasts" class="tab-button py-3 px-6 font-medium">Broadcasts</a>
            <a data-tab="actions" class="tab-button py-3 px-6 font-medium">Actions</a>
            <a data-tab="radio" class="tab-button py-3 px-6 font-medium">Radio</a>
            <a data-tab="settings" class="tab-button py-3 px-6 font-medium">Settings</a>
            <a data-tab="help" class="tab-button py-3 px-6 font-medium">Help/About</a>
        </div>

        <main>
<?php require __DIR__ . '/map-items/map_tabs/status.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/nodes.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/sos.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/chat.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/actions.php'; ?>
<?php if ($gb_stock_on): ?>
<?php require __DIR__ . '/map-items/map_tabs/stock.php'; ?>
<?php endif; ?>
<?php require __DIR__ . '/map-items/map_tabs/broadcasts.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/users.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/welfare.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/radio.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/settings.php'; ?>
<?php require __DIR__ . '/map-items/map_tabs/help.php'; ?>
        </main>
        
        <footer class="mt-12 pt-6 border-t border-slate-700/50 text-center text-sm text-slate-500">
            <p>
                GuardianBridge Admin Panel | Revision: <?= htmlspecialchars($revision) ?>
            </p>
            <p class="mt-2">
                Copyright © 2025&ndash;<?php echo date('Y'); ?> Robert Kolbasowski. Free software under the GNU General Public License v3 or later (see LICENSE).
            </p>
        </footer>
    </div>

<div id="dm-chat-modal" class="fixed inset-0 bg-black/70 items-center justify-center" style="display: none;">
    <div class="card w-full max-w-2xl h-[80vh] flex flex-col mx-4">
        <h2 id="dm-chat-title" class="text-xl font-bold text-slate-100 p-4 border-b border-slate-700/50 flex justify-between items-center">
            <span class="font-mono">Direct Chat</span>
            <div class="flex items-center gap-2">
                <button type="button" id="dm-chat-user-btn" class="btn btn-secondary btn-sm" disabled>User</button>
                <button type="button" id="close-dm-modal-btn" class="text-slate-400 hover:text-white text-3xl leading-none">&times;</button>
            </div>
        </h2>
        <div id="dm-chat-window" class="flex-grow p-4 overflow-y-auto">
            <div class="space-y-4" id="dm-chat-messages-container">
            </div>
        </div>
        <div class="p-4 border-t border-slate-700/50">
            <form id="dm-chat-form" onsubmit="return false;">
                <input type="hidden" id="dm-target-node-id-input">
                <div class="flex items-center gap-2">
                    <textarea id="dm-chat-textarea" rows="2" placeholder="Send a direct message..." class="flex-grow resize-none"></textarea>
                    <button type="button" id="dm-chat-bell-btn" class="btn btn-secondary">Bell</button>
                    <button type="submit" id="dm-chat-send-btn" class="btn btn-primary">Send</button>
                </div>
            </form>
        </div>
    </div>
</div>

<div id="user-edit-modal" class="fixed inset-0 bg-black/70 items-center justify-center" style="display: none;">
    <div class="card w-full max-w-4xl max-h-[90vh] flex flex-col mx-4">
        <h2 id="user-modal-title" class="text-xl font-bold text-slate-100 p-4 border-b border-slate-700/50 flex justify-between items-center">
            <span class="font-mono">Edit User</span>
            <button id="close-user-modal-btn" class="text-slate-400 hover:text-white text-3xl leading-none">&times;</button>
        </h2>
        <div class="p-6 overflow-y-auto">
            <form id="user-edit-form" method="POST">
                <input type="hidden" name="action" value="update_user">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                <input type="hidden" name="node_id" value="">
                
                <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-x-6 gap-y-5">
                    <div>
                        <label for="name">Username</label>
                        <input type="text" name="name" id="name" required>
                    </div>
                    <div>
                        <label for="full_name">Full Name</label>
                        <input type="text" name="full_name" id="full_name">
                    </div>
                    <div>
                        <label for="user_role">Assigned Role</label>
                        <select name="role" id="user_role">
                            <option value="">Not Set</option>
                            <option value="CLIENT">CLIENT (Default Repeater)</option>
                            <option value="CLIENT_MUTE">CLIENT_MUTE (No Repeat)</option>
                            <option value="ROUTER">ROUTER (Fixed Repeater)</option>
                            <option value="REPEATER">REPEATER (Legacy Repeater)</option>
                        </select>
                    </div>
                    <div>
                        <label for="email">Email</label>
                        <input type="email" name="email" id="email">
                    </div>
                    <div>
                        <label for="phone_1">Phone 1</label>
                        <input type="text" name="phone_1" id="phone_1">
                    </div>
                    <div>
                        <label for="phone_2">Phone 2</label>
                        <input type="text" name="phone_2" id="phone_2">
                    </div>
                    
                    <div class="lg:col-span-2"></div> 
                    <div class="lg:col-span-2">
                        <label for="address_street">Street Address</label>
                        <input type="text" name="address_street" id="address_street">
                    </div>
                    <div>
                        <label for="address_city">City</label>
                        <input type="text" name="address_city" id="address_city">
                    </div>
                    <div class="grid grid-cols-2 gap-4">
                        <div>
                            <label for="address_state">State</label>
                            <input type="text" name="address_state" id="address_state">
                        </div>
                        <div>
                            <label for="address_zip">Zip Code</label>
                            <input type="text" name="address_zip" id="address_zip">
                        </div>
                    </div>
                    <div>
                        <label for="address_lat">Address Lat</label>
                        <input type="text" name="address_lat" id="address_lat" class="font-mono text-sm" placeholder="e.g., 40.7128">
                    </div>
                    <div>
                        <label for="address_lon">Address Lon</label>
                        <input type="text" name="address_lon" id="address_lon" class="font-mono text-sm" placeholder="e.g., -74.0060">
                    </div>
                    <div class="lg:col-span-2 md:col-span-2">
                        <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer">
                            <input type="checkbox" name="use_address_coords" id="use_address_coords">
                            Use address coordinates for map display
                        </label>
                        <p id="address-coords-warning" class="text-xs text-slate-500 mt-1">Enter both address coordinates to enable.</p>
                    </div>
                    <div class="lg:col-span-2 md:col-span-2">
                        <label for="notes">Notes</label>
                        <textarea name="notes" id="notes" rows="4" class="font-mono text-sm"></textarea>
                    </div>
                    <div class="lg:col-span-2 md:col-span-2">
                        <label for="ops_notes">Ops Notes</label>
                        <textarea name="ops_notes" id="ops_notes" rows="4" class="font-mono text-sm"></textarea>
                    </div>
                    <div class="lg:col-span-2 md:col-span-2">
                        <label for="poc_info">Emergency Point of Contact / Next of Kin</label>
                        <textarea name="poc_info" id="poc_info" rows="4" class="font-mono text-sm"></textarea>
                    </div>
                    
                    <div class="lg:col-span-4 md:col-span-2">
                        <label for="tags">Tags (comma-separated)</label>
                        <input type="text" id="tags" name="tags" placeholder="CERT, MEDICAL, TEAMLEAD" class="font-mono text-sm">
                    </div>
                    
                    <div class="lg:col-span-4 md:col-span-2">
                        <label for="sos_notify">SOS Notify (comma-separated names, node IDs, or emails)</label>
                        <input type="text" id="sos_notify" name="sos_notify" placeholder="e.g., responder-team@example.com, !a1b2c3d4, Bob" class="font-mono text-sm">
                    </div>

                    <div class="lg:col-span-2 md:col-span-2">
                        <label for="password">Login Password (leave blank to keep)</label>
                        <input type="password" id="password" name="password">
                    </div>
                    <div class="lg:col-span-2 md:col-span-2">
                        <label for="password_confirm">Confirm Password</label>
                        <input type="password" id="password_confirm" name="password_confirm">
                    </div>
                    
                    <div class="lg:col-span-4 md:col-span-2">
                        <label>Subscriptions & Permissions</label>
                        <div class="flex flex-wrap gap-x-6 gap-y-2 mt-2 p-3 bg-black/20 rounded-md">
                            <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer"><input type="checkbox" name="alerts"> NWS Alerts</label>
                            <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer"><input type="checkbox" name="weather"> Weather Reports</label>
                            <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer"><input type="checkbox" name="scheduled_daily_forecast"> Daily Forecast</label>
                            <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer"><input type="checkbox" name="email_send"> Email Send</label>
                            <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer"><input type="checkbox" name="email_receive"> Email Receive</label>
                            <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer"><input type="checkbox" name="emailbroadcast"> Email Broadcast</label>
                            <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer"><input type="checkbox" name="node_tag_send"> Node Tag Send</label>
                        </div>
                    </div>
                    
                    <div class="lg:col-span-4 md:col-span-2 pt-4 mt-4 border-t border-slate-700/50">
                        <label class="text-red-400 font-bold">Administrative Actions</label>
                        <div class="mt-2 p-3 bg-red-900/20 rounded-md">
                            <label class="flex items-center gap-2 font-normal text-red-300 cursor-pointer">
                                <input type="checkbox" name="blocked" class="h-4 w-4">
                                Block User (Ignore all commands from this node)
                            </label>
                        </div>
                    </div>
                </div>
            </form>
        </div>
            <div class="p-4 border-t border-slate-700/50 bg-slate-800/20 flex justify-between items-center">
                <button type="button" id="close-user-modal-btn-footer" class="btn btn-secondary">Close</button>
            <div class="flex items-center gap-4">
                <form id="user-modal-delete-form" method="POST">
                    <input type="hidden" name="action" value="delete_user">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                    <input type="hidden" name="node_id" value="">
                    <button type="submit" class="btn btn-red">Delete User</button>
                </form>
                <form id="clear-user-password-form" method="POST">
                    <input type="hidden" name="action" value="clear_user_password">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                    <input type="hidden" name="node_id" value="">
                    <button type="submit" class="btn btn-red">Clear Password</button>
                </form>
                <button type="submit" form="user-edit-form" class="btn btn-green">Save Changes</button>
            </div>
        </div>
    </div>
</div>

<div id="broadcast-edit-modal" class="fixed inset-0 bg-black/70 items-center justify-center" style="display: none;">
    <div class="card w-full max-w-4xl max-h-[90vh] flex flex-col mx-4">
        <h2 id="broadcast-modal-title" class="text-xl font-bold text-slate-100 p-4 border-b border-slate-700/50 flex justify-between 
items-center">
            <span>Edit Broadcast</span>
            <button id="close-broadcast-modal-btn" class="text-slate-400 hover:text-white text-3xl leading-none">&times;</button>
        </h2>
        <div class="p-6 overflow-y-auto">
            <form id="broadcast-edit-form" method="POST" class="space-y-4">
                <input type="hidden" name="action" value="save_broadcast_job">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                <input type="hidden" name="job_index" value="">
                
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                        <label>Broadcast Name</label>
                        <input type="text" name="name" required>
                    </div>
                    <div>
                        <label>Interval (minutes)</label>
                        <input type="number" name="interval_mins" value="60" min="1" required>
                    </div>
                </div>
                
                <div>
                    <label>Broadcast Content</label>
                    <textarea name="content" rows="3" required></textarea>
                </div>

                <div class="pt-2">
                    <label class="flex items-center gap-2 font-normal text-slate-400 cursor-pointer">
                        <input type="checkbox" name="with_bell" value="true" class="w-auto h-4 w-4">
                        Bell (Prepend alert with audible bell character)
                    </label>
                </div>

                <div class="pt-4 mt-4 border-t border-slate-700/50">
                    <label class="flex items-center gap-2 font-semibold text-slate-300 cursor-pointer">
                        <input type="checkbox" name="enabled" value="true" class="h-4 w-4">
                        Enable this broadcast job
                    </label>
                    <p class="text-sm text-slate-500 mt-1 pl-6">The dispatcher will ignore this job unless this box is checked.</p>
                </div>
                
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
                    <div>
                        <label>Job Type</label>
                        <select name="job_type" class="job-type-selector">
                            <option value="recurring">Recurring Day/Time</option>
                            <option value="event">Specific Date/Time Event</option>
                        </select>
                    </div>
                </div>

                <div class="recurring-fields space-y-3">
                    <div>
                        <label>Days of Week</label>
                        <div class="flex flex-wrap gap-x-4 gap-y-2 mt-2 p-3 bg-black/20 rounded-md">
                        <?php foreach ($days_of_week as $day): ?>
                            <label class="flex items-center gap-2 font-normal text-slate-400"><input type="checkbox" name="days[]" value="<?= $day ?>" class="w-auto h-4 w-4"> <?= 
$day ?></label>
                        <?php endforeach; ?>
                        </div>
                    </div>
                    <div class="grid grid-cols-2 gap-4">
                        <div><label>Start Time</label><input type="time" name="start_time"></div>
                        <div><label>Stop Time</label><input type="time" name="stop_time"></div>
                    </div>
                </div>

                <div class="event-fields space-y-2">
                    <div class="grid grid-cols-2 gap-4">
                        <div><label>Start Date & Time</label><input type="datetime-local" name="start_datetime"></div>
                        <div><label>Stop Date & Time</label><input type="datetime-local" name="stop_datetime"></div>
                    </div>
                </div>
            </form>
        </div>
        <div class="p-4 border-t border-slate-700/50 bg-slate-800/20 flex justify-between items-center">
            <button type="button" id="close-broadcast-modal-btn-footer" class="btn btn-secondary">Close</button>
            <div class="flex items-center gap-4">
                <form id="broadcast-modal-delete-form" method="POST">
                    <input type="hidden" name="action" value="delete_broadcast_job">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
                    <input type="hidden" name="job_index" value="">
                    <button type="submit" class="btn btn-red">Delete Job</button>
                </form>
                <button type="submit" form="broadcast-edit-form" class="btn btn-green">Save Changes</button>
            </div>
        </div>
    </div>
</div>

<div id="confirm-action-modal" class="fixed inset-0 bg-black/70 items-center justify-center" style="display: none;">
    <div class="card w-full max-w-md mx-4">
        <div class="p-6">
            <h2 class="text-2xl font-bold text-slate-100 mb-4">Confirm Your Action</h2>
            <p id="confirm-modal-text" class="text-slate-300 mb-6">Are you sure you wish to proceed?</p>
        </div>
        <div class="p-4 border-t border-slate-700/50 bg-slate-800/20 flex justify-end items-center gap-4">
            <button type="button" id="confirm-modal-cancel-btn" class="btn btn-secondary">Cancel</button>
            <button type="button" id="confirm-modal-confirm-btn" class="btn btn-red">Confirm</button>
        </div>
    </div>
</div>

<?php require __DIR__ . '/map-items/map_script.php'; ?>
</body>
</html>
