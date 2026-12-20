<?php
// GuardianBridge - api_get_dashboard.php (v1.6.0)

header('Content-Type: application/json');
require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../gb_session.php';
require_once __DIR__ . '/gateway_maintenance.php';
require_once __DIR__ . '/health_leds.php';
require_once __DIR__ . '/weather_alerts.php';
require_once __DIR__ . '/sun_moon.php';
gb_session_start();
$gb_perf_start = microtime(true);
register_shutdown_function(function () use ($gb_perf_start) {
    $elapsed_ms = (microtime(true) - $gb_perf_start) * 1000;
    if ($elapsed_ms >= 750) {
        error_log(sprintf('GuardianBridge Perf: api_get_dashboard %.1fms', $elapsed_ms));
    }
});

$is_map_admin = isset($_SESSION['map_loggedin']) && $_SESSION['map_loggedin'] === true;
$is_mop_operator = isset($_SESSION['mop_loggedin']) && $_SESSION['mop_loggedin'] === true;
if (!$is_map_admin && !$is_mop_operator) {
    header('HTTP/1.1 403 Forbidden');
    die(json_encode(['error' => 'Authentication required.']));
}

header('Cache-Control: private, no-cache, must-revalidate');
header('Vary: Cookie');
$if_none_match = trim((string)($_SERVER['HTTP_IF_NONE_MATCH'] ?? ''));
$cache_file = '/opt/GuardianBridge/data/api_dashboard_cache.json';
$cache_ttl_seconds = 2;

function gb_dashboard_api_read_cache($path, $ttl_seconds) {
    if (!is_readable($path)) {
        return null;
    }
    $mtime = @filemtime($path);
    if (!$mtime || (time() - intval($mtime)) > max(0, intval($ttl_seconds))) {
        return null;
    }
    $raw = @file_get_contents($path);
    if (!is_string($raw) || trim($raw) === '') {
        return null;
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        return null;
    }
    $etag = trim((string)($decoded['etag'] ?? ''));
    $payload_json = $decoded['payload_json'] ?? null;
    if ($etag === '' || !is_string($payload_json) || $payload_json === '') {
        return null;
    }
    return [
        'etag' => $etag,
        'payload_json' => $payload_json,
    ];
}

function gb_dashboard_api_write_cache($path, $etag, $payload_json) {
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0775, true);
    }
    if (!is_dir($dir)) {
        return;
    }
    $payload = [
        'etag' => (string)$etag,
        'payload_json' => (string)$payload_json,
        'created_at' => time(),
    ];
    try {
        $suffix = bin2hex(random_bytes(3));
    } catch (Throwable $e) {
        $suffix = substr(sha1(uniqid('', true) . microtime(true)), 0, 6);
    }
    $tmp = $path . '.tmp.' . getmypid() . '.' . $suffix;
    $ok = @file_put_contents($tmp, json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    if ($ok === false) {
        @unlink($tmp);
        return;
    }
    if (!@rename($tmp, $path)) {
        @unlink($tmp);
    }
}

function gb_dashboard_api_etag_matches($if_none_match, $etag) {
    $raw = trim((string)$if_none_match);
    if ($raw === '') {
        return false;
    }
    if ($raw === '*') {
        return true;
    }
    $parts = explode(',', $raw);
    foreach ($parts as $part) {
        $candidate = trim($part);
        if ($candidate === $etag || $candidate === ('W/' . $etag)) {
            return true;
        }
    }
    return false;
}

$cached = gb_dashboard_api_read_cache($cache_file, $cache_ttl_seconds);
if (is_array($cached)) {
    header('ETag: ' . $cached['etag']);
    if (gb_dashboard_api_etag_matches($if_none_match, $cached['etag'])) {
        http_response_code(304);
        exit;
    }
    echo $cached['payload_json'];
    exit;
}

// --- CONFIGURATION & FILE PATHS ---
$base_dir = '/opt/GuardianBridge';
$data_dir = $base_dir . '/data';
$dispatcher_status_file = $data_dir . '/dispatcher_status.json';
$weather_fetcher_lastrun_file = $data_dir . '/weather_fetcher.lastrun';
$email_processor_lastrun_file = $data_dir . '/email_processor.lastrun';
$weather_current_file = $data_dir . '/weather_current.json';
$weather_alerts_file = $data_dir . '/nws_alerts.json'; // Corrected filename
$weather_forecast_file = $data_dir . '/weather_forecast.json';
$env_file = $base_dir . '/.env';

// --- HELPER FUNCTIONS ---
function get_locked_json_file($file_path, $default_value = null) {
    if (!is_readable($file_path)) return $default_value;
    $fp = @fopen($file_path, 'r');
    if (!$fp) return $default_value;
    $data = $default_value;
    if (flock($fp, LOCK_SH)) {
        $content = stream_get_contents($fp);
        flock($fp, LOCK_UN);
        if ($content !== false && !empty(trim($content))) {
            $decoded = json_decode($content, true);
            if (json_last_error() === JSON_ERROR_NONE) {
                $data = $decoded;
            }
        }
    }
    fclose($fp);
    return $data;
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

function get_env_value($file_path, $key, $default_value = null) {
    if (!is_readable($file_path)) return $default_value;
    $lines = file($file_path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || (strlen($line) > 0 && $line[0] === '#')) continue;
        if (strpos($line, '=') === false) continue;
        [$k, $v] = explode('=', $line, 2);
        if (trim($k) === $key) {
            $v = trim($v);
            $v = trim($v, "\"'");
            return $v;
        }
    }
    return $default_value;
}

function get_file_age_string($file_path) {
    if (!file_exists($file_path)) return 'Never';
    $age_seconds = time() - filemtime($file_path);
    if ($age_seconds < 60) return ($gb_n = (int)$age_seconds) . ($gb_n === 1 ? ' second ago' : ' seconds ago');
    if ($age_seconds < 3600) return ($gb_n = (int)round($age_seconds / 60)) . ($gb_n === 1 ? ' minute ago' : ' minutes ago');
    return ($gb_n = (int)round($age_seconds / 3600)) . ($gb_n === 1 ? ' hour ago' : ' hours ago');
}

// --- DATA GATHERING ---
$dispatcher_status = get_locked_json_file(
    $dispatcher_status_file,
    ['radio_connected' => false, 'runtime' => [], 'metrics' => [], 'alerts' => []]
);
$last_update_iso = trim((string)($dispatcher_status['last_update'] ?? ''));
$last_update_age_seconds = get_iso_age_seconds($last_update_iso, $dispatcher_status_file);
$dispatcher_active = ($last_update_age_seconds !== null && $last_update_age_seconds <= 120);
$metrics = is_array($dispatcher_status['metrics'] ?? null) ? $dispatcher_status['metrics'] : [];
$status_alerts = is_array($dispatcher_status['alerts'] ?? null) ? $dispatcher_status['alerts'] : [];
$normalized_alerts = [];
foreach ($status_alerts as $entry) {
    if (!is_array($entry)) {
        continue;
    }
    $level = strtolower(trim((string)($entry['level'] ?? 'warn')));
    if ($level !== 'critical' && $level !== 'warn' && $level !== 'info') {
        $level = 'warn';
    }
    $code = trim((string)($entry['code'] ?? 'general'));
    $message = trim((string)($entry['message'] ?? ''));
    if ($message === '') {
        continue;
    }
    $normalized_alerts[] = [
        'level' => $level,
        'code' => $code,
        'message' => $message,
    ];
}
if (!$dispatcher_active) {
    $age_label = ($last_update_age_seconds === null) ? 'unknown' : (string)$last_update_age_seconds;
    $normalized_alerts[] = [
        'level' => 'critical',
        'code' => 'dispatcher_stale',
        'message' => "Dispatcher status is stale (age: {$age_label}s).",
    ];
}

$runtime_last_error = (is_array($dispatcher_status['runtime']['last_error'] ?? null))
    ? $dispatcher_status['runtime']['last_error']
    : null;
$latest_exception = '';
$latest_exception_source = '';
$latest_exception_timestamp = '';
if ($runtime_last_error) {
    $latest_exception = trim((string)($runtime_last_error['message'] ?? ''));
    $latest_exception_source = trim((string)($runtime_last_error['source'] ?? ''));
    $latest_exception_timestamp = trim((string)($runtime_last_error['timestamp'] ?? ''));
}
$weather_current = get_locked_json_file($weather_current_file, ['temperature_f' => 'N/A', 'humidity' => 'N/A']);
$weather_alerts = get_locked_json_file($weather_alerts_file, []);
$gb_wx = gb_active_weather_alerts($data_dir);
$weather_forecast = get_locked_json_file($weather_forecast_file, []);
$weather_data_max_age_minutes = intval(get_env_value($env_file, 'WEATHER_DATA_MAX_AGE_MINUTES', 120));
$weather_age_seconds = get_iso_age_seconds($weather_current['timestamp'] ?? null, $weather_current_file);
$weather_is_stale = $weather_age_seconds !== null && $weather_age_seconds > ($weather_data_max_age_minutes * 60);
$weather_age_label = format_age_string($weather_age_seconds);
$weather_station_id = $weather_current['station_id'] ?? null;
$weather_forecast_period = gb_pick_forecast_period($weather_forecast);
$weather_forecast_summary = gb_format_forecast_summary($weather_forecast_period);
$weather_sun_moon = strtolower((string)get_env_value($env_file, 'SUN_MOON_TIMES', 'True')) !== 'false'
    ? gb_sun_moon_items($data_dir) : [];
$weather_forecast_period_name = trim((string)($weather_forecast_period['name'] ?? ''));
$sos_log = gb_load_recent_sos_logs(10);
$active_sos_entries = gb_load_active_sos_logs();

$active_sos_list = [];
foreach ($active_sos_entries as $entry) {
    if (!empty($entry['active'])) {
        $active_sos_list[] = [
            'incident_id' => intval($entry['id']),
            'node_id' => $entry['node_id'] ?? 'N/A',
            'sos_type' => $entry['sos_type'] ?? 'SOS',
            'user_name' => $entry['user_info']['name'] ?? 'Unknown',
            'timestamp' => $entry['timestamp'] ?? ''
        ];
    }
}
$active_sos_node_id = '';
if (!empty($active_sos_list)) {
    $active_sos_node_id = (string)($active_sos_list[0]['node_id'] ?? '');
}

// --- READINESS (from the dispatcher's health snapshot) ---
$gb_h = is_array($dispatcher_status['health'] ?? null) ? $dispatcher_status['health'] : [];
$gb_cov = is_array($gb_h['responder_coverage'] ?? null) ? $gb_h['responder_coverage'] : [];
$gb_em = is_array($gb_h['email'] ?? null) ? $gb_h['email'] : [];
$readiness = [
    'details' => gb_readiness_details($dispatcher_status, $dispatcher_active, $data_dir),
    'available' => !empty($gb_h) && $dispatcher_active,
    'stale' => !empty($gb_h) && !$dispatcher_active,  // only old readings: not shown as current
    'internet' => (string)($gb_h['internet'] ?? 'unknown'),
    'radio_last_rx_age_seconds' => !empty($gb_h['radio_last_rx']) ? get_iso_age_seconds($gb_h['radio_last_rx'], null) : null,
    'radio_rx_alert' => !empty($gb_h['radio_rx_alert']),
    'noaa_state' => (string)(($gb_h['noaa_receiver']['state'] ?? '') ?: 'unknown'),
    'noaa_no_station' => (($gb_h['noaa_receiver']['state'] ?? '') === 'listening' && ($gb_h['noaa_receiver']['signal'] ?? null) === 'none'),
    'responder_coverage' => $gb_cov,
    'responder_stale_hours' => intval($gb_h['responder_stale_hours'] ?? 6),
    'email_configured' => !empty($gb_em['configured']),
    'email_failing' => intval($gb_em['send_failures'] ?? 0) > 0 || intval($gb_em['receive_failures'] ?? 0) > 0
        || intval($gb_em['oldest_waiting_mins'] ?? 0) >= 30,
    'unsent_messages' => intval($gb_h['unsent_messages'] ?? 0),
    'sos_ack_timeout_mins' => max(1, intval(get_env_value($env_file, 'SOS_ACK_TIMEOUT_MINS', 5))),
];

// --- WELFARE CHECK (latest; view-only for operators) ---
$welfare = null;
$gb_wf = function_exists('gb_load_welfare_view') ? gb_load_welfare_view() : null;
if (is_array($gb_wf) && (empty($gb_wf['closed_at']) || (time() - intval($gb_wf['closed_at'])) < 12 * 3600)) {
    $gb_wf_ids = array_map(function ($r) { return (string)$r['node_id']; }, $gb_wf['responses']);
    $gb_wf_subs = $gb_wf_ids ? gb_load_subscribers_by_ids($gb_wf_ids) : [];
    $gb_wf_status = gb_load_node_statuses();
    $counts = ['ok' => 0, 'help' => 0, 'pending' => 0];
    $people = [];
    foreach ($gb_wf['responses'] as $r) {
        $st = (string)$r['status'];
        $counts[$st] = ($counts[$st] ?? 0) + 1;
        if ($st === 'ok' || $st === 'resolved') { continue; }  // operators need the ones still at risk
        $nid = (string)$r['node_id'];
        $ns = $gb_wf_status[$nid] ?? [];
        $sub = $gb_wf_subs[$nid] ?? [];
        $people[] = [
            'node_id' => $nid,
            'name' => trim((string)($sub['full_name'] ?? '')) ?: trim((string)($sub['name'] ?? '')) ?: $nid,
            'status' => $st,
            'phone' => (string)($sub['phone_1'] ?? ''),
            'last_heard' => isset($ns['lastHeard']) && is_numeric($ns['lastHeard']) ? intval($ns['lastHeard']) : null,
            'latitude' => $ns['latitude'] ?? null,
            'longitude' => $ns['longitude'] ?? null,
        ];
    }
    usort($people, function ($a, $b) { return strcmp($a['status'], $b['status']); });  // help before pending
    $welfare = [
        'id' => intval($gb_wf['id']),
        'open' => empty($gb_wf['closed_at']),
        'started_at' => intval($gb_wf['started_at']),
        'counts' => $counts,
        'people' => $people,
    ];
}

// --- BUILD THE RESPONSE ARRAY ---
$response = [
    'system_health' => [
        'dispatcher_active' => $dispatcher_active,
        // not known while the dispatcher is not running: its last reading may be hours old
        'radio_connected' => $dispatcher_active ? !empty($dispatcher_status['radio_connected']) : null,
        'dispatcher_restart_count' => intval($metrics['service_restart_count'] ?? 0),
        'dispatcher_result' => trim((string)($metrics['service_result'] ?? 'unknown')),
        'dispatcher_exec_status' => trim((string)($metrics['service_exec_status'] ?? 'n/a')),
        'dispatcher_exec_code' => trim((string)($metrics['service_exec_code'] ?? 'n/a')),
        'dispatcher_sub_state' => trim((string)($metrics['service_sub_state'] ?? 'unknown')),
        'dispatcher_last_update_age_seconds' => $last_update_age_seconds,
        // planned downtime (radio firmware update, restart from MAP), so the panels can say why
        'gateway_maintenance' => gb_gateway_maintenance($data_dir),
        'dispatcher_last_exception' => $latest_exception,
        'dispatcher_last_exception_source' => $latest_exception_source,
        'dispatcher_last_exception_time' => $latest_exception_timestamp,
        'alerts' => $normalized_alerts,
        'weather_fetcher_ok' => (file_exists($weather_fetcher_lastrun_file) && (time() - filemtime($weather_fetcher_lastrun_file)) < 1800),
        'weather_fetcher_last_run' => get_file_age_string($weather_fetcher_lastrun_file),
        'email_processor_ok' => (file_exists($email_processor_lastrun_file) && (time() - filemtime($email_processor_lastrun_file)) < 600),
        'email_processor_last_run' => get_file_age_string($email_processor_lastrun_file),
    ],
    'weather_info' => [
        'temperature_f' => (string)($weather_current['temperature_f'] ?? 'N/A'),
        'humidity' => (string)($weather_current['humidity'] ?? 'N/A'),
        // Expired alerts left in the file are not shown (same rule as the dispatcher).
        'active_alert' => $gb_wx['alerts']
            ? $gb_wx['alerts'][0]['headline'] . (count($gb_wx['alerts']) > 1 ? ' (+' . (count($gb_wx['alerts']) - 1) . ' more)' : '')
            : 'No active alerts.',
        'active_alerts' => array_column($gb_wx['alerts'], 'headline'),
        'forecast_summary' => $weather_forecast_summary,
        'forecast_period' => $weather_forecast_period_name,
        'sun_moon' => $weather_sun_moon,
        'last_update' => $weather_age_label,
        'stale' => $weather_is_stale,
        'station_id' => $weather_station_id
    ],
    'sos_log' => array_slice($sos_log, 0, 10),
    'active_sos_list' => $active_sos_list,
    'active_sos_node_id' => $active_sos_node_id,
    'metrics' => $metrics,
    'metrics_stale' => !$dispatcher_active,
    'readiness' => $readiness,
    'welfare' => $welfare,
    // the health lights under MAP's title, decided by the same function as the first paint
    'weather_alerts_active' => $gb_wx,
    'leds' => gb_health_leds($data_dir, $dispatcher_status, gb_gateway_maintenance($data_dir)),
    'clock_warning' => gb_clock_warning($dispatcher_status),
];

// --- OUTPUT JSON ---
$response_json = json_encode($response, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
if (!is_string($response_json)) {
    $response_json = json_encode([
        'system_health' => [],
        'weather_info' => [],
        'sos_log' => [],
        'active_sos_list' => [],
        'active_sos_node_id' => '',
        'metrics' => [],
    ]);
}
$etag = '"' . sha1($response_json) . '"';
header('ETag: ' . $etag);
if (gb_dashboard_api_etag_matches($if_none_match, $etag)) {
    http_response_code(304);
    exit;
}
gb_dashboard_api_write_cache($cache_file, $etag, $response_json);
echo $response_json;
?>
