<?php
/**
 * Live NOAA Weather Radio audio for the MAP/MOP "Weather radio" button (map-items/noaa_audio.js).
 *
 *   api_noaa_audio.php?status=1   JSON: receiver state and station, for the button's label
 *   api_noaa_audio.php            MP3 stream (audio/mpeg) from the receiver (noaa_audio.py)
 *
 * MAP or MOP sign-in required. The session is released before streaming, so a long listen
 * never blocks the page's other requests.
 */
require_once __DIR__ . '/../gb_session.php';
gb_session_start();

$is_map_admin = isset($_SESSION['map_loggedin']) && $_SESSION['map_loggedin'] === true;
$is_mop_operator = isset($_SESSION['mop_loggedin']) && $_SESSION['mop_loggedin'] === true;
session_write_close();
if (!$is_map_admin && !$is_mop_operator) {
    http_response_code(403);
    header('Content-Type: application/json');
    die(json_encode(['error' => 'Authentication required.']));
}

$data_dir = '/opt/GuardianBridge/data';
$socket_path = $data_dir . '/noaa_audio.sock';
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

if (isset($_GET['status'])) {
    $status = [];
    $raw = @file_get_contents($data_dir . '/same_receiver_status.json');
    if ($raw !== false) {
        $decoded = json_decode($raw, true);
        $status = is_array($decoded) ? $decoded : [];
    }
    $state = (string)($status['state'] ?? 'unknown');
    $freq = $status['frequency_mhz'] ?? null;
    $updated = isset($status['updated_at']) ? strtotime((string)$status['updated_at']) : false;
    $fresh = $updated !== false && (time() - $updated) < 180;  // the receiver writes at least every minute
    $reasons = [
        'listening' => '',
        'scanning' => 'finding the strongest station (about 30 seconds)',
        'absent' => 'no RTL-SDR dongle attached',
        'disabled' => 'NOAA receiver turned off (Radio tab)',
        'error' => 'receiver error: ' . (string)($status['error'] ?? 'unknown'),
        'stopped' => 'receiver not running',
    ];
    $playable = $fresh && $state === 'listening' && file_exists($socket_path);
    if ($fresh && $state === 'listening' && !$playable) {
        $reasons['listening'] = 'live audio is turned off on the gateway (NOAA_AUDIO_ENABLED)';
    }
    header('Content-Type: application/json');
    echo json_encode([
        'playable' => $playable,
        'state' => $fresh ? $state : 'not running',
        'frequency' => is_numeric($freq) ? sprintf('%.3f', (float)$freq) : null,
        'reason' => $playable ? '' : ($fresh ? ($reasons[$state] ?? $state) : 'receiver not running'),
        'no_station' => $fresh && $state === 'listening' && (($status['signal'] ?? null) === 'none'),
    ]);
    exit;
}

$sock = @stream_socket_client('unix://' . $socket_path, $errno, $errstr, 3);
if (!$sock) {
    http_response_code(503);
    header('Content-Type: text/plain');
    die('Weather radio audio is not available.');
}

// Stream as it arrives: no output buffering or compression in the way.
@ini_set('zlib.output_compression', '0');
if (function_exists('apache_setenv')) {
    @apache_setenv('no-gzip', '1');
}
while (ob_get_level() > 0) {
    ob_end_clean();
}
set_time_limit(0);
ignore_user_abort(false);
header('Content-Type: audio/mpeg');
header('X-Accel-Buffering: no');

stream_set_timeout($sock, 5);
$last_data = time();
while (!connection_aborted()) {
    $chunk = fread($sock, 8192);
    if ($chunk === false) {
        break;
    }
    if ($chunk === '') {
        if (feof($sock)) {
            break;  // receiver closed it (restart, too many listeners): the page reconnects
        }
        if (time() - $last_data > 30) {
            break;  // no audio for 30 s (station change, receiver restarting): let the page retry
        }
        continue;
    }
    $last_data = time();
    echo $chunk;
    flush();
}
fclose($sock);
