<?php
// GuardianBridge - api_radio_tab.php
// The Radio tab's parts (results, auto-undo, summary, firmware, settings), fetched by the tab so
// it updates in place without page reloads. MAP administrators only.

header('Content-Type: application/json');
header('Cache-Control: no-store');
require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../gb_session.php';
gb_session_start();
if (!isset($_SESSION['map_loggedin']) || $_SESSION['map_loggedin'] !== true) {
    http_response_code(403);
    die(json_encode(['error' => 'Authentication required.']));
}
require_once __DIR__ . '/radio_fw_card.php';
require_once __DIR__ . '/radio_tab.php';
require_once __DIR__ . '/nwr_stations.php';  // NOAA part: likely station for a channel

$data_dir = '/opt/GuardianBridge/data';
$csrf_token = (string)($_SESSION['csrf_token'] ?? '');
session_write_close();  // do not hold the session lock while polling

$radio = gb_radio_status($data_dir);
[$fw_html, $fw_live, $installed] = gb_radio_firmware_card($data_dir, $radio, $csrf_token);
$parts = ['firmware' => $fw_html];
foreach (['top', 'summary', 'identity', 'backups', 'channels', 'settings'] as $name) {
    $parts[$name] = call_user_func('gb_radio_part_' . $name, $radio, $data_dir, $csrf_token);
}
$parts['noaa'] = gb_radio_part_noaa($data_dir);
echo json_encode([
    'parts' => $parts,
    'live' => $fw_live || gb_radio_tab_busy($data_dir, $radio),
    'firmware_version' => $installed,
]);
