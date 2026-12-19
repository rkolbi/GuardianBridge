<?php
// GuardianBridge - api_dispatcher_service.php
// The Settings tab's "Dispatcher service" card, fetched while a restart runs so it updates in
// place. MAP administrators only.

header('Content-Type: application/json');
header('Cache-Control: no-store');
require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../gb_session.php';
gb_session_start();
if (!isset($_SESSION['map_loggedin']) || $_SESSION['map_loggedin'] !== true) {
    http_response_code(403);
    die(json_encode(['error' => 'Authentication required.']));
}
require_once __DIR__ . '/dispatcher_service_card.php';

$csrf_token = (string)($_SESSION['csrf_token'] ?? '');
session_write_close();
[$html, $live] = gb_dispatcher_service_card('/opt/GuardianBridge/data', $csrf_token);
echo json_encode(['html' => $html, 'live' => $live]);
