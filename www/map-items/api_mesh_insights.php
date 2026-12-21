<?php
header('Content-Type: application/json');
header('Cache-Control: no-store');
require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../gb_session.php';
require_once __DIR__ . '/mesh_insights.php';
gb_session_start();
$admin = ($_SESSION['map_loggedin'] ?? false) === true;
$operator = ($_SESSION['mop_loggedin'] ?? false) === true;
if (!$admin && !$operator) { http_response_code(403); exit(json_encode(['error'=>'Authentication required.'])); }
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!$admin || !isset($_POST['csrf_token'], $_SESSION['csrf_token']) ||
        !hash_equals($_SESSION['csrf_token'], (string)$_POST['csrf_token'])) {
        http_response_code(403); exit(json_encode(['error'=>'Authorization failed.']));
    }
    $node = (string)($_POST['node_id'] ?? '');
    if (!preg_match('/^![0-9a-fA-F]{8}$/D', $node)) {
        http_response_code(400); exit(json_encode(['error'=>'Invalid node ID.']));
    }
    $result = null;
    $ok = gb_enqueue_command_job(['command'=>'mesh_trace','node_id'=>$node], 'map.php:mesh_trace', '', 1, $result);
    if (!$ok) http_response_code(503);
    exit(json_encode($ok ? ['queued'=>true] : ['error'=>'Could not queue trace.']));
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET') { http_response_code(405); exit; }
// Operators receive observations only. Message bodies remain restricted to administrators.
$data = gb_mesh_insights($admin);
$data['can_trace'] = $admin;
if (!$admin) unset($data['history']);
echo json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
