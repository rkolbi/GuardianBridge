<?php
// Operator overrides for community stock (MAP and MOP). The dispatcher carries them out and
// tells the people involved by mesh. POST: csrf_token, op, item_id.
header('Content-Type: application/json');
require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../gb_session.php';
if (!gb_stock_enabled()) {  // Community Stock turned off: this endpoint does not exist
    http_response_code(404);
    exit;
}
gb_session_start();

$is_map_admin = isset($_SESSION['map_loggedin']) && $_SESSION['map_loggedin'] === true;
$is_mop_operator = isset($_SESSION['mop_loggedin']) && $_SESSION['mop_loggedin'] === true;
if (!$is_map_admin && !$is_mop_operator) {
    header('HTTP/1.1 403 Forbidden');
    die(json_encode(['success' => false, 'message' => 'Authentication required.']));
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('HTTP/1.1 405 Method Not Allowed');
    die(json_encode(['success' => false, 'message' => 'POST required.']));
}
$token = (string)($_POST['csrf_token'] ?? '');
if ($token === '' || empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $token)) {
    header('HTTP/1.1 403 Forbidden');
    die(json_encode(['success' => false, 'message' => 'Invalid security token. Reload the page.']));
}
$panel = (string)($_POST['panel'] ?? '') === 'mop' && $is_mop_operator ? 'mop' : ($is_map_admin ? 'map' : 'mop');
$actor = $panel === 'mop'
    ? trim((string)($_SESSION['operator_user'] ?? $_SESSION['operator_name'] ?? 'operator'))
    : 'admin';
session_write_close();

$labels = ['remove' => 'removed', 'release' => 'reservation cancelled', 'claim' => 'marked picked up', 'return' => 'marked returned', 'lost' => 'closed as not returned'];
$op = (string)($_POST['op'] ?? '');
$item_id = intval($_POST['item_id'] ?? 0);
if (!isset($labels[$op]) || $item_id < 1) {
    echo json_encode(['success' => false, 'message' => 'Invalid stock action.']);
    exit;
}
$command = [
    'command' => 'stock_admin', 'op' => $op, 'item_id' => $item_id,
    'requested_by_panel' => $panel, 'requested_by_actor' => $actor, 'requested_at' => gmdate('c'),
];
$result = null;
if (!gb_enqueue_command_job($command, $panel . '.php:stock', '', 5, $result)) {
    echo json_encode(['success' => false, 'message' => 'Could not queue the stock action. Check the dispatcher.']);
    exit;
}
try {
    gb_log_audit($actor, $panel, 'stock_admin', '#' . $item_id, ['op' => $op]);
} catch (Throwable $e) {
    error_log('GuardianBridge Warning: stock audit failed: ' . $e->getMessage());
}
// Wait briefly for the dispatcher's answer (it picks up panel actions every half second): it
// may refuse (already returned, not reserved, stock turned off) and then nothing was changed.
$receipt = null;
$deadline = microtime(true) + 6.0;
while (microtime(true) < $deadline) {
    try {
        $stmt = gb_db()->prepare('SELECT status, details_json FROM command_receipts WHERE command_id = ? LIMIT 1');
        $stmt->execute([(string)($result['command_id'] ?? '')]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($row && ($row['status'] ?? '') !== 'retrying') {
            $receipt = $row;
            break;
        }
    } catch (Throwable $e) {
        error_log('GuardianBridge Warning: stock receipt check failed: ' . $e->getMessage());
    }
    usleep(300000);
}
if ($receipt === null) {
    echo json_encode(['success' => true, 'pending' => true,
        'message' => "#{$item_id}: sent to the dispatcher, not confirmed yet. The list updates when it is done."]);
    exit;
}
$details = json_decode((string)($receipt['details_json'] ?? ''), true);
$details = is_array($details) ? $details : [];
if (($receipt['status'] ?? '') === 'interrupted') {
    echo json_encode(['success' => false,
        'message' => "#{$item_id}: the dispatcher restarted while doing this. Check the list before repeating it."]);
    exit;
}
if (($receipt['status'] ?? '') !== 'processed' || empty($details['ok'])) {
    $why = trim((string)($details['result'] ?? $details['exception'] ?? ''));
    echo json_encode(['success' => false,
        'message' => "#{$item_id} not changed" . ($why !== '' ? ": {$why}" : '.')]);
    exit;
}
echo json_encode(['success' => true, 'message' => "#{$item_id} {$labels[$op]}. The people involved are told by mesh."]);
