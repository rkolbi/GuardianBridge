<?php
// Community stock for the MAP Stock tab and the MOP Stock panel (read-only, login required).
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
    die(json_encode(['error' => 'Authentication required.']));
}
session_write_close();
header('Cache-Control: private, no-cache, must-revalidate');
header('Vary: Cookie');

$view = gb_load_stock_view();
if ($view === null) {
    echo json_encode(['ready' => false, 'generated_at' => time()]);
    exit;
}

$names = [];
try {
    foreach (gb_load_subscribers() as $nid => $sub) {
        $names[$nid] = trim((string)($sub['name'] ?? ''));
    }
} catch (Throwable $e) { }
$who = function ($nid) use ($names) {
    $nid = (string)$nid;
    if ($nid === '') { return ''; }
    if ($nid === 'system') { return 'automatic'; }
    if (strpos($nid, 'MAP:') === 0) { return 'Operator (' . substr($nid, 4) . ')'; }
    return !empty($names[$nid]) ? $names[$nid] . ' (' . $nid . ')' : $nid;
};
$now = time();
$int = function ($v) { return $v === null || $v === '' ? null : intval($v); };

$offers = [];
foreach ($view['offers'] as $row) {
    $reserved = $row['status'] === 'reserved';
    $offers[] = [
        'id' => intval($row['id']), 'description' => $row['description'], 'type' => $row['offer_type'],
        'location' => $row['location_label'], 'notes' => $row['notes'], 'status' => $row['status'],
        'owner' => $who($row['owner_node_id']), 'holder' => $reserved ? $who($row['reserver_node_id']) : '',
        'hold_until' => $reserved ? $int($row['expires_at']) : null,
        'hold_ending' => $reserved && intval($row['expires_at']) - $now <= 1800,
        'listed_until' => $int($row['available_until']), 'created_at' => $int($row['created_at']),
    ];
}
$borrowed = [];
foreach ($view['borrowed'] as $row) {
    $borrowed[] = [
        'id' => intval($row['id']), 'description' => $row['description'], 'location' => $row['location_label'],
        'owner' => $who($row['owner_node_id']), 'holder' => $who($row['reserver_node_id']),
        'picked_up' => $int($row['claimed_at']), 'due' => $int($row['return_by']),
        'overdue' => !empty($row['return_by']) && intval($row['return_by']) < $now,
    ];
}
$needs = [];
foreach ($view['needs'] as $row) {
    $needs[] = [
        'id' => intval($row['id']), 'description' => $row['description'], 'location' => $row['location_label'],
        'requester' => $who($row['owner_node_id']), 'open_until' => $int($row['available_until']), 'created_at' => $int($row['created_at']),
    ];
}
$history = [];
foreach ($view['history'] as $row) {
    $history[] = [
        'at' => intval($row['created_at']), 'id' => intval($row['stock_item_id']), 'description' => (string)($row['description'] ?? ''),
        'kind' => (string)($row['kind'] ?? ''), 'action' => str_replace('_', ' ', (string)$row['action']),
        'by' => $who($row['actor']),
    ];
}
$c = $view['counts'];
echo json_encode([
    'ready' => true,
    'generated_at' => $now,
    'counts' => [
        'available' => intval($c['offer:available'] ?? 0),
        'reserved' => intval($c['offer:reserved'] ?? 0),
        'borrowed' => count($borrowed),
        'overdue' => count(array_filter($borrowed, function ($b) { return $b['overdue']; })),
        'needs' => intval($c['need:open'] ?? 0),
        'handed_over' => intval($c['offer:claimed'] ?? 0) + intval($c['offer:returned'] ?? 0) + intval($c['offer:lost'] ?? 0),
        'fulfilled' => intval($c['need:fulfilled'] ?? 0),
    ],
    'offers' => $offers,
    'borrowed' => $borrowed,
    'needs' => $needs,
    'history' => $history,
    'can_act' => true,
]);
