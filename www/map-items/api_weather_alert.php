<?php
/**
 * GuardianBridge: full details of one active weather alert, for the alert popup in MAP and MOP.
 *
 * GET ?key=<16 hex> (the key each alert carries in the dashboard feed, see weather_alerts.php).
 * MAP or MOP sign-in required. Answers JSON: {"ok": true, "alert": {...}} or {"ok": false, "error": ...}.
 * NWS alerts come with their full text; NOAA Weather Radio (SAME) alerts only with what the radio sends.
 *
 * Copyright (C) 2025-2026 Robert Kolbasowski
 * This program is free software: you can redistribute it and/or modify it under the terms of the GNU
 * General Public License as published by the Free Software Foundation, either version 3 of the License,
 * or (at your option) any later version. See LICENSE.
 */
require_once __DIR__ . '/../gb_session.php';
gb_session_start();
$is_map_admin = isset($_SESSION['map_loggedin']) && $_SESSION['map_loggedin'] === true;
$is_mop_operator = isset($_SESSION['mop_loggedin']) && $_SESSION['mop_loggedin'] === true;
session_write_close();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
if (!$is_map_admin && !$is_mop_operator) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Sign in required.']);
    exit;
}

require_once __DIR__ . '/weather_alerts.php';
$data_dir = '/opt/GuardianBridge/data';
$alert = gb_weather_alert_detail($data_dir, (string)($_GET['key'] ?? ''));
if ($alert === null) {
    http_response_code(404);
    echo json_encode(['ok' => false, 'error' => 'This alert is no longer active.']);
    exit;
}
echo json_encode(['ok' => true, 'alert' => $alert], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
