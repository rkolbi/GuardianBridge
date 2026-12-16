<?php
// GuardianBridge - sign-in protection shared by MAP (map.php) and MOP (mop.php).
// Failed sign-ins are counted per user and per address (db.php login_failures table); after
// GB_LOGIN_MAX_ATTEMPTS failures within GB_LOGIN_LOCKOUT_SECONDS that user or address must wait.
// A database problem never blocks signing in: it is logged and the counts read as zero.
// Each panel keeps its own password checks; $panel ('map' or 'mop') keeps their counts apart.

const GB_LOGIN_MAX_ATTEMPTS = 5;
const GB_LOGIN_LOCKOUT_SECONDS = 300;

function gb_login_client_ip() {
    $ip = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    if ($ip === '') {
        $ip = 'unknown';
    }
    return substr($ip, 0, 64);
}

/** Run a login_failures call; on a database error log it (labelled per panel) and carry on. */
function gb_login_safely($panel, $what, callable $call, $fallback = null) {
    try {
        return $call();
    } catch (Throwable $e) {
        error_log("GuardianBridge Warning [{$panel} login {$what}]: " . $e->getMessage());
        return $fallback;
    }
}

/** The "Too many failed attempts" message if this user or address is locked out, else ''. */
function gb_login_lockout_message($panel, $principal, $client_ip, $now = null) {
    $now = $now ?? time();
    $empty = ['count' => 0, 'oldest' => 0];
    $remaining_seconds = 0;
    $locked_out = false;
    foreach ([$principal, '__ANY__'] as $who) {
        $stats = gb_login_safely($panel, 'stats', function () use ($panel, $who, $client_ip) {
            return gb_get_recent_login_failure_stats($panel, $who, $client_ip, GB_LOGIN_LOCKOUT_SECONDS);
        }, $empty);
        if ($stats['count'] >= GB_LOGIN_MAX_ATTEMPTS) {
            $locked_out = true;
        }
        if (!empty($stats['oldest'])) {
            $remaining_seconds = max($remaining_seconds, ($stats['oldest'] + GB_LOGIN_LOCKOUT_SECONDS) - $now);
        }
    }
    if (!$locked_out) {
        return '';
    }
    $remaining = max(1, intval(ceil($remaining_seconds / 60)));
    return "Too many failed attempts. Try again in {$remaining} minute(s).";
}

function gb_login_failed($panel, $principal, $client_ip, $now = null) {
    $now = $now ?? time();
    foreach ([$principal, '__ANY__'] as $who) {
        gb_login_safely($panel, 'record', function () use ($panel, $who, $client_ip, $now) {
            gb_record_login_failure($panel, $who, $client_ip, $now);
        });
    }
    gb_login_safely($panel, 'prune', function () { gb_prune_login_failures(); });
}

function gb_login_succeeded($panel, $principal, $client_ip) {
    foreach ([$principal, '__ANY__'] as $who) {
        gb_login_safely($panel, 'clear', function () use ($panel, $who, $client_ip) {
            gb_clear_login_failures($panel, $who, $client_ip);
        });
    }
    gb_login_safely($panel, 'prune', function () { gb_prune_login_failures(); });
}
