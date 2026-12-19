<?php
/**
 * Panel login sessions for MAP, MOP and their data feeds.
 *
 * Debian's session cleanup job deletes PHP sessions after 24 minutes idle, which logged admins
 * out mid-incident. Panel sessions are kept in their own folder (not touched by that job) and
 * expire after GB_SESSION_IDLE_SECONDS without any request. MOP polls every few seconds, so an
 * open operator screen never expires. If the folder is missing, PHP's default is used.
 */
const GB_SESSION_DIR = '/var/lib/guardianbridge/sessions';
const GB_SESSION_IDLE_SECONDS = 12 * 3600;

function gb_session_start() {
    // Every panel page and endpoint starts here: tell browsers never to show it inside another
    // site's frame (a hidden frame could trick a signed-in admin into clicking buttons).
    if (!headers_sent()) {
        header('X-Frame-Options: DENY');
        header("Content-Security-Policy: frame-ancestors 'none'");
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: same-origin');
    }
    if (session_status() === PHP_SESSION_ACTIVE) {
        return true;
    }
    // Login cookie: not readable by page scripts, not sent on requests from other sites, and
    // only session ids this server issued are accepted. (No "secure" flag: panels run on HTTP.)
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    if (is_dir(GB_SESSION_DIR) && is_writable(GB_SESSION_DIR)) {
        ini_set('session.save_path', GB_SESSION_DIR);
        ini_set('session.gc_maxlifetime', (string)GB_SESSION_IDLE_SECONDS);
        ini_set('session.gc_probability', '1');   // PHP removes expired panel sessions itself
        ini_set('session.gc_divisor', '200');
    }
    if (!session_start()) {
        return false;
    }
    // A changed or removed operator password ends every session issued with the old hash.
    if (($_SESSION['mop_loggedin'] ?? false) === true) {
        $node_id = (string)($_SESSION['operator_user'] ?? '');
        $issued_hash = (string)($_SESSION['mop_auth_hash'] ?? '');
        $current_hash = '';
        try {
            require_once __DIR__ . '/db.php';
            $statement = gb_db()->prepare("SELECT json_extract(data_json, '$.password_hash') FROM subscribers WHERE node_id = ?");
            $statement->execute([$node_id]);
            $current_hash = (string)($statement->fetchColumn() ?: '');
        } catch (Throwable $error) {
            error_log('GuardianBridge operator session check failed: ' . $error->getMessage());
        }
        if ($node_id === '' || $issued_hash === '' || $current_hash === '' || !hash_equals($issued_hash, $current_hash)) {
            unset($_SESSION['mop_loggedin'], $_SESSION['operator_user'], $_SESSION['operator_name'], $_SESSION['mop_auth_hash']);
        }
    }
    return true;
}
