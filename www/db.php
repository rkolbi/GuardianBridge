<?php
// Shared SQLite helpers for GuardianBridge

function gb_db_path() {
    return '/opt/GuardianBridge/data/guardianbridge.db';
}

function gb_db_warn_once($key, $message) {
    static $seen = [];
    if (isset($seen[$key])) {
        return;
    }
    $seen[$key] = true;
    error_log($message);
}

function gb_db_is_readonly_error($e) {
    $message = strtolower((string)($e ? $e->getMessage() : ''));
    if ($message === '') {
        return false;
    }
    if (strpos($message, 'readonly') !== false) {
        return true;
    }
    if (strpos($message, 'attempt to write a readonly database') !== false) {
        return true;
    }
    return false;
}

function gb_db_schema_ready(PDO $pdo) {
    $required_tables = [
        'subscribers',
        'node_status',
        'chat_log',
        'sos_log',
        'dispatcher_jobs',
        'outgoing_emails',
        'outgoing_emails_quarantine',
        'failed_dm_queue',
        'temp_groups',
        'command_receipts',
        'command_dead_letters',
        'command_jobs',
        'audit_log',
        'login_failures',
        'gb_meta',
    ];

    try {
        $placeholders = implode(',', array_fill(0, count($required_tables), '?'));
        $stmt = $pdo->prepare('SELECT COUNT(DISTINCT name) AS cnt FROM sqlite_master WHERE type = \'table\' AND name IN (' . $placeholders . ')');
        $stmt->execute($required_tables);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        $count = intval($row['cnt'] ?? 0);
        if ($count !== count($required_tables)) {
            return false;
        }

        $keys = $pdo->query("SELECT key FROM gb_meta WHERE key IN ('subscribers_rev', 'node_status_rev', 'dispatcher_jobs_rev')")
                    ->fetchAll(PDO::FETCH_COLUMN);
        if (count($keys) !== 3) {
            return false;
        }
        $triggers = $pdo->query("SELECT name FROM sqlite_master WHERE type = 'trigger' AND (name LIKE 'subscribers_rev_%' OR name LIKE 'node_status_rev_%' OR name LIKE 'dispatcher_jobs_rev_%')")
                        ->fetchAll(PDO::FETCH_COLUMN);
        if (count($triggers) !== 9) {
            return false;
        }

        $cols = $pdo->query('PRAGMA table_info(temp_groups)')->fetchAll(PDO::FETCH_ASSOC);
        foreach ($cols as $col) {
            if (($col['name'] ?? '') === 'locked') {
                return true;
            }
        }
    } catch (Throwable $e) {
        return false;
    }

    return false;
}

function gb_db() {
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $pdo = new PDO('sqlite:' . gb_db_path());
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_TIMEOUT, 5);
    $pdo->exec('PRAGMA busy_timeout=5000;');
    $pdo->exec('PRAGMA foreign_keys=ON;');

    try {
        $pdo->exec('PRAGMA journal_mode=WAL;');
    } catch (Throwable $e) {
        if (gb_db_is_readonly_error($e)) {
            gb_db_warn_once(
                'wal-readonly',
                'GuardianBridge DB warning: SQLite opened in read-only mode; WAL unavailable. ' . $e->getMessage()
            );
        } else {
            throw $e;
        }
    }

    // Avoid running full CREATE/ALTER schema path on every request when schema is already current.
    if (!gb_db_schema_ready($pdo)) {
        try {
            gb_init_db($pdo);
        } catch (Throwable $e) {
            if (gb_db_is_readonly_error($e)) {
                gb_db_warn_once(
                    'init-readonly',
                    'GuardianBridge DB warning: Schema init skipped due to read-only DB mode. ' . $e->getMessage()
                );
            } else {
                throw $e;
            }
        }
    }

    return $pdo;
}

function gb_init_db(PDO $pdo) {
    $pdo->exec('CREATE TABLE IF NOT EXISTS subscribers (node_id TEXT PRIMARY KEY, data_json TEXT NOT NULL, updated_at INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS node_status (node_id TEXT PRIMARY KEY, data_json TEXT NOT NULL, updated_at INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS chat_log (id INTEGER PRIMARY KEY AUTOINCREMENT, data_json TEXT NOT NULL, created_at INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS sos_log (id INTEGER PRIMARY KEY AUTOINCREMENT, data_json TEXT NOT NULL, created_at INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 0)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_sos_log_active ON sos_log(active)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS dispatcher_jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, position INTEGER NOT NULL, data_json TEXT NOT NULL, updated_at INTEGER NOT NULL)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_dispatcher_jobs_position ON dispatcher_jobs(position)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS gb_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0)');
    foreach (['subscribers', 'node_status', 'dispatcher_jobs'] as $table) {
        $key = $table . '_rev';
        $pdo->prepare('INSERT OR IGNORE INTO gb_meta (key, value) VALUES (?, 0)')->execute([$key]);
        foreach (['insert', 'update', 'delete'] as $event) {
            $pdo->exec("CREATE TRIGGER IF NOT EXISTS {$table}_rev_{$event} AFTER " . strtoupper($event) . " ON {$table} BEGIN UPDATE gb_meta SET value = value + 1 WHERE key = '{$key}'; END");
        }
    }
    $pdo->exec('CREATE TABLE IF NOT EXISTS outgoing_emails (id INTEGER PRIMARY KEY AUTOINCREMENT, data_json TEXT NOT NULL, created_at INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS outgoing_emails_quarantine (id INTEGER PRIMARY KEY AUTOINCREMENT, data_json TEXT NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS failed_dm_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, data_json TEXT NOT NULL, created_at INTEGER NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS temp_groups (group_name TEXT PRIMARY KEY, members_json TEXT NOT NULL, created_at INTEGER NOT NULL, last_activity INTEGER NOT NULL, locked INTEGER NOT NULL DEFAULT 0)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_temp_groups_last_activity ON temp_groups(last_activity)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS command_receipts (command_id TEXT PRIMARY KEY, source_file TEXT NOT NULL, status TEXT NOT NULL, details_json TEXT NOT NULL, processed_at INTEGER NOT NULL)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_command_receipts_processed_at ON command_receipts(processed_at)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS command_dead_letters (id INTEGER PRIMARY KEY AUTOINCREMENT, command_id TEXT NOT NULL, source_file TEXT NOT NULL, reason TEXT NOT NULL, details_json TEXT NOT NULL, created_at INTEGER NOT NULL)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_command_dead_letters_created_at ON command_dead_letters(created_at)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS command_jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, command_id TEXT NOT NULL UNIQUE, source_file TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL, attempt_count INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 5, available_at INTEGER NOT NULL, lease_until INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT \'\', details_json TEXT NOT NULL DEFAULT \'{}\', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER NOT NULL DEFAULT 0)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_command_jobs_status_available ON command_jobs(status, available_at, id)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_command_jobs_lease_until ON command_jobs(lease_until)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_command_jobs_updated_at ON command_jobs(updated_at)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER NOT NULL, actor TEXT NOT NULL, panel TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT \'\', details_json TEXT NOT NULL DEFAULT \'{}\')');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log(created_at DESC)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_audit_log_panel_actor_id ON audit_log(panel, actor, id DESC)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_audit_log_panel_id ON audit_log(panel, id DESC)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_audit_log_actor_id ON audit_log(actor, id DESC)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS login_failures (id INTEGER PRIMARY KEY AUTOINCREMENT, panel TEXT NOT NULL, principal TEXT NOT NULL, remote_addr TEXT NOT NULL, created_at INTEGER NOT NULL)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_login_failures_lookup ON login_failures(panel, principal, remote_addr, created_at)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_login_failures_created_at ON login_failures(created_at)');
    $cols = $pdo->query('PRAGMA table_info(temp_groups)')->fetchAll(PDO::FETCH_ASSOC);
    $col_names = [];
    foreach ($cols as $col) {
        if (isset($col['name'])) {
            $col_names[$col['name']] = true;
        }
    }
    if (!isset($col_names['locked'])) {
        $pdo->exec('ALTER TABLE temp_groups ADD COLUMN locked INTEGER NOT NULL DEFAULT 0');
    }
}

// Snapshot of subscribers as last loaded by this request. Saves apply the changed
// fields to the latest row while holding the SQLite write lock.
$GLOBALS['gb_subscribers_snapshot'] = null;

function gb_load_subscribers() {
    $pdo = gb_db();
    $rows = $pdo->query('SELECT node_id, data_json FROM subscribers')->fetchAll(PDO::FETCH_ASSOC);
    $data = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        $data[$row['node_id']] = is_array($decoded) ? $decoded : [];
    }
    $GLOBALS['gb_subscribers_snapshot'] = $data;
    return $data;
}

function gb_load_subscribers_by_ids(array $node_ids) {
    $pdo = gb_db();
    $normalized = [];
    foreach ($node_ids as $node_id) {
        $key = trim((string)$node_id);
        if ($key !== '') {
            $normalized[$key] = true;
        }
    }
    $ids = array_keys($normalized);
    if (empty($ids)) {
        return [];
    }

    $data = [];
    $chunk_size = 500;
    for ($offset = 0; $offset < count($ids); $offset += $chunk_size) {
        $chunk = array_slice($ids, $offset, $chunk_size);
        if (empty($chunk)) {
            continue;
        }
        $placeholders = implode(',', array_fill(0, count($chunk), '?'));
        $stmt = $pdo->prepare('SELECT node_id, data_json FROM subscribers WHERE node_id IN (' . $placeholders . ')');
        $stmt->execute($chunk);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $row) {
            $decoded = json_decode($row['data_json'], true);
            $data[$row['node_id']] = is_array($decoded) ? $decoded : [];
        }
    }
    return $data;
}

class GBSubscriberConflict extends RuntimeException {}

function gb_merge_subscriber_fields(array $before, array $after, array $current) {
    foreach (array_unique(array_merge(array_keys($before), array_keys($after))) as $key) {
        $had = array_key_exists($key, $before);
        $has = array_key_exists($key, $after);
        if ($had === $has && (!$had || $before[$key] === $after[$key])) {
            continue;
        }
        $exists = array_key_exists($key, $current);
        if ($had && $has && $exists && is_array($before[$key]) && is_array($after[$key])
            && is_array($current[$key]) && (!array_is_list($before[$key]) || !array_is_list($after[$key]))) {
            $current[$key] = gb_merge_subscriber_fields($before[$key], $after[$key], $current[$key]);
            continue;
        }
        if ($exists !== $had || ($exists && $current[$key] !== $before[$key])) {
            // A second writer already made the exact requested change; otherwise ask
            // the operator to reload instead of silently discarding that writer's edit.
            if ($exists === $has && (!$has || $current[$key] === $after[$key])) {
                continue;
            }
            throw new GBSubscriberConflict('Subscriber field changed during edit.');
        }
        if ($has) {
            $current[$key] = $after[$key];
        } else {
            unset($current[$key]);
        }
    }
    return $current;
}

function gb_replace_subscribers(array $subs) {
    $GLOBALS['gb_subscriber_save_conflict'] = false;
    $snapshot = $GLOBALS['gb_subscribers_snapshot'] ?? null;
    if (!is_array($snapshot)) {
        error_log('GuardianBridge: subscriber save refused without a loaded snapshot.');
        return false;
    }

    $pdo = gb_db();
    $now = time();
    $locked = false;
    try {
        // BEGIN IMMEDIATE takes the write lock before reading current rows, matching
        // the dispatcher's atomic subscriber updates.
        $pdo->exec('BEGIN IMMEDIATE');
        $locked = true;
        $select = $pdo->prepare('SELECT data_json FROM subscribers WHERE node_id = ?');
        $upsert = $pdo->prepare('INSERT OR REPLACE INTO subscribers (node_id, data_json, updated_at) VALUES (?, ?, ?)');
        $delete = $pdo->prepare('DELETE FROM subscribers WHERE node_id = ?');
        foreach ($subs as $node_id => $data) {
            $node_id = (string)$node_id;
            $had = array_key_exists($node_id, $snapshot);
            if ($had && $snapshot[$node_id] === $data) {
                continue;
            }
            $select->execute([$node_id]);
            $raw = $select->fetchColumn();
            if (!$had && $raw !== false) {
                throw new GBSubscriberConflict('Subscriber was added during edit.');
            }
            if ($had && $raw === false) {
                throw new GBSubscriberConflict('Subscriber was deleted during edit.');
            }
            $current = $raw === false ? [] : json_decode($raw, true);
            if (!is_array($current)) {
                throw new GBSubscriberConflict('Subscriber data changed during edit.');
            }
            $merged = $had ? gb_merge_subscriber_fields($snapshot[$node_id], $data, $current) : $data;
            $upsert->execute([$node_id, json_encode($merged), $now]);
            $subs[$node_id] = $merged;
        }
        foreach ($snapshot as $node_id => $before) {
            if (array_key_exists($node_id, $subs)) {
                continue;
            }
            $select->execute([(string)$node_id]);
            $raw = $select->fetchColumn();
            if ($raw !== false && json_decode($raw, true) !== $before) {
                throw new GBSubscriberConflict('Subscriber changed during deletion.');
            }
            $delete->execute([(string)$node_id]);
        }
        $pdo->exec('COMMIT');
        $locked = false;
    } catch (GBSubscriberConflict $e) {
        if ($locked) { $pdo->exec('ROLLBACK'); }
        $GLOBALS['gb_subscriber_save_conflict'] = true;
        error_log('GuardianBridge: ' . $e->getMessage());
        return false;
    } catch (Throwable $e) {
        if ($locked) { $pdo->exec('ROLLBACK'); }
        throw $e;
    }
    $GLOBALS['gb_subscribers_snapshot'] = $subs;
    return true;
}

function gb_subscriber_save_error($fallback) {
    return !empty($GLOBALS['gb_subscriber_save_conflict'])
        ? 'This user changed while you were editing. Reload the page and try again.'
        : $fallback;
}

function gb_delete_subscriber($node_id) {
    $pdo = gb_db();
    $stmt = $pdo->prepare('DELETE FROM subscribers WHERE node_id = ?');
    $stmt->execute([$node_id]);
}

function gb_get_subscribers_mtime() {
    // Kept under the old name for existing API fields and browser clients.
    return gb_feed_revision('subscribers_rev');
}

function gb_get_node_status_mtime() {
    return gb_feed_revision('node_status_rev');
}

function gb_feed_revision($key) {
    $stmt = gb_db()->prepare('SELECT value FROM gb_meta WHERE key = ?');
    $stmt->execute([(string)$key]);
    // Reported as stored value + 1, so it is never 0: a browser that has received nothing yet sends 0,
    // and must get the data even when the table has not changed since the counter was created.
    return intval($stmt->fetchColumn() ?: 0) + 1;
}

/** Running safety timers (TIMER <min>), node_id => [due_at, minutes, note, overdue]. [] if none or no table yet. */
function gb_load_safety_timers() {
    try {
        $rows = gb_db()->query('SELECT node_id, started_at, due_at, minutes, note, overdue_at FROM safety_timers')->fetchAll(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        return [];  // older database (the dispatcher creates the table) or unreadable: no timers shown
    }
    $out = [];
    foreach ($rows as $r) {
        $out[(string)$r['node_id']] = [
            'started_at' => (int)$r['started_at'],
            'due_at' => (int)$r['due_at'],
            'minutes' => (int)$r['minutes'],
            'note' => (string)$r['note'],
            'overdue' => $r['overdue_at'] !== null || (int)$r['due_at'] <= time(),
        ];
    }
    return $out;
}

function gb_load_node_statuses() {
    $pdo = gb_db();
    $rows = $pdo->query('SELECT node_id, data_json FROM node_status')->fetchAll(PDO::FETCH_ASSOC);
    $data = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        $data[$row['node_id']] = is_array($decoded) ? $decoded : [];
    }
    return $data;
}

function gb_load_chat_logs($after_id = 0, $limit = 200) {
    $pdo = gb_db();
    $last_row = $pdo->query('SELECT MAX(id) AS max_id FROM chat_log')->fetch(PDO::FETCH_ASSOC);
    $last_id = intval($last_row['max_id'] ?? 0);

    if ($after_id > 0) {
        if ($last_id <= $after_id) {
            return [[], $last_id];
        }
        $stmt = $pdo->prepare('SELECT id, data_json FROM chat_log WHERE id > ? ORDER BY id ASC');
        $stmt->execute([$after_id]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    } else {
        $stmt = $pdo->prepare('SELECT id, data_json FROM chat_log ORDER BY id DESC LIMIT ?');
        $stmt->execute([$limit]);
        $rows = array_reverse($stmt->fetchAll(PDO::FETCH_ASSOC));
    }

    $messages = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $messages[] = $decoded;
    }
    return [$messages, $last_id];
}

function gb_clear_chat_log() {
    $pdo = gb_db();
    $pdo->exec('DELETE FROM chat_log');
}

function gb_load_sos_logs($active_only = false) {
    $pdo = gb_db();
    if ($active_only) {
        $stmt = $pdo->prepare('SELECT id, data_json, active FROM sos_log WHERE active = 1 ORDER BY id ASC');
        $stmt->execute();
    } else {
        $stmt = $pdo->prepare('SELECT id, data_json, active FROM sos_log ORDER BY id ASC');
        $stmt->execute();
    }
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $entries = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $decoded['active'] = !empty($row['active']);
        $entries[] = $decoded;
    }
    return $entries;
}

function gb_load_recent_sos_logs($limit = 10) {
    $pdo = gb_db();
    $limit_int = max(1, min(5000, intval($limit)));
    $stmt = $pdo->prepare('SELECT id, data_json, active FROM sos_log ORDER BY id DESC LIMIT ?');
    $stmt->bindValue(1, $limit_int, PDO::PARAM_INT);
    $stmt->execute();
    $rows = array_reverse($stmt->fetchAll(PDO::FETCH_ASSOC));
    $entries = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $decoded['active'] = !empty($row['active']);
        $entries[] = $decoded;
    }
    return $entries;
}

function gb_load_active_sos_logs() {
    $pdo = gb_db();
    $stmt = $pdo->prepare('SELECT id, data_json, active FROM sos_log WHERE active = 1 ORDER BY id DESC');
    $stmt->execute();
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $entries = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $decoded['active'] = true;
        $entries[] = $decoded;
    }
    return $entries;
}

function gb_clear_sos_logs() {
    $pdo = gb_db();
    $pdo->exec('DELETE FROM sos_log');
}

/** Delete closed SOS records only; active SOS are still being handled by the dispatcher. Returns rows deleted. */
function gb_clear_closed_sos_logs() {
    return intval(gb_db()->exec('DELETE FROM sos_log WHERE active = 0'));
}

function gb_load_dispatcher_jobs() {
    $pdo = gb_db();
    $stmt = $pdo->query('SELECT position, data_json FROM dispatcher_jobs ORDER BY position ASC');
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $jobs = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        $jobs[] = is_array($decoded) ? $decoded : [];
    }
    return $jobs;
}

function gb_get_dispatcher_jobs_mtime() {
    return gb_feed_revision('dispatcher_jobs_rev');
}

function gb_replace_dispatcher_jobs(array $jobs) {
    $pdo = gb_db();
    $pdo->beginTransaction();
    $pdo->exec('DELETE FROM dispatcher_jobs');
    $stmt = $pdo->prepare('INSERT INTO dispatcher_jobs (position, data_json, updated_at) VALUES (?, ?, ?)');
    $now = time();
    foreach ($jobs as $position => $job) {
        $stmt->execute([intval($position), json_encode($job), $now]);
    }
    $pdo->commit();
}

function gb_load_outgoing_emails($limit = null) {
    $pdo = gb_db();
    $rows = [];
    if ($limit === null) {
        $stmt = $pdo->query('SELECT id, data_json FROM outgoing_emails ORDER BY id ASC');
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    } else {
        $limit_int = max(1, min(5000, intval($limit)));
        $stmt = $pdo->prepare('SELECT id, data_json FROM outgoing_emails ORDER BY id DESC LIMIT ?');
        $stmt->bindValue(1, $limit_int, PDO::PARAM_INT);
        $stmt->execute();
        $rows = array_reverse($stmt->fetchAll(PDO::FETCH_ASSOC));
    }
    $messages = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $messages[] = $decoded;
    }
    return $messages;
}

function gb_clear_outgoing_emails() {
    $pdo = gb_db();
    $pdo->exec('DELETE FROM outgoing_emails');
}

function gb_load_failed_dm_queue($limit = null) {
    $pdo = gb_db();
    $rows = [];
    if ($limit === null) {
        $stmt = $pdo->query('SELECT id, data_json FROM failed_dm_queue ORDER BY id ASC');
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    } else {
        $limit_int = max(1, min(5000, intval($limit)));
        $stmt = $pdo->prepare('SELECT id, data_json FROM failed_dm_queue ORDER BY id DESC LIMIT ?');
        $stmt->bindValue(1, $limit_int, PDO::PARAM_INT);
        $stmt->execute();
        $rows = array_reverse($stmt->fetchAll(PDO::FETCH_ASSOC));
    }
    $messages = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $messages[] = $decoded;
    }
    return $messages;
}

function gb_load_command_dead_letters($limit = 100) {
    $pdo = gb_db();
    $limit = max(1, min(5000, intval($limit)));
    $stmt = $pdo->prepare('SELECT id, command_id, source_file, reason, details_json, created_at FROM command_dead_letters ORDER BY id DESC LIMIT ?');
    $stmt->bindValue(1, $limit, PDO::PARAM_INT);
    $stmt->execute();
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $entries = [];
    foreach ($rows as $row) {
        $details = json_decode((string)($row['details_json'] ?? '{}'), true);
        if (!is_array($details)) {
            $details = [];
        }
        $entries[] = [
            'id' => intval($row['id'] ?? 0),
            'command_id' => (string)($row['command_id'] ?? ''),
            'source_file' => (string)($row['source_file'] ?? ''),
            'reason' => (string)($row['reason'] ?? ''),
            'details' => $details,
            'created_at' => intval($row['created_at'] ?? 0),
        ];
    }
    return $entries;
}

function gb_get_command_dead_letter($id) {
    $pdo = gb_db();
    $id_int = intval($id);
    if ($id_int <= 0) {
        return null;
    }
    $stmt = $pdo->prepare('SELECT id, command_id, source_file, reason, details_json, created_at FROM command_dead_letters WHERE id = ? LIMIT 1');
    $stmt->execute([$id_int]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        return null;
    }
    $details = json_decode((string)($row['details_json'] ?? '{}'), true);
    if (!is_array($details)) {
        $details = [];
    }
    return [
        'id' => intval($row['id'] ?? 0),
        'command_id' => (string)($row['command_id'] ?? ''),
        'source_file' => (string)($row['source_file'] ?? ''),
        'reason' => (string)($row['reason'] ?? ''),
        'details' => $details,
        'created_at' => intval($row['created_at'] ?? 0),
    ];
}

function gb_count_command_dead_letters() {
    $pdo = gb_db();
    $row = $pdo->query('SELECT COUNT(1) AS cnt FROM command_dead_letters')->fetch(PDO::FETCH_ASSOC);
    return intval($row['cnt'] ?? 0);
}

function gb_delete_command_dead_letter($id) {
    $pdo = gb_db();
    $id_int = intval($id);
    if ($id_int <= 0) {
        return false;
    }
    $stmt = $pdo->prepare('DELETE FROM command_dead_letters WHERE id = ?');
    $stmt->execute([$id_int]);
    return $stmt->rowCount() > 0;
}

function gb_clear_command_dead_letters() {
    $pdo = gb_db();
    $pdo->exec('DELETE FROM command_dead_letters');
}

function gb_random_hex($bytes = 3) {
    $len = max(1, intval($bytes));
    try {
        return bin2hex(random_bytes($len));
    } catch (Throwable $e) {
        return substr(sha1(uniqid('', true) . microtime(true)), 0, $len * 2);
    }
}

function gb_enqueue_command_job(array $command_data, $source_file = 'webui', $command_id = '', $max_attempts = 5, &$result = null) {
    $pdo = gb_db();
    $payload = $command_data;
    $existing_id = trim((string)$command_id);
    if ($existing_id === '') {
        $existing_id = trim((string)($payload['command_id'] ?? ''));
    }
    if ($existing_id === '') {
        try {
            $existing_id = 'webui-' . gmdate('YmdHis') . '-' . bin2hex(random_bytes(6));
        } catch (Throwable $e) {
            $existing_id = 'webui-' . gmdate('YmdHis') . '-' . gb_random_hex(6);
        }
    }
    $payload['command_id'] = $existing_id;

    $source = trim((string)$source_file);
    if ($source === '') {
        $source = 'webui';
    }
    $attempts = max(1, intval($max_attempts));
    $now = time();

    try {
        $stmt = $pdo->prepare(
            'INSERT OR IGNORE INTO command_jobs (command_id, source_file, payload_json, status, attempt_count, max_attempts, available_at, lease_until, last_error, details_json, created_at, updated_at, completed_at) VALUES (?, ?, ?, \'queued\', 0, ?, ?, 0, \'\', \'{}\', ?, ?, 0)'
        );
        $stmt->execute([
            $existing_id,
            $source,
            json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            $attempts,
            $now,
            $now,
            $now,
        ]);

        $inserted = ($stmt->rowCount() > 0);
        $job_id = 0;
        $status = '';
        if ($inserted) {
            $job_id = intval($pdo->lastInsertId());
            $status = 'queued';
        } else {
            $row = $pdo->prepare('SELECT id, status FROM command_jobs WHERE command_id = ? LIMIT 1');
            $row->execute([$existing_id]);
            $match = $row->fetch(PDO::FETCH_ASSOC);
            if ($match) {
                $job_id = intval($match['id'] ?? 0);
                $status = trim((string)($match['status'] ?? ''));
            }
        }

        $result = [
            'command_id' => $existing_id,
            'job_id' => $job_id,
            'status' => $status,
            'duplicate' => !$inserted,
        ];
        return true;
    } catch (Throwable $e) {
        error_log('GuardianBridge Error: gb_enqueue_command_job failed: ' . $e->getMessage());
        $result = ['error' => $e->getMessage()];
        return false;
    }
}

function gb_requeue_command_dead_letter($id, &$result = null) {
    $dead_letter = gb_get_command_dead_letter($id);
    if (!$dead_letter) {
        $result = ['error' => 'Dead-letter row not found.'];
        return false;
    }

    $payload = null;
    $details = is_array($dead_letter['details'] ?? null) ? $dead_letter['details'] : [];
    $payload = $details['payload'] ?? null;

    if (!is_array($payload)) {
        $result = ['error' => 'Unable to requeue: no valid command payload found in dead-letter record.'];
        return false;
    }
    // Messages it had already sent before failing: the dispatcher skips them (no repeats).
    if (!empty($details['already_sent']) && is_array($details['already_sent'])) {
        $payload['_already_sent'] = array_values($details['already_sent']);
    }

    $queue_result = null;
    $new_command_id = 'requeue:' . intval($dead_letter['id']) . ':' . time() . ':' . gb_random_hex(3);
    if (!gb_enqueue_command_job($payload, 'deadletter:' . intval($dead_letter['id']), $new_command_id, 5, $queue_result)) {
        $result = ['error' => 'Failed to enqueue dead-letter payload.'];
        return false;
    }

    gb_delete_command_dead_letter(intval($dead_letter['id']));

    $result = [
        'queued_file' => 'db_job_' . intval($queue_result['job_id'] ?? 0),
        'source_file' => $dead_letter['source_file'],
        'command_id' => (string)($queue_result['command_id'] ?? $new_command_id),
    ];
    return true;
}

function gb_delete_command_dead_letter_with_file($id, &$result = null) {
    $dead_letter = gb_get_command_dead_letter($id);
    if (!$dead_letter) {
        $result = ['error' => 'Dead-letter row not found.'];
        return false;
    }

    gb_delete_command_dead_letter(intval($dead_letter['id']));

    $result = [
        'source_file' => $dead_letter['source_file'],
        'command_id' => $dead_letter['command_id'],
    ];
    return true;
}

function gb_load_temp_groups() {
    $pdo = gb_db();
    $stmt = $pdo->query('SELECT group_name, members_json, created_at, last_activity, locked FROM temp_groups ORDER BY group_name ASC');
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $groups = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['members_json'], true);
        if (!is_array($decoded)) {
            $decoded = [];
        }
        $members = [];
        foreach ($decoded as $member) {
            if (is_string($member) && $member !== '') {
                $members[] = $member;
            }
        }
        $groups[] = [
            'group_name' => strtoupper((string)($row['group_name'] ?? '')),
            'members' => array_values(array_unique($members)),
            'created_at' => intval($row['created_at'] ?? 0),
            'last_activity' => intval($row['last_activity'] ?? 0),
            'locked' => !empty($row['locked']),
        ];
    }
    return $groups;
}

function gb_get_temp_groups_token() {
    $pdo = gb_db();
    $stmt = $pdo->query('SELECT COUNT(1) AS cnt, MAX(last_activity) AS max_last_activity, MAX(created_at) AS max_created_at, COALESCE(SUM(LENGTH(members_json)), 0) AS members_len_sum, COALESCE(SUM(CASE WHEN locked = 1 THEN 1 ELSE 0 END), 0) AS locked_count FROM temp_groups');
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    $count = intval($row['cnt'] ?? 0);
    $max_last_activity = intval($row['max_last_activity'] ?? 0);
    $max_created_at = intval($row['max_created_at'] ?? 0);
    $members_len_sum = intval($row['members_len_sum'] ?? 0);
    $locked_count = intval($row['locked_count'] ?? 0);
    return $count . ':' . $max_last_activity . ':' . $max_created_at . ':' . $members_len_sum . ':' . $locked_count;
}

function gb_temp_group_exists($group_name) {
    $name = strtoupper(trim((string)$group_name));
    if ($name === '') {
        return false;
    }
    $pdo = gb_db();
    $stmt = $pdo->prepare('SELECT 1 FROM temp_groups WHERE UPPER(group_name) = ? LIMIT 1');
    $stmt->execute([$name]);
    return $stmt->fetchColumn() !== false;
}

function gb_clear_failed_dm_queue() {
    $pdo = gb_db();
    $pdo->exec('DELETE FROM failed_dm_queue');
}

function gb_load_outgoing_emails_quarantine($limit = 50) {
    $pdo = gb_db();
    $stmt = $pdo->prepare('SELECT id, data_json, reason, created_at FROM outgoing_emails_quarantine ORDER BY id DESC LIMIT ?');
    $stmt->bindValue(1, intval($limit), PDO::PARAM_INT);
    $stmt->execute();
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $messages = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $decoded['reason'] = $row['reason'];
        $decoded['created_at'] = intval($row['created_at']);
        $messages[] = $decoded;
    }
    return $messages;
}

function gb_clear_outgoing_emails_quarantine() {
    $pdo = gb_db();
    $pdo->exec('DELETE FROM outgoing_emails_quarantine');
}

function gb_export_outgoing_emails_quarantine() {
    $pdo = gb_db();
    $stmt = $pdo->query('SELECT id, data_json, reason, created_at FROM outgoing_emails_quarantine ORDER BY id DESC');
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $messages = [];
    foreach ($rows as $row) {
        $decoded = json_decode($row['data_json'], true);
        if (!is_array($decoded)) { $decoded = []; }
        $decoded['id'] = intval($row['id']);
        $decoded['reason'] = $row['reason'];
        $decoded['created_at'] = intval($row['created_at']);
        $messages[] = $decoded;
    }
    return $messages;
}

function gb_db_integrity_check() {
    $pdo = gb_db();
    $stmt = $pdo->query('PRAGMA integrity_check');
    $row = $stmt->fetch(PDO::FETCH_NUM);
    return $row ? $row[0] : 'unknown';
}

function gb_db_wal_checkpoint() {
    $pdo = gb_db();
    $stmt = $pdo->query('PRAGMA wal_checkpoint(FULL)');
    $row = $stmt->fetch(PDO::FETCH_NUM);
    if (!$row) {
        return 'unknown';
    }
    return "busy={$row[0]}, log={$row[1]}, checkpointed={$row[2]}";
}

function gb_db_vacuum() {
    $pdo = gb_db();
    $pdo->exec('VACUUM');
    return true;
}

function gb_count_dispatcher_jobs() {
    $pdo = gb_db();
    $row = $pdo->query('SELECT COUNT(1) AS cnt FROM dispatcher_jobs')->fetch(PDO::FETCH_ASSOC);
    return intval($row['cnt'] ?? 0);
}

function gb_count_command_jobs($statuses = null) {
    $pdo = gb_db();
    if (!is_array($statuses) || count($statuses) === 0) {
        $row = $pdo->query('SELECT COUNT(1) AS cnt FROM command_jobs')->fetch(PDO::FETCH_ASSOC);
        return intval($row['cnt'] ?? 0);
    }
    $normalized = [];
    foreach ($statuses as $status) {
        $status_clean = strtolower(trim((string)$status));
        if ($status_clean !== '') {
            $normalized[$status_clean] = true;
        }
    }
    $status_values = array_keys($normalized);
    if (count($status_values) === 0) {
        $row = $pdo->query('SELECT COUNT(1) AS cnt FROM command_jobs')->fetch(PDO::FETCH_ASSOC);
        return intval($row['cnt'] ?? 0);
    }
    $placeholders = implode(',', array_fill(0, count($status_values), '?'));
    $stmt = $pdo->prepare("SELECT COUNT(1) AS cnt FROM command_jobs WHERE status IN ($placeholders)");
    $stmt->execute($status_values);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return intval($row['cnt'] ?? 0);
}

function gb_count_outgoing_emails() {
    $pdo = gb_db();
    $row = $pdo->query('SELECT COUNT(1) AS cnt FROM outgoing_emails')->fetch(PDO::FETCH_ASSOC);
    return intval($row['cnt'] ?? 0);
}

function gb_count_failed_dm_queue() {
    $pdo = gb_db();
    $row = $pdo->query('SELECT COUNT(1) AS cnt FROM failed_dm_queue')->fetch(PDO::FETCH_ASSOC);
    return intval($row['cnt'] ?? 0);
}

function gb_count_outgoing_emails_quarantine() {
    $pdo = gb_db();
    $row = $pdo->query('SELECT COUNT(1) AS cnt FROM outgoing_emails_quarantine')->fetch(PDO::FETCH_ASSOC);
    return intval($row['cnt'] ?? 0);
}

function gb_get_env_value($key, $default = '') {
    $key_clean = trim((string)$key);
    if ($key_clean === '') {
        return $default;
    }

    $env_path = '/opt/GuardianBridge/.env';
    if (!is_readable($env_path)) {
        return $default;
    }

    $lines = file($env_path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines)) {
        return $default;
    }

    foreach ($lines as $line) {
        $trimmed = trim((string)$line);
        if ($trimmed === '' || strpos($trimmed, '#') === 0) {
            continue;
        }
        if (strpos($line, '=') === false) {
            continue;
        }
        list($k, $v) = explode('=', $line, 2);
        if (trim((string)$k) === $key_clean) {
            return trim((string)$v);
        }
    }
    return $default;
}

/** Community stock on/off (MAP > Settings > Community Stock; same rule as settings.py, on by
 * default). Turned off, MAP and MOP act as if the feature did not exist. */
function gb_stock_enabled() {
    $value = strtolower(trim(trim((string)gb_get_env_value('STOCK_ENABLED', '')), "\"'"));
    return $value === '' || in_array($value, ['true', '1', 't', 'yes'], true);
}

function gb_record_login_failure($panel, $principal, $remote_addr, $created_at = null) {
    $pdo = gb_db();
    $panel_clean = substr(trim((string)$panel), 0, 32);
    $principal_clean = substr(trim((string)$principal), 0, 128);
    $remote_addr_clean = substr(trim((string)$remote_addr), 0, 64);
    if ($panel_clean === '') { $panel_clean = 'unknown'; }
    if ($principal_clean === '') { $principal_clean = '__EMPTY__'; }
    if ($remote_addr_clean === '') { $remote_addr_clean = 'unknown'; }
    $created = ($created_at === null) ? time() : intval($created_at);

    $stmt = $pdo->prepare('INSERT INTO login_failures (panel, principal, remote_addr, created_at) VALUES (?, ?, ?, ?)');
    $stmt->execute([$panel_clean, $principal_clean, $remote_addr_clean, $created]);
}

function gb_get_recent_login_failure_stats($panel, $principal, $remote_addr, $window_seconds = 300) {
    $pdo = gb_db();
    $panel_clean = substr(trim((string)$panel), 0, 32);
    $principal_clean = substr(trim((string)$principal), 0, 128);
    $remote_addr_clean = substr(trim((string)$remote_addr), 0, 64);
    if ($panel_clean === '') { $panel_clean = 'unknown'; }
    if ($principal_clean === '') { $principal_clean = '__EMPTY__'; }
    if ($remote_addr_clean === '') { $remote_addr_clean = 'unknown'; }

    $window = max(1, intval($window_seconds));
    $cutoff = time() - $window;
    $stmt = $pdo->prepare('SELECT COUNT(1) AS cnt, MIN(created_at) AS oldest FROM login_failures WHERE panel = ? AND principal = ? AND remote_addr = ? AND created_at >= ?');
    $stmt->execute([$panel_clean, $principal_clean, $remote_addr_clean, $cutoff]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return [
        'count' => intval($row['cnt'] ?? 0),
        'oldest' => intval($row['oldest'] ?? 0),
    ];
}

function gb_clear_login_failures($panel, $principal, $remote_addr) {
    $pdo = gb_db();
    $panel_clean = substr(trim((string)$panel), 0, 32);
    $principal_clean = substr(trim((string)$principal), 0, 128);
    $remote_addr_clean = substr(trim((string)$remote_addr), 0, 64);
    if ($panel_clean === '') { $panel_clean = 'unknown'; }
    if ($principal_clean === '') { $principal_clean = '__EMPTY__'; }
    if ($remote_addr_clean === '') { $remote_addr_clean = 'unknown'; }
    $stmt = $pdo->prepare('DELETE FROM login_failures WHERE panel = ? AND principal = ? AND remote_addr = ?');
    $stmt->execute([$panel_clean, $principal_clean, $remote_addr_clean]);
}

function gb_prune_login_failures($retention_seconds = 86400) {
    $pdo = gb_db();
    $retention = max(60, intval($retention_seconds));
    $cutoff = time() - $retention;
    $stmt = $pdo->prepare('DELETE FROM login_failures WHERE created_at < ?');
    $stmt->execute([$cutoff]);
    return intval($stmt->rowCount());
}

function gb_get_audit_retention_settings() {
    $retention_days_raw = gb_get_env_value('AUDIT_RETENTION_DAYS', '');
    $max_rows_raw = gb_get_env_value('AUDIT_MAX_ROWS', '');

    $retention_days = (is_numeric($retention_days_raw) || $retention_days_raw === '0')
        ? max(0, intval($retention_days_raw))
        : 90;
    $max_rows = (is_numeric($max_rows_raw) || $max_rows_raw === '0')
        ? max(0, intval($max_rows_raw))
        : 50000;

    return [
        'retention_days' => $retention_days,
        'max_rows' => $max_rows,
    ];
}

function gb_count_audit_logs($panel = '', $actor = '') {
    $pdo = gb_db();
    $panel_clean = trim((string)$panel);
    $actor_clean = trim((string)$actor);

    if ($panel_clean !== '' && $actor_clean !== '') {
        $stmt = $pdo->prepare('SELECT COUNT(1) AS cnt FROM audit_log WHERE panel = ? AND actor = ?');
        $stmt->execute([$panel_clean, $actor_clean]);
    } elseif ($panel_clean !== '') {
        $stmt = $pdo->prepare('SELECT COUNT(1) AS cnt FROM audit_log WHERE panel = ?');
        $stmt->execute([$panel_clean]);
    } elseif ($actor_clean !== '') {
        $stmt = $pdo->prepare('SELECT COUNT(1) AS cnt FROM audit_log WHERE actor = ?');
        $stmt->execute([$actor_clean]);
    } else {
        $stmt = $pdo->query('SELECT COUNT(1) AS cnt FROM audit_log');
    }

    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return intval($row['cnt'] ?? 0);
}

function gb_log_audit($actor, $panel, $action, $target = '', $details = []) {
    $pdo = gb_db();
    $actor_clean = trim((string)$actor);
    if ($actor_clean === '') { $actor_clean = 'unknown'; }
    $panel_clean = trim((string)$panel);
    if ($panel_clean === '') { $panel_clean = 'unknown'; }
    $action_clean = trim((string)$action);
    if ($action_clean === '') { $action_clean = 'unknown'; }
    $target_clean = trim((string)$target);

    if (!is_array($details)) {
        $details = ['value' => (string)$details];
    }
    $details_json = json_encode($details, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if (!is_string($details_json) || $details_json === '') {
        $details_json = '{}';
    }

    $stmt = $pdo->prepare('INSERT INTO audit_log (created_at, actor, panel, action, target, details_json) VALUES (?, ?, ?, ?, ?, ?)');
    $stmt->execute([time(), $actor_clean, $panel_clean, $action_clean, $target_clean, $details_json]);

    // Keep audit storage bounded using configured retention controls.
    try {
        gb_prune_audit_logs();
    } catch (Throwable $e) {
        error_log('GuardianBridge Warning: audit retention prune failed: ' . $e->getMessage());
    }
}

function gb_load_audit_logs($limit = 100, $panel = '', $actor = '') {
    $pdo = gb_db();
    $limit = max(1, min(10000, intval($limit)));
    $panel_clean = trim((string)$panel);
    $actor_clean = trim((string)$actor);

    if ($panel_clean !== '' && $actor_clean !== '') {
        $stmt = $pdo->prepare('SELECT id, created_at, actor, panel, action, target, details_json FROM audit_log WHERE panel = ? AND actor = ? ORDER BY id DESC LIMIT ?');
        $stmt->bindValue(1, $panel_clean, PDO::PARAM_STR);
        $stmt->bindValue(2, $actor_clean, PDO::PARAM_STR);
        $stmt->bindValue(3, $limit, PDO::PARAM_INT);
        $stmt->execute();
    } elseif ($panel_clean !== '') {
        $stmt = $pdo->prepare('SELECT id, created_at, actor, panel, action, target, details_json FROM audit_log WHERE panel = ? ORDER BY id DESC LIMIT ?');
        $stmt->bindValue(1, $panel_clean, PDO::PARAM_STR);
        $stmt->bindValue(2, $limit, PDO::PARAM_INT);
        $stmt->execute();
    } elseif ($actor_clean !== '') {
        $stmt = $pdo->prepare('SELECT id, created_at, actor, panel, action, target, details_json FROM audit_log WHERE actor = ? ORDER BY id DESC LIMIT ?');
        $stmt->bindValue(1, $actor_clean, PDO::PARAM_STR);
        $stmt->bindValue(2, $limit, PDO::PARAM_INT);
        $stmt->execute();
    } else {
        $stmt = $pdo->prepare('SELECT id, created_at, actor, panel, action, target, details_json FROM audit_log ORDER BY id DESC LIMIT ?');
        $stmt->bindValue(1, $limit, PDO::PARAM_INT);
        $stmt->execute();
    }

    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $entries = [];
    foreach ($rows as $row) {
        $details = json_decode((string)($row['details_json'] ?? '{}'), true);
        if (!is_array($details)) {
            $details = [];
        }
        $entries[] = [
            'id' => intval($row['id'] ?? 0),
            'created_at' => intval($row['created_at'] ?? 0),
            'actor' => (string)($row['actor'] ?? ''),
            'panel' => (string)($row['panel'] ?? ''),
            'action' => (string)($row['action'] ?? ''),
            'target' => (string)($row['target'] ?? ''),
            'details' => $details,
        ];
    }
    return $entries;
}

function gb_export_audit_logs($limit = 2000, $panel = '', $actor = '') {
    $entries = gb_load_audit_logs(max(1, min(10000, intval($limit))), $panel, $actor);
    $rows = [];
    foreach ($entries as $entry) {
        $rows[] = [
            'id' => intval($entry['id'] ?? 0),
            'created_at' => intval($entry['created_at'] ?? 0),
            'created_at_iso' => gmdate('c', intval($entry['created_at'] ?? 0)),
            'actor' => (string)($entry['actor'] ?? ''),
            'panel' => (string)($entry['panel'] ?? ''),
            'action' => (string)($entry['action'] ?? ''),
            'target' => (string)($entry['target'] ?? ''),
            'details' => is_array($entry['details'] ?? null) ? $entry['details'] : [],
        ];
    }
    return $rows;
}

function gb_prune_audit_logs($retention_days = null, $max_rows = null) {
    $settings = gb_get_audit_retention_settings();
    $days = ($retention_days === null) ? intval($settings['retention_days'] ?? 90) : max(0, intval($retention_days));
    $rows_limit = ($max_rows === null) ? intval($settings['max_rows'] ?? 50000) : max(0, intval($max_rows));

    $pdo = gb_db();
    $deleted_by_age = 0;
    $deleted_by_count = 0;

    if ($days > 0) {
        $cutoff = time() - ($days * 86400);
        $stmt = $pdo->prepare('DELETE FROM audit_log WHERE created_at < ?');
        $stmt->execute([$cutoff]);
        $deleted_by_age = intval($stmt->rowCount());
    }

    if ($rows_limit > 0) {
        $total_count = gb_count_audit_logs();
        $overflow = $total_count - $rows_limit;
        if ($overflow > 0) {
            $stmt = $pdo->prepare('DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log ORDER BY id ASC LIMIT ?)');
            $stmt->bindValue(1, $overflow, PDO::PARAM_INT);
            $stmt->execute();
            $deleted_by_count = intval($stmt->rowCount());
        }
    }

    return [
        'deleted_by_age' => $deleted_by_age,
        'deleted_by_count' => $deleted_by_count,
        'remaining' => gb_count_audit_logs(),
        'retention_days' => $days,
        'max_rows' => $rows_limit,
    ];
}

/**
 * Latest welfare check with every answer (null if none yet or the dispatcher has
 * not created the welfare tables). Rows: node_id, status, sent_at, responded_at, reminded_at.
 */
function gb_load_welfare_view() {
    try {
        $pdo = gb_db();
        $check = $pdo->query('SELECT * FROM welfare_checks ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
        if (!$check) {
            return null;
        }
        $stmt = $pdo->prepare('SELECT * FROM welfare_responses WHERE check_id = ?');
        $stmt->execute([intval($check['id'])]);
        $check['responses'] = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return $check;
    } catch (Throwable $e) {
        return null;
    }
}


/** Community stock for MAP: live listings, reservations, borrowed items, needs and history.
 *  Returns null when the tables do not exist yet (dispatcher not restarted since the update). */
function gb_load_stock_view() {
    try {
        $pdo = gb_db();
        $res_join = "LEFT JOIN stock_reservations r ON r.stock_item_id = i.id AND r.status IN ('active', 'claimed')";
        $cols = "i.*, r.reserver_node_id, r.status AS res_status, r.reserved_at, r.expires_at, r.claimed_at";
        $view = [];
        $view['offers'] = $pdo->query("SELECT $cols FROM stock_items i $res_join WHERE i.kind = 'offer' AND i.status IN ('available', 'reserved') ORDER BY i.status DESC, i.id DESC")->fetchAll(PDO::FETCH_ASSOC);
        $view['borrowed'] = $pdo->query("SELECT $cols FROM stock_items i $res_join WHERE i.kind = 'offer' AND i.status = 'claimed' AND i.offer_type = 'borrow' ORDER BY i.return_by ASC")->fetchAll(PDO::FETCH_ASSOC);
        $view['needs'] = $pdo->query("SELECT * FROM stock_items WHERE kind = 'need' AND status = 'open' ORDER BY id DESC")->fetchAll(PDO::FETCH_ASSOC);
        $view['history'] = $pdo->query("SELECT e.*, i.description, i.kind FROM stock_events e LEFT JOIN stock_items i ON i.id = e.stock_item_id ORDER BY e.id DESC LIMIT 40")->fetchAll(PDO::FETCH_ASSOC);
        $counts = [];
        foreach ($pdo->query("SELECT kind, status, COUNT(*) AS n FROM stock_items GROUP BY kind, status")->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $counts[$row['kind'] . ':' . $row['status']] = intval($row['n']);
        }
        $view['counts'] = $counts;
        return $view;
    } catch (Throwable $e) {
        return null;
    }
}


/** Missing contact details (same rules as dispatcher/profiles.py). */
function gb_profile_gaps($node_id, array $sub, array $status) {
    $missing = [];
    $name = trim((string)($sub['name'] ?? ''));
    if ($name === '' || $name === $node_id) { $missing[] = 'name'; }
    if (trim((string)($sub['phone_1'] ?? '')) === '' && trim((string)($sub['phone_2'] ?? '')) === '') { $missing[] = 'phone'; }
    $addr = $sub['address'] ?? '';
    $street = is_array($addr) ? trim((string)($addr['street'] ?? '')) : trim((string)$addr);
    if ($street === '') { $missing[] = 'address'; }
    $lat = $status['latitude'] ?? null;
    $lon = $status['longitude'] ?? null;
    if (!is_numeric($lat) || !is_numeric($lon) || (floatval($lat) == 0.0 && floatval($lon) == 0.0)) { $missing[] = 'location'; }
    return $missing;
}


/** Row count for the tables an admin can clear from the panels (used in confirmations and the audit log). */
function gb_count_rows($what) {
    $sql = [
        'chat' => 'SELECT COUNT(1) FROM chat_log',
        'sos_closed' => 'SELECT COUNT(1) FROM sos_log WHERE active = 0',
        'sos_active' => 'SELECT COUNT(1) FROM sos_log WHERE active = 1',
        'email_queue' => 'SELECT COUNT(1) FROM outgoing_emails',
        'email_quarantine' => 'SELECT COUNT(1) FROM outgoing_emails_quarantine',
        'dead_letters' => 'SELECT COUNT(1) FROM command_dead_letters',
        'subscribers' => 'SELECT COUNT(1) FROM subscribers',
    ][$what] ?? null;
    if ($sql === null) {
        return null;
    }
    try {
        return intval(gb_db()->query($sql)->fetchColumn());
    } catch (Throwable $e) {
        return null;
    }
}

/**
 * Save a consistent copy of the database before a destructive panel action.
 * Returns the backup path, or null if no copy could be made (the caller must then not delete anything).
 */
function gb_backup_before_change($reason) {
    $dir = dirname(dirname(gb_db_path())) . '/AutoBackUp';
    if (!is_dir($dir) || !is_writable($dir)) {
        error_log('GuardianBridge: backup folder not writable: ' . $dir);
        return null;
    }
    $safe_reason = preg_replace('/[^a-z_]/', '', strtolower((string)$reason)) ?: 'change';
    $path = $dir . '/guardianbridge_db_pre_' . $safe_reason . '_' . gmdate('Ymd_His') . '.db';
    try {
        if (file_exists($path)) {
            @unlink($path);
        }
        $stmt = gb_db()->prepare('VACUUM INTO ?');
        $stmt->execute([$path]);
        @chmod($path, 0660);
        return is_file($path) && filesize($path) > 0 ? $path : null;
    } catch (Throwable $e) {
        error_log('GuardianBridge: backup before ' . $safe_reason . ' failed: ' . $e->getMessage());
        return null;
    }
}


// --- Incident reports (MAP > printable report) ---------------------------------------

function gb_load_sos_log_by_id($id) {
    $stmt = gb_db()->prepare('SELECT id, data_json, active, created_at FROM sos_log WHERE id = ?');
    $stmt->execute([intval($id)]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        return null;
    }
    $entry = json_decode($row['data_json'], true);
    $entry = is_array($entry) ? $entry : [];
    $entry['id'] = intval($row['id']);
    $entry['active'] = !empty($row['active']);
    $entry['created_at'] = intval($row['created_at']);
    return $entry;
}

/** Chat messages logged between two epoch times (oldest first). */
function gb_load_chat_between($from_ts, $to_ts) {
    $stmt = gb_db()->prepare('SELECT data_json, created_at FROM chat_log WHERE created_at BETWEEN ? AND ? ORDER BY id ASC');
    $stmt->execute([intval($from_ts), intval($to_ts)]);
    $out = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $m = json_decode($row['data_json'], true);
        if (is_array($m)) {
            $m['created_at'] = intval($row['created_at']);
            $out[] = $m;
        }
    }
    return $out;
}

/** created_at of the oldest chat message still kept (the log keeps only recent messages). */
function gb_oldest_chat_ts() {
    $ts = gb_db()->query('SELECT MIN(created_at) FROM chat_log')->fetchColumn();
    return $ts === null || $ts === false ? null : intval($ts);
}

function gb_load_audit_between($from_ts, $to_ts, array $targets = []) {
    $stmt = gb_db()->prepare('SELECT created_at, actor, panel, action, target FROM audit_log WHERE created_at BETWEEN ? AND ? ORDER BY id ASC');
    $stmt->execute([intval($from_ts), intval($to_ts)]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    if (!$targets) {
        return $rows;
    }
    return array_values(array_filter($rows, function ($r) use ($targets) { return in_array((string)$r['target'], $targets, true); }));
}

function gb_load_welfare_check($id) {
    try {
        $pdo = gb_db();
        $stmt = $pdo->prepare('SELECT * FROM welfare_checks WHERE id = ?');
        $stmt->execute([intval($id)]);
        $check = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$check) {
            return null;
        }
        $stmt = $pdo->prepare('SELECT * FROM welfare_responses WHERE check_id = ?');
        $stmt->execute([intval($check['id'])]);
        $check['responses'] = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return $check;
    } catch (Throwable $e) {
        return null;
    }
}

/**
 * Replace a file all at once: write a temporary file next to it, flush it to disk, then rename
 * it over the original. A power cut or full disk leaves either the old file or the new one,
 * never a truncated one. Keeps the original file's permission bits.
 */
function gb_atomic_write($path, $content, &$error_detail = '') {
    $error_detail = '';
    $dir = dirname($path);
    $tmp = @tempnam($dir, '.' . basename($path) . '.tmp');
    if ($tmp === false || dirname($tmp) !== $dir) {
        if ($tmp !== false) { @unlink($tmp); }
        $error_detail = "cannot create a temporary file in " . $dir;
        return false;
    }
    $fh = @fopen($tmp, 'wb');
    $ok = $fh !== false
        && @fwrite($fh, $content) === strlen($content)
        && @fflush($fh)
        && (!function_exists('fsync') || @fsync($fh));
    if ($fh !== false) { @fclose($fh); }
    if ($ok) {
        $perms = @fileperms($path);
        @chmod($tmp, $perms !== false ? ($perms & 0777) : 0660);
        $ok = @rename($tmp, $path);
    }
    if (!$ok) {
        $last = error_get_last();
        $error_detail = "write failed" . (is_array($last) && !empty($last['message']) ? " (" . $last['message'] . ")" : '');
        @unlink($tmp);
        return false;
    }
    return true;
}

/** Shared readiness details for both panels. Never interpret stale readings as current. */
function gb_readiness_details(array $status, $live, $data_dir) {
    if (!$live) {
        return ['issues' => ['Dispatcher heartbeat missing or stale'], 'lines' => []];
    }
    $health = $status['health'] ?? [];
    $backup = $health['last_backup'] ?? [];
    $metrics = $status['metrics'] ?? [];
    $dm = $metrics['dm_delivery'] ?? [];
    $issues = [];
    if (empty($status['radio_connected'])) { $issues[] = 'Mesh radio disconnected'; }
    if (!empty($health['radio_rx_alert'])) { $issues[] = 'No recent radio reception'; }
    if (($health['internet'] ?? '') === 'down') { $issues[] = 'Internet offline'; }
    $email = $health['email'] ?? [];
    if (!empty($email['send_failures']) || !empty($email['receive_failures'])) { $issues[] = 'Email errors'; }
    if (($backup['drive'] ?? '') === 'unavailable') { $issues[] = 'Backup drive unavailable'; }
    if (($backup['restore_ok'] ?? null) === false) { $issues[] = 'Latest restore test failed'; }
    $stamp = function ($value) {
        $ts = $value ? strtotime((string)$value) : false;
        return $ts ? date('Y-m-d H:i T', $ts) : 'unknown';
    };
    $deployed = @filemtime($data_dir . '/deployment.ok');
    return ['issues' => $issues, 'lines' => [
        'GuardianBridge ' . ($health['version'] ?? 'unknown') . ' · deployed ' . ($deployed ? date('Y-m-d H:i T', $deployed) : 'unknown'),
        sprintf('Mesh queue · %d waiting · %d awaiting ACK · %d pending retry',
            intval($health['unsent_messages'] ?? 0), intval($metrics['awaiting_ack'] ?? 0), intval($metrics['failed_dm_queue'] ?? 0)),
        sprintf('DMs since start · %d confirmed · %d failed attempts · %d timed out · %d expired · %d gave up',
            intval($dm['delivered'] ?? 0), intval($dm['failed'] ?? 0), intval($dm['timed_out'] ?? 0),
            intval($dm['expired'] ?? 0), intval($dm['gave_up'] ?? 0)),
        'USB backup drive ' . ($backup['drive'] ?? 'unknown') . ' · last verified copy ' . $stamp($backup['external'] ?? null),
        'Last successful restore test · ' . $stamp($backup['restore_success'] ?? null),
    ]];
}
