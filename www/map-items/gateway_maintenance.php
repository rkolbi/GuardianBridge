<?php
// GuardianBridge - planned gateway downtime, for the panels' "gateway not running" warnings.
// A radio firmware update (MAP Radio tab) or a dispatcher restart requested from MAP stops the
// dispatcher on purpose; operators should see that, and roughly when it is back, instead of an
// unexplained failure. Reads only the request/state files those features write in data/.

/** ['kind' => 'firmware'|'restart', 'text' => ..., 'by' => ..., 'expect' => ...] or null. */
function gb_gateway_maintenance($data_dir) {
    $read = function ($name) use ($data_dir) {
        $path = $data_dir . '/' . $name;
        $data = is_readable($path) ? json_decode((string)@file_get_contents($path), true) : null;
        return is_array($data) ? $data : null;
    };
    $now = time();

    $fw_state = $read('radio_update_state.json') ?? [];
    $stage = (string)($fw_state['stage'] ?? '');
    $fw_recent = $stage !== '' && $stage !== 'done' && ($now - (int)strtotime((string)($fw_state['updated_at'] ?? ''))) < 3600;
    $fw_request = $read('radio_update_request.json');
    if ($fw_request !== null || file_exists($data_dir . '/radio_update_running.json') || $fw_recent) {
        $names = ['checking' => 'checking the radio', 'backing_up' => 'saving the current firmware',
            'writing' => 'writing the new firmware', 'verifying' => 'waiting for the radio to start',
            'rolling_back' => 'putting the previous firmware back'];
        $text = 'Radio firmware update in progress';
        if ($fw_recent && isset($names[$stage])) {
            $text .= ' (' . $names[$stage]
                . (isset($fw_state['percent']) && in_array($stage, ['backing_up', 'writing', 'rolling_back'], true) ? ', ' . intval($fw_state['percent']) . '%' : '')
                . ')';
        }
        return ['kind' => 'firmware', 'text' => $text,
            'by' => (string)($fw_state['requested_by'] ?? $fw_request['requested_by'] ?? ''),
            'expect' => 'usually back within 10 minutes'];
    }

    $restart_request = $read('dispatcher_restart_request.json');
    $restart_state = $read('dispatcher_restart_state.json') ?? [];
    $restarted_at = (int)($restart_state['restarted_at'] ?? 0);
    $status = $read('dispatcher_status.json') ?? [];
    $started = (int)($status['runtime']['process_start_ts'] ?? 0);
    $coming_back = ($restart_state['result'] ?? '') === 'restarting' && $restarted_at > 0
        && ($now - $restarted_at) < 300 && $started < $restarted_at;
    if ($restart_request !== null || $coming_back) {
        return ['kind' => 'restart', 'text' => 'Gateway service restart requested by an administrator',
            'by' => (string)(($restart_request ?? $restart_state)['requested_by'] ?? ''),
            'expect' => 'usually back within a minute'];
    }
    return null;
}
