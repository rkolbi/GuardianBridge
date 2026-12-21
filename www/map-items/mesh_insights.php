<?php
// Read-only mesh observations for authenticated panels. Missing tables are normal before migration.
function gb_delivery_outcome($status) {
    $states = [
        'queued' => ['Queued', 'pending', 'Waiting for the radio sender.'],
        'retry_queued' => ['Retry queued', 'pending', 'Another send attempt is queued.'],
        'awaiting_ack' => ['Awaiting acknowledgment', 'pending', 'Waiting for a destination radio response.'],
        'destination_ack' => ['Destination acknowledged', 'confirmed', 'The destination radio acknowledged the packet.'],
        'relay_heard' => ['Relay heard', 'unconfirmed', 'A relay was heard. Destination delivery remains unconfirmed.'],
        'radio_accepted' => ['Radio accepted', 'unconfirmed', 'The local radio accepted the packet. Destination delivery is unconfirmed.'],
        'failed_attempt' => ['Attempt failed', 'issue', 'A send attempt failed. A retry may follow.'],
        'send_error' => ['Send error', 'issue', 'The sender reported an error.'],
        'ack_timeout' => ['Acknowledgment timed out', 'issue', 'No destination acknowledgment arrived before the deadline.'],
        'gave_up' => ['Retries exhausted', 'issue', 'The sender stopped retrying.']
    ];
    return $states[$status] ?? [(string)$status ?: 'Unknown', 'other', 'No interpretation is available.'];
}

function gb_mesh_insights($include_history = false) {
    $out = ['observations' => []];
    try {
        $db = gb_db();
        $out['nodes'] = [];
        $subscribers = gb_load_subscribers();
        foreach (gb_load_node_statuses() as $id => $s) {
            $out['nodes'][$id] = ['name' => (string)($subscribers[$id]['name'] ?? ''),
                'lastHeard' => $s['lastHeard'] ?? null,
                'snr' => $s['snr'] ?? null, 'hopsAway' => $s['hopsAway'] ?? null];
        }
        // Only publish these fields. The radio status file also contains private configuration.
        $raw = @file_get_contents('/opt/GuardianBridge/data/radio_status.json');
        $radio = is_string($raw) ? json_decode($raw, true) : null;
        $out['gateway'] = is_array($radio) ? [
            'connected' => $radio['connected'] ?? null,
            'generated_at' => $radio['generated_at'] ?? null,
            'node_id' => $radio['node_id'] ?? null,
            'firmware' => $radio['firmware_version'] ?? null,
            'preset' => $radio['modem_preset'] ?? null
        ] : null;
        foreach ($db->query("SELECT node_id,kind,observed,data FROM mesh_observations WHERE kind IN ('telemetry','neighbors','trace')") as $r) {
            $out['observations'][$r['node_id']][$r['kind']] = [
                'at' => (float)$r['observed'], 'data' => json_decode($r['data'], true) ?: []
            ];
        }
        if ($include_history) {
            $now = time();
            $windows = [3600, 86400, 604800];
            $health = [];
            foreach ($windows as $seconds) {
                $health[$seconds] = ['confirmed'=>0, 'pending'=>0, 'unconfirmed'=>0, 'issue'=>0, 'other'=>0];
            }
            $stmt = $db->prepare("SELECT status, COUNT(*) AS n FROM mesh_delivery_history
                                  WHERE updated >= ? AND updated <= ? GROUP BY status");
            foreach ($windows as $seconds) {
                $stmt->execute([$now - $seconds, $now]);
                foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
                    $group = gb_delivery_outcome($row['status'])[1];
                    $health[$seconds][$group] += (int)$row['n'];
                }
            }
            $history = [];
            foreach ($db->query("SELECT * FROM mesh_delivery_history ORDER BY updated DESC, id DESC LIMIT 200")->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $r['events'] = json_decode($r['events'], true) ?: [];
                $r['outcome'] = gb_delivery_outcome($r['status']);
                $history[] = $r;
            }
            $out['health'] = $health;
            $out['history'] = $history;
        }
    } catch (Throwable $e) {
        error_log('GuardianBridge mesh insights unavailable: ' . $e->getMessage());
    }
    return $out;
}
