<?php if (!defined('GB_MOP')) { http_response_code(404); exit; } // part of mop.php: not served on its own ?>
    <style>
        :root {
            color-scheme: dark;
            --panel-bg: rgba(17, 18, 20, 0.78);
            --panel-border: rgba(255, 255, 255, 0.08);
            --text: #e5e7eb;
            --muted: #a1a1aa;
            --accent: #60a5fa;
            --danger: #ef4444;
            --warn: #f59e0b;
            --ok: #10b981;
        }
        * { box-sizing: border-box; }
        html, body { height: 100%; margin: 0; font-family: 'Inter', sans-serif; background: #101112; color: var(--text); }
        #map { position: fixed; inset: 0; z-index: 1; background: #1f2937; }
        .panel {
            background: var(--panel-bg);
            border: 1px solid var(--panel-border);
            border-radius: 10px;
            backdrop-filter: blur(6px);
            color: var(--text);
        }
        #left-panel {
            position: fixed;
            top: 12px;
            left: 12px;
            width: clamp(200px, 18vw, 250px);
            max-height: calc(100% - 24px);
            display: flex;
            flex-direction: column;
            overflow: hidden;
            z-index: 900;
        }
        .panel-controls {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
            padding: 6px;
            border-bottom: 1px solid var(--panel-border);
            background: rgba(8, 9, 10, 0.55);
        }
        .operator-bar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 6px;
            padding: 6px 8px;
            border-bottom: 1px solid var(--panel-border);
            font-size: 0.72rem;
            color: var(--muted);
            background: rgba(8, 9, 10, 0.45);
        }
        .operator-name { color: var(--text); font-weight: 600; }
        .operator-actions { display: inline-flex; gap: 6px; align-items: center; }
        .gb-radio-btn { cursor: pointer; white-space: nowrap; font-family: inherit; }
        .gb-radio-btn[data-state="playing"] { background: rgba(129, 201, 149, 0.18); border-color: #81C995; color: #CEEAD6; }
        .gb-radio-btn[data-state="connecting"], .gb-radio-btn[data-state="waiting"] { background: rgba(253, 214, 99, 0.14); border-color: #FDD663; color: #FDE293; }
        .gb-radio-btn[data-state="resume"] { border-color: #8AB4F8; color: #D2E3FC; }
        .logout-btn {
            background: rgba(148, 163, 184, 0.12);
            border: 1px solid rgba(148, 163, 184, 0.35);
            color: var(--text);
            padding: 4px 8px;
            border-radius: 8px;
            font-size: 0.7rem;
            text-decoration: none;
        }
        .panel-btn {
            flex: 1 1 28%;
            font-size: 0.72rem;
            color: var(--muted);
            background: transparent;
            border: 1px solid rgba(255, 255, 255, 0.08);
            padding: 6px 4px;
            border-radius: 6px;
            cursor: pointer;
            transition: background 0.2s ease, color 0.2s ease, border-color 0.2s ease;
        }
        .panel-btn:hover {
            color: var(--text);
            border-color: rgba(96, 165, 250, 0.4);
            background: rgba(96, 165, 250, 0.08);
        }
        .panel-body { flex: 1; display: flex; flex-direction: column; gap: 6px; padding: 6px; min-height: 0; }
        .panel-title { font-size: 0.75rem; letter-spacing: 0.04em; text-transform: uppercase; color: var(--muted); display: flex; justify-content: space-between; align-items: center; gap: 8px; }
        .panel-title-right { display: flex; align-items: center; gap: 8px; }
        .node-scope-toggle {
            border: 1px solid rgba(255, 255, 255, 0.16);
            background: rgba(255, 255, 255, 0.06);
            color: var(--text);
            padding: 3px 8px;
            border-radius: 999px;
            font-size: 0.65rem;
            letter-spacing: 0.02em;
            cursor: pointer;
            text-transform: none;
        }
        .node-scope-toggle:hover {
            border-color: rgba(96, 165, 250, 0.45);
            background: rgba(96, 165, 250, 0.12);
        }
        .node-list { overflow-y: auto; display: flex; flex-direction: column; gap: 6px; padding-right: 4px; }
        .node-item {
            display: flex;
            gap: 8px;
            padding: 6px;
            border-radius: 6px;
            cursor: pointer;
            background: rgba(0, 0, 0, 0.18);
            border: 1px solid rgba(255, 255, 255, 0.06);
            transition: background 0.2s ease, border-color 0.2s ease;
        }
        .node-item:hover { background: rgba(0, 0, 0, 0.3); border-color: rgba(255, 255, 255, 0.12); }
        .node-item-sender { background: rgba(239, 68, 68, 0.14); border-color: rgba(239, 68, 68, 0.35); }
        .node-item-responder { background: rgba(16, 185, 129, 0.12); border-color: rgba(16, 185, 129, 0.32); }
        .node-item-ack { background: rgba(245, 158, 11, 0.14); border-color: rgba(245, 158, 11, 0.34); }
        .node-item-indent { margin-left: 14px; }
        .status-dot {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            margin-top: 4px;
            background: #6b7280;
            flex-shrink: 0;
        }
        .status-ok { background: var(--ok); }
        .status-warn { background: var(--warn); }
        .status-stale { background: var(--danger); }
        .status-sos { background: var(--danger); box-shadow: 0 0 6px rgba(239, 68, 68, 0.8); }
        .node-text { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
        .node-name { font-size: 0.8rem; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .node-meta { font-size: 0.7rem; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .node-role-sender { color: #fecaca; }
        .node-role-responder { color: #a7f3d0; }
        .node-role-ack { color: #fde68a; }
        .node-list-divider {
            font-size: 0.68rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94a3b8;
            margin: 4px 0 2px;
            padding-top: 6px;
            border-top: 1px solid rgba(255, 255, 255, 0.08);
        }
        .node-sos-message {
            margin-left: 14px;
            padding: 6px 8px;
            border-radius: 6px;
            border: 1px solid rgba(239, 68, 68, 0.28);
            background: rgba(239, 68, 68, 0.08);
            font-size: 0.7rem;
            color: #fecaca;
            line-height: 1.3;
        }
        .node-id { font-size: 0.7rem; color: #94a3b8; margin-left: 4px; }
        .font-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace; }
        .open-dm-chat {
            background: transparent;
            border: none;
            color: var(--accent);
            font-size: 0.78rem;
            cursor: pointer;
            padding: 0;
        }
        .open-dm-chat:hover { text-decoration: underline; }
        .card {
            background: rgba(0, 0, 0, 0.25);
            border: 1px solid var(--panel-border);
            border-radius: 12px;
            padding: 12px;
            display: flex;
            flex-direction: column;
            gap: 10px;
        }
        .card-title {
            font-size: 0.75rem;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: var(--muted);
        }
        .row {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            align-items: center;
        }
        .row-between {
            display: flex;
            flex-wrap: wrap;
            gap: 12px;
            align-items: center;
            justify-content: space-between;
        }
        .field {
            display: flex;
            flex-direction: column;
            gap: 4px;
            min-width: 160px;
        }
        .field.grow { flex: 1; }
        .grow { flex: 1; }
        label { font-size: 0.75rem; color: var(--muted); }
        input[type="text"],
        input[type="email"],
        input[type="password"],
        input[type="number"],
        input[type="time"],
        input[type="datetime-local"],
        textarea,
        select {
            background: rgba(15, 16, 18, 0.85);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 8px;
            color: var(--text);
            padding: 6px 8px;
            font-size: 0.8rem;
        }
        textarea { resize: vertical; min-height: 80px; }
        input:focus, textarea:focus, select:focus {
            outline: none;
            border-color: rgba(96, 165, 250, 0.5);
            box-shadow: 0 0 0 2px rgba(96, 165, 250, 0.2);
        }
        .btn {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            font-size: 0.78rem;
            padding: 6px 10px;
            border-radius: 8px;
            border: 1px solid rgba(255, 255, 255, 0.1);
            background: rgba(148, 163, 184, 0.12);
            color: var(--text);
            cursor: pointer;
        }
        .btn:hover { border-color: rgba(255, 255, 255, 0.2); }
        .btn-primary { background: rgba(96, 165, 250, 0.2); border-color: rgba(96, 165, 250, 0.5); }
        .btn-secondary { background: rgba(148, 163, 184, 0.12); border-color: rgba(148, 163, 184, 0.35); }
        .btn-red { background: rgba(239, 68, 68, 0.18); border-color: rgba(239, 68, 68, 0.45); color: #fecaca; }
        .btn-green { background: rgba(16, 185, 129, 0.2); border-color: rgba(16, 185, 129, 0.45); color: #d1fae5; }
        .btn-sm { padding: 4px 8px; font-size: 0.7rem; }
        .inline-block { display: inline-block; }
        .mr-2 { margin-right: 8px; }
        .alert {
            padding: 8px 10px;
            border-radius: 8px;
            border: 1px solid transparent;
            font-size: 0.78rem;
        }
        .alert.success {
            background: rgba(16, 185, 129, 0.15);
            border-color: rgba(16, 185, 129, 0.45);
            color: #d1fae5;
        }
        .alert.error {
            background: rgba(239, 68, 68, 0.15);
            border-color: rgba(239, 68, 68, 0.45);
            color: #fecaca;
        }
        .alert pre {
            margin: 6px 0 0;
            white-space: pre-wrap;
            font-size: 0.7rem;
        }
        .scroll-list {
            max-height: 200px;
            overflow-y: auto;
            display: flex;
            flex-direction: column;
            gap: 6px;
        }
        .list-item {
            background: rgba(0, 0, 0, 0.2);
            border: 1px solid rgba(255, 255, 255, 0.05);
            border-radius: 8px;
            padding: 8px;
            font-size: 0.75rem;
        }
        .table-wrap {
            overflow-x: auto;
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 8px;
        }
        .admin-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.78rem;
        }
        .admin-table th, .admin-table td {
            padding: 8px 10px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.06);
        }
        .admin-table th {
            font-size: 0.7rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: var(--muted);
            background: rgba(0, 0, 0, 0.2);
        }
        .admin-table tr:last-child td { border-bottom: none; }
        .role-pill {
            display: inline-block;
            padding: 2px 6px;
            border-radius: 6px;
            font-size: 0.65rem;
            margin-bottom: 4px;
        }
        .role-pill.status-ok {
            background: rgba(16, 185, 129, 0.2);
            border: 1px solid rgba(16, 185, 129, 0.4);
            color: #a7f3d0;
        }
        .role-pill.status-warn {
            background: rgba(245, 158, 11, 0.2);
            border: 1px solid rgba(245, 158, 11, 0.4);
            color: #fde68a;
        }
        .role-pill.status-muted {
            background: rgba(148, 163, 184, 0.12);
            border: 1px solid rgba(148, 163, 184, 0.3);
            color: var(--muted);
        }
        .pill-sos {
            display: inline-block;
            background: rgba(239, 68, 68, 0.2);
            border: 1px solid rgba(239, 68, 68, 0.45);
            color: #fecaca;
            border-radius: 999px;
            padding: 2px 6px;
            font-size: 0.65rem;
            margin-right: 6px;
        }
        .pill-timer, .pill-timer-overdue {
            display: inline-block;
            border-radius: 999px;
            padding: 2px 6px;
            font-size: 0.65rem;
            margin-right: 6px;
        }
        .pill-timer { background: rgba(245, 158, 11, 0.18); border: 1px solid rgba(245, 158, 11, 0.45); color: #fde68a; }
        .pill-timer-overdue { background: rgba(239, 68, 68, 0.85); border: 1px solid #ef4444; color: #fff; font-weight: 700; }
        .indent { padding-left: 16px; }
        .row-sos-sender { background: rgba(239, 68, 68, 0.12); }
        .row-sos-responder { background: rgba(16, 185, 129, 0.12); }
        .row-sos-ack { background: rgba(245, 158, 11, 0.12); }
        .row-sos-message td { background: rgba(239, 68, 68, 0.08); color: #fecaca; }
        .status-ok { color: #a7f3d0; }
        .status-warn { color: #fde68a; }
        .status-fail { color: #fecaca; }
        .status-muted { color: var(--muted); }
        .mt-2 { margin-top: 8px; }
        .placeholder {
            font-size: 0.75rem;
            color: var(--muted);
            padding: 10px 6px;
            border: 1px dashed rgba(255, 255, 255, 0.08);
            border-radius: 6px;
            background: rgba(0, 0, 0, 0.15);
        }
        #status-panel {
            position: fixed;
            right: 12px;
            bottom: 12px;
            width: clamp(220px, 22vw, 280px);
            max-width: calc(100% - 24px);
            padding: 8px 10px;
            z-index: 900;
            font-size: 0.72rem;
            line-height: 1.35;
        }
        #status-panel h3 {
            margin: 0 0 4px 0;
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--muted);
        }
        .status-line { display: flex; align-items: center; gap: 6px; }
        .status-pill { width: 7px; height: 7px; border-radius: 50%; background: #6b7280; display: inline-block; }
        .status-pill.ok { background: var(--ok); }
        .status-pill.fail { background: var(--danger); }
        .status-pill.warn { background: var(--warn); }
        .status-section { margin-bottom: 6px; }
        .status-section:last-child { margin-bottom: 0; }
        .status-muted { color: var(--muted); }

        .modal-overlay {
            position: fixed;
            inset: 0;
            background: rgba(0, 0, 0, 0.72);
            display: none;
            align-items: center;
            justify-content: center;
            z-index: 980;
            padding: 16px;
        }
        #user-edit-modal,
        #broadcast-edit-modal { z-index: 1005; }
        #confirm-action-modal { z-index: 1100; }
        .modal-overlay.active { display: flex; }
        .mop-flash { position: fixed; top: 0.75rem; left: 50%; transform: translateX(-50%); z-index: 1050; max-width: min(36rem, calc(100vw - 1.5rem));
            display: flex; gap: 0.75rem; align-items: flex-start; padding: 0.75rem 1rem; border-radius: 0.6rem;
            background: #12301f; border: 1px solid #2f7a4f; color: #c9f2d8; box-shadow: 0 8px 24px rgba(0,0,0,0.45); }
        .mop-flash.mop-flash-error { background: #3a1416; border-color: #9b3a3f; color: #ffd3d5; }
        .mop-flash button { background: none; border: 0; color: inherit; font-size: 1.4rem; line-height: 1; cursor: pointer; opacity: 0.7; }
        .modal-card {
            width: min(980px, 96vw);
            max-height: 90vh;
            display: flex;
            flex-direction: column;
            background: rgba(17, 18, 20, 0.97);
            border: 1px solid var(--panel-border);
            border-radius: 12px;
            overflow: hidden;
            box-shadow: 0 18px 40px rgba(0, 0, 0, 0.4);
        }
        .modal-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 12px 16px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        }
        .modal-header h2 {
            margin: 0;
            font-size: 1.05rem;
        }
        .modal-close {
            background: transparent;
            border: none;
            color: var(--muted);
            font-size: 1.2rem;
            cursor: pointer;
        }
        .modal-body {
            padding: 14px 16px 18px;
            overflow-y: auto;
            display: flex;
            flex-direction: column;
            gap: 14px;
        }
        .modal-footer {
            padding: 10px 16px;
            border-top: 1px solid rgba(255, 255, 255, 0.08);
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            background: rgba(10, 11, 12, 0.6);
        }
        .form-grid {
            display: grid;
            grid-template-columns: repeat(1, minmax(0, 1fr));
            gap: 12px;
        }
        .form-grid.columns-2 {
            grid-template-columns: repeat(1, minmax(0, 1fr));
        }
        @media (min-width: 900px) {
            .form-grid.columns-2 {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }
        .form-grid .span-2 { grid-column: span 2; }
        .checkbox-grid {
            display: flex;
            flex-wrap: wrap;
            gap: 8px 16px;
            background: rgba(0, 0, 0, 0.2);
            border-radius: 8px;
            padding: 8px;
        }
        .danger-label { color: #fca5a5; font-weight: 600; }
        .admin-note { font-size: 0.72rem; color: var(--muted); }
        .modal-section h3 {
            margin: 0 0 6px 0;
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: var(--muted);
        }
        .modal-table-wrap {
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 8px;
            overflow: hidden;
            background: rgba(0, 0, 0, 0.2);
        }
        .modal-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.78rem;
        }
        .modal-table th,
        .modal-table td {
            padding: 8px 10px;
            text-align: left;
            border-bottom: 1px solid rgba(255, 255, 255, 0.06);
        }
        .modal-table th {
            font-size: 0.7rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: var(--muted);
            background: rgba(0, 0, 0, 0.2);
        }
        .modal-table tr:last-child td { border-bottom: none; }
        #dm-chat-modal {
            position: fixed;
            inset: 0;
            background: rgba(0, 0, 0, 0.7);
            display: none;
            align-items: center;
            justify-content: center;
            z-index: 1000;
        }
        .chat-card {
            width: min(520px, 92vw);
            max-height: 85vh;
            display: flex;
            flex-direction: column;
            background: rgba(17, 18, 20, 0.95);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 12px;
            overflow: hidden;
        }
        .chat-header {
            padding: 10px 12px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            font-size: 0.9rem;
        }
        .chat-header-actions {
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .chat-header button {
            background: transparent;
            border: none;
            color: var(--muted);
            font-size: 1.1rem;
            cursor: pointer;
        }
        .chat-map-btn {
            background: rgba(96, 165, 250, 0.15);
            color: var(--text);
            border: 1px solid rgba(96, 165, 250, 0.4);
            border-radius: 8px;
            padding: 4px 10px;
            font-size: 0.75rem;
            cursor: pointer;
        }
        .chat-map-btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
        }
        #dm-chat-window { flex: 1; overflow-y: auto; padding: 10px; }
        #dm-chat-messages-container { display: flex; flex-direction: column; gap: 8px; }
        .message { max-width: 82%; padding: 0.35rem 0.75rem; border-radius: 0.7rem; border: 1px solid transparent; }
        .message-incoming { align-self: flex-start; border-top-left-radius: 0; border-left: 3px solid #60a5fa; background: rgba(96, 165, 250, 0.08); }
        .message-outgoing { align-self: flex-end; border-bottom-right-radius: 0; border-right: 3px solid #a78bfa; background: rgba(167, 139, 250, 0.08); }
        .message-system { align-self: center; max-width: 90%; background: rgba(148, 163, 184, 0.12); border: 1px dashed rgba(148, 163, 184, 0.35); }
        .message-username { font-size: 0.7rem; font-weight: 600; margin-bottom: 2px; }
        .message-content { font-size: 0.8rem; line-height: 1.3; white-space: pre-wrap; word-break: break-word; }
        .message-meta { font-size: 0.65rem; color: var(--muted); margin-top: 2px; }
        .bell-indicator { font-size: 0.65rem; color: #facc15; margin-right: 4px; }
        .dm-prefix { font-size: 0.7rem; font-weight: 600; color: #facc15; margin-right: 4px; }
        .chat-username {
            background: none;
            border: none;
            color: inherit;
            padding: 0;
            font-family: inherit;
            text-align: left;
            cursor: pointer;
        }
        .chat-username:hover {
            color: #93c5fd;
            text-decoration: underline;
        }
        .chat-title-button {
            font-size: inherit;
            font-weight: 600;
            color: var(--text);
        }
        .chat-title-button:disabled {
            cursor: default;
            color: var(--muted);
            text-decoration: none;
        }
        .chat-form {
            display: flex;
            gap: 6px;
            padding: 8px 10px 10px;
            border-top: 1px solid rgba(255, 255, 255, 0.08);
            background: rgba(10, 11, 12, 0.6);
        }
        .chat-form textarea {
            flex: 1;
            resize: none;
            background: rgba(15, 16, 18, 0.8);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 8px;
            color: var(--text);
            font-size: 0.8rem;
            padding: 6px 8px;
            min-height: 42px;
        }
        .chat-form button {
            background: rgba(96, 165, 250, 0.15);
            color: var(--text);
            border: 1px solid rgba(96, 165, 250, 0.4);
            border-radius: 8px;
            padding: 6px 10px;
            font-size: 0.75rem;
            cursor: pointer;
        }
        .chat-form button.secondary {
            background: rgba(148, 163, 184, 0.08);
            border-color: rgba(148, 163, 184, 0.3);
        }
        .chat-form button:disabled { opacity: 0.5; cursor: not-allowed; }
        .chat-panel {
            display: flex;
            flex-direction: column;
            height: min(72vh, 620px);
            background: rgba(12, 13, 14, 0.5);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 12px;
            overflow: hidden;
        }
        .chat-panel-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            padding: 12px 14px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            font-size: 0.9rem;
        }
        .chat-filters {
            display: flex;
            align-items: center;
            gap: 10px;
            font-size: 0.75rem;
            color: var(--muted);
        }
        .chat-filters label { display: flex; align-items: center; gap: 6px; cursor: pointer; }
        .filter-checkbox { accent-color: #60a5fa; }
        .chat-group-tabs-wrap {
            padding: 8px 12px 10px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            background: rgba(0, 0, 0, 0.2);
        }
        .chat-group-tabs {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
        }
        .chat-group-tab {
            border: 1px solid rgba(148, 163, 184, 0.35);
            background: rgba(30, 41, 59, 0.55);
            color: var(--text);
            border-radius: 999px;
            font-size: 0.7rem;
            font-weight: 700;
            padding: 4px 10px;
            cursor: pointer;
            transition: border-color 0.2s, background-color 0.2s, opacity 0.2s;
        }
        .chat-group-tab:hover {
            border-color: rgba(96, 165, 250, 0.9);
        }
        .chat-group-tab.active {
            border-color: rgba(96, 165, 250, 0.9);
            background: rgba(30, 64, 175, 0.35);
        }
        .chat-group-tab.locked {
            opacity: 0.5;
            cursor: not-allowed;
        }
        .chat-group-caption {
            margin-top: 6px;
            font-size: 0.7rem;
            color: var(--muted);
        }
        #chat-window { flex: 1; overflow-y: auto; padding: 12px; }
        #chat-messages-container { display: flex; flex-direction: column; gap: 8px; }
        .user-info-popup {
            position: fixed;
            top: 18px;
            right: 18px;
            width: min(360px, 92vw);
            max-height: 80vh;
            display: none;
            flex-direction: column;
            background: rgba(15, 16, 18, 0.96);
            border: 1px solid rgba(255, 255, 255, 0.12);
            border-radius: 12px;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.55);
            z-index: 1600;
        }
        .user-info-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            padding: 10px 12px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            font-size: 0.9rem;
        }
        .user-info-actions {
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .user-info-close {
            background: transparent;
            border: none;
            color: var(--muted);
            font-size: 1.1rem;
            cursor: pointer;
            min-width: 24px;
            line-height: 1;
            text-align: center;
        }
        .user-info-popup.minimized { max-height: none; }
        .user-info-popup.minimized .user-info-body { display: none; }
        .user-info-body {
            padding: 12px;
            overflow-y: auto;
            font-size: 0.78rem;
            display: grid;
            gap: 8px;
        }
        .user-info-row {
            display: grid;
            grid-template-columns: 110px 1fr;
            gap: 8px;
            align-items: start;
        }
        .user-info-label { color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; font-size: 0.62rem; }
        .user-info-value { color: var(--text); word-break: break-word; white-space: pre-wrap; }
        .ops-notes-editor {
            display: grid;
            gap: 6px;
            margin-top: 4px;
        }
        .ops-notes-input {
            width: 100%;
            min-height: 84px;
            resize: vertical;
            border-radius: 8px;
            border: 1px solid rgba(148, 163, 184, 0.35);
            background: rgba(15, 23, 42, 0.6);
            color: var(--text);
            padding: 8px 10px;
            font-size: 0.76rem;
            line-height: 1.35;
        }
        .ops-notes-actions {
            display: flex;
            align-items: center;
            gap: 8px;
            justify-content: space-between;
        }
        .ops-notes-save-btn {
            border: 1px solid rgba(74, 222, 128, 0.55);
            background: rgba(22, 101, 52, 0.45);
            color: #dcfce7;
            border-radius: 999px;
            padding: 4px 12px;
            font-size: 0.68rem;
            font-weight: 700;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            cursor: pointer;
        }
        .ops-notes-save-btn:disabled {
            opacity: 0.6;
            cursor: wait;
        }
        .ops-notes-status {
            font-size: 0.65rem;
            color: var(--muted);
            min-height: 1em;
        }
        .ops-notes-status.ok { color: #86efac; }
        .ops-notes-status.err { color: #fca5a5; }
        .sos-popup-container {
            position: fixed;
            right: 12px;
            bottom: 12px;
            width: min(380px, 94vw);
            display: none;
            flex-direction: column;
            gap: 8px;
            z-index: 1500;
            pointer-events: none;
        }
        .sos-popup {
            width: 100%;
            max-height: 70vh;
            display: flex;
            flex-direction: column;
            background: rgba(20, 10, 10, 0.96);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-left: 4px solid #ef4444;
            border-radius: 12px;
            box-shadow: 0 12px 30px rgba(0, 0, 0, 0.6);
            pointer-events: auto;
            overflow: hidden;
        }
        .sos-popup-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            padding: 10px 12px;
            border-bottom: 1px solid rgba(239, 68, 68, 0.25);
        }
        .sos-popup-actions {
            display: flex;
            align-items: center;
            gap: 6px;
            flex-shrink: 0;
        }
        .sos-popup-map {
            background: rgba(239, 68, 68, 0.18);
            border: 1px solid rgba(239, 68, 68, 0.45);
            color: #fecaca;
            padding: 3px 10px;
            border-radius: 999px;
            font-size: 0.7rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            cursor: pointer;
        }
        .sos-popup-map:disabled {
            opacity: 0.5;
            cursor: not-allowed;
        }
        .sos-popup-title {
            flex: 1;
            min-width: 0;
            font-size: 0.85rem;
            font-weight: 700;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: #fecaca;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .sos-popup-close {
            background: transparent;
            border: none;
            color: #fecaca;
            font-size: 1.2rem;
            cursor: pointer;
            min-width: 24px;
            line-height: 1;
            text-align: center;
        }
        .sos-popup.minimized {
            max-height: none;
        }
        .sos-popup.minimized .sos-popup-body { display: none; }
        .sos-popup-body {
            padding: 10px 12px 12px;
            overflow-y: auto;
            display: grid;
            gap: 10px;
            font-size: 0.78rem;
        }
        .sos-popup-section {
            font-size: 0.62rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: var(--muted);
            margin-top: 2px;
        }
        .sos-popup-summary,
        .sos-popup-info {
            display: grid;
            gap: 8px;
        }
        .sos-popup .user-info-row { grid-template-columns: 90px 1fr; }

        .leaflet-popup-content-wrapper, .leaflet-popup-tip {
            background: rgba(17, 18, 20, 0.95);
            color: var(--text);
            border: 1px solid rgba(255, 255, 255, 0.08);
            box-shadow: 0 3px 14px rgba(0, 0, 0, 0.4);
        }
        @keyframes flash-red {
            0%, 100% { background-color: #dc2626; }
            50% { background-color: #ef4444; }
        }
        /* The flashing SOS banner sits above the map and every panel (its Tailwind classes are not
           loaded on this page); --gb-banner-h moves the panels and map controls down while it shows. */
        #sos-banner {
            animation: flash-red 1s infinite;
            position: fixed; top: 0; left: 0; right: 0; z-index: 1700;
            padding: 0.6rem 0.9rem; color: #fff; justify-content: space-between; align-items: center; gap: 0.75rem;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.5);
        }
        #left-panel { top: calc(12px + var(--gb-banner-h, 0px)); max-height: calc(100% - 24px - var(--gb-banner-h, 0px)); }
        .leaflet-top { top: var(--gb-banner-h, 0px); }
        /* On a short or narrow screen the status summary scrolls instead of running under the banner. */
        .mop-wx-alert { margin-top: 3px; padding: 2px 6px; border-left: 3px solid #FDD663; border-radius: 4px; background: rgba(253,214,99,.08); }
        .mop-wx-alert.mop-wx-bad { border-left-color: #F28B82; background: rgba(242,139,130,.10); }
        .mop-wx-alert.mop-wx-warn { border-left-color: #FCAD70; background: rgba(252,173,112,.08); }
        #status-panel { max-height: calc(100% - 24px - var(--gb-banner-h, 0px)); overflow-y: auto; }

        .sos-banner-content {
            display: flex;
            flex-direction: column;
            gap: 2px;
            text-align: left;
            flex: 1;
            min-width: 0;
        }
        .sos-banner-title {
            font-size: 1rem;
            font-weight: 700;
            line-height: 1.2;
        }
        .sos-banner-details {
            font-size: 0.85rem;
            font-weight: 500;
            opacity: 0.95;
            line-height: 1.2;
            word-break: break-word;
        }
        .sos-banner-actions {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-left: 12px;
            flex-wrap: wrap;
            justify-content: flex-end;
        }
        .sos-banner-content { min-width: 0; }
        /* Narrow screens: the message gets the full width, the buttons go on a row under it. */
        @media (max-width: 640px) {
            #sos-banner { flex-wrap: wrap; padding: 0.5rem 0.6rem; gap: 0.4rem; }
            .sos-banner-content { flex: 1 1 100%; }
            .sos-banner-actions { margin-left: 0; flex: 1 1 100%; justify-content: flex-start; gap: 6px; }
            .sos-banner-btn { white-space: nowrap; }
        }
        .sos-banner-btn {
            background: rgba(15, 16, 18, 0.28);
            border: 1px solid rgba(255, 255, 255, 0.35);
            color: #fff;
            padding: 4px 10px;
            border-radius: 999px;
            font-size: 0.75rem;
            cursor: pointer;
        }
        .sos-banner-btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
        }
        .leaflet-popup-content { margin: 10px 12px; }
        .leaflet-control-attribution { font-size: 0.65rem; }
        .leaflet-top.leaflet-left { margin-left: clamp(210px, 19vw, 260px); }
        @media (max-width: 720px) {
            #left-panel { width: clamp(175px, 40vw, 220px); }
            .leaflet-top.leaflet-left { margin-left: clamp(185px, 38vw, 230px); }
        }
        .gb-ops-banners { position: fixed; left: 50%; bottom: 14px; transform: translateX(-50%); z-index: 1200; display: flex; flex-direction: column; gap: 8px; width: min(760px, 94vw); pointer-events: none; }
        .gb-banner { pointer-events: auto; padding: 10px 14px; border-radius: 8px; font-size: 14px; line-height: 1.35; box-shadow: 0 6px 24px rgba(0,0,0,0.5); color: #fff; }
        .gb-banner[hidden] { display: none; }
        .gb-banner-red { background: #b91c1c; border: 2px solid #fecaca; }
        .gb-banner-amber { background: #92400e; border: 2px solid #fcd34d; }
        .gb-banner-btn { margin-left: 8px; padding: 3px 10px; border-radius: 6px; background: #fff; color: #111; font-weight: 600; }
        .gb-banner-link { color: #fff; text-decoration: underline; font-weight: 700; margin-left: 6px; }
        .gb-link-btn { background: none; border: none; padding: 0; color: #93c5fd; text-decoration: underline; cursor: pointer; font-size: inherit; }
        .gb-device { margin-top: 6px; font-size: 12px; display: flex; flex-direction: column; gap: 2px; }
        .gb-welfare-row { display: grid; grid-template-columns: 70px 1fr; gap: 0 8px; padding: 4px 0; border-top: 1px solid rgba(148,163,184,0.15); font-size: 12px; }
        .gb-welfare-row > span:nth-child(3), .gb-welfare-row > :nth-child(4) { grid-column: 2; }
        .gb-welfare-row.gb-help > span:first-child { color: #fca5a5; font-weight: 700; }
        .gb-count-help { color: #fca5a5; font-weight: 700; } .gb-count-pending { color: #fcd34d; } .gb-count-ok { color: #86efac; }
        .gb-sos-warning { background: rgba(185,28,28,0.35); border: 1px solid #f87171; border-radius: 6px; padding: 6px 8px; margin-bottom: 6px; font-weight: 600; }
        #sos-banner.sos-banner-drill { background: #1d4ed8 !important; }
        .sos-popup-drill { outline: 3px dashed #60a5fa; }
        /* An open panel (Chat, Users, ...) never sits under the SOS cards or the warning banners: the
           SOS cards shrink to their title line at the top edge, the panel keeps clear of both. */
        body.gb-modal-open .sos-popup-container { top: calc(12px + var(--gb-banner-h, 0px)); bottom: auto !important; }
        body.gb-modal-open .sos-popup { max-height: none !important; }
        body.gb-modal-open .sos-popup .sos-popup-body { display: none; }
        .modal-overlay, #dm-chat-modal {
            padding-top: var(--gb-top-reserve, 16px); padding-bottom: var(--gb-bottom-reserve, 16px); box-sizing: border-box;
        }
        .modal-card, .chat-card {
            max-height: min(90vh, calc(100vh - var(--gb-top-reserve, 16px) - var(--gb-bottom-reserve, 16px))) !important;
        }

        /* ---- MAP look: the same colours, cards and buttons as the admin panel (map.php). ---- */
        :root {
            --panel-bg: rgba(30, 31, 32, 0.95);
            --panel-border: #3C4043;
            --text: #E3E3E3;
            --muted: #9AA0A6;
            --accent: #89B3F8;
            --warn: #FDD663;
            --ok: #81C995;
        }
        html, body { background: #131314; }
        .panel { box-shadow: 0 8px 28px rgba(0, 0, 0, 0.45); }
        .mop-brand { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-bottom: 1px solid var(--panel-border); }
        .mop-brand img { width: 28px; height: 28px; flex-shrink: 0; }
        .mop-brand-title { font-weight: 700; font-size: 0.95rem; line-height: 1.1; background: linear-gradient(to right, #60a5fa, #c084fc, #f87171); -webkit-background-clip: text; background-clip: text; color: transparent; }
        .mop-brand-sub { font-size: 0.68rem; color: var(--muted); }
        .panel-controls, .operator-bar { background: transparent; border-bottom-color: var(--panel-border); }
        .card { background: #1E1F20; border-color: var(--panel-border); }
        .panel-btn { color: #E3E3E3; background: #2D2E30; border: 1px solid transparent; font-weight: 600; }
        .panel-btn:hover { background: #3C4043; border-color: transparent; }
        .logout-btn, .node-scope-toggle { background: #3C4043; border: 1px solid transparent; color: #E3E3E3; font-weight: 600; }
        .logout-btn:hover, .node-scope-toggle:hover { background: #525355; border-color: transparent; }
        input[type="text"], input[type="email"], input[type="password"], input[type="number"], input[type="time"],
        input[type="datetime-local"], textarea, select { background: #1E1F20; border-color: #3C4043; color: #E3E3E3; }
        input:focus, textarea:focus, select:focus { border-color: #89B3F8; box-shadow: 0 0 0 2px rgba(137, 179, 248, 0.3); }
        input::placeholder, textarea::placeholder { color: #8E918F; }
        .btn { font-weight: 600; border: 1px solid transparent; background: #3C4043; color: #E3E3E3; transition: background 0.2s; }
        .btn:hover { border-color: transparent; background: #525355; }
        .btn-primary { background: #89B3F8; color: #131314; }
        .btn-primary:hover { background: #A58AFB; }
        .btn-secondary { background: #3C4043; color: #E3E3E3; }
        .btn-secondary:hover { background: #525355; }
        .btn-red { background: #F28B82; color: #131314; }
        .btn-red:hover { background: #F485A5; }
        .btn-green { background: #81C995; color: #131314; }
        .btn-green:hover { background: #A5D6A7; }
        .btn:disabled { opacity: 0.5; cursor: not-allowed; }
        /* Queues: one line each with a count; open by themselves when something is waiting. */
        details.gb-qcard { display: block; }
        details.gb-qcard > summary { display: flex; justify-content: space-between; align-items: center; gap: 8px; cursor: pointer; list-style: none; }
        details.gb-qcard > summary::-webkit-details-marker { display: none; }
        details.gb-qcard[open] > summary { margin-bottom: 10px; }
        .gb-count { min-width: 1.8rem; text-align: center; padding: 1px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; background: #2D2E30; color: #9AA0A6; letter-spacing: 0; }
        .gb-count.gb-count-on { background: #FDD663; color: #131314; }
        /* Controls that do something are buttons, not underlined links. */
        .gb-link-btn { display: inline-block; background: #3C4043; color: #E3E3E3; border: 0; border-radius: 6px; padding: 3px 10px; margin: 2px 0; font-size: 0.75rem; font-weight: 600; text-decoration: none; cursor: pointer; }
        .gb-link-btn:hover { background: #525355; }
</style>
