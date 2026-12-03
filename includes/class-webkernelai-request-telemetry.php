<?php
if (!defined('ABSPATH')) {
    exit;
}

class WebKernelAI_Request_Telemetry {
    const BUFFER_TRANSIENT = 'wka_req_telemetry_buffer';
    const MAX_BUFFER = 50;
    const FLUSH_THRESHOLD = 15;

    public static function record($outcome, $extra = array()) {
        if (!class_exists('WebKernelAI_Security_Identity') || !WebKernelAI_Security_Identity::is_connected()) {
            return;
        }
        $site_id = WebKernelAI_Security_Identity::get_site_id();
        $hmac_secret = WebKernelAI_Security_Identity::decrypt_hmac_secret();
        if (empty($site_id) || empty($hmac_secret)) {
            return;
        }

        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
        $raw_uri = isset($_SERVER['REQUEST_URI']) ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $parsed = wp_parse_url($raw_uri);
        $path = isset($parsed['path']) ? $parsed['path'] : '/';

        $query_param_names = array();
        if (!empty($parsed['query'])) {
            parse_str($parsed['query'], $q_arr);
            $query_param_names = array_slice(array_keys($q_arr), 0, 30);
        }

        $entry = array(
            'request_id' => 'req_' . bin2hex(random_bytes(8)),
            'timestamp' => gmdate('c'),
            'method' => $method,
            'host' => isset($_SERVER['HTTP_HOST']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST'])) : '',
            'path' => substr($path, 0, 1024),
            'query_param_names' => $query_param_names,
            'client_ip' => isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '',
            'user_agent' => isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 512) : '',
            'outcome' => strtoupper($outcome),
            'threat_category' => isset($extra['threat_category']) ? $extra['threat_category'] : null,
            'severity' => isset($extra['severity']) ? $extra['severity'] : null,
            'mitigation_action' => isset($extra['mitigation_action']) ? $extra['mitigation_action'] : null,
            'block_reason' => isset($extra['block_reason']) ? $extra['block_reason'] : null,
            'sdk_version' => defined('WEBKERNELAI_SECURITY_VERSION') ? WEBKERNELAI_SECURITY_VERSION : '1.1.0',
        );

        $buffer = get_transient(self::BUFFER_TRANSIENT);
        if (!is_array($buffer)) {
            $buffer = array();
        }
        if (count($buffer) >= self::MAX_BUFFER) {
            array_shift($buffer);
        }
        $buffer[] = $entry;

        // Priority flush on blocked/rate-limited or when threshold reached
        if (in_array($entry['outcome'], array('BLOCKED', 'RATE_LIMITED', 'FLAGGED'), true) || count($buffer) >= self::FLUSH_THRESHOLD) {
            delete_transient(self::BUFFER_TRANSIENT);
            self::flush($buffer, $site_id, $hmac_secret);
        } else {
            set_transient(self::BUFFER_TRANSIENT, $buffer, 300);
        }
    }

    private static function flush($requests, $site_id, $hmac_secret) {
        $base_url = rtrim(get_option('webkernelai_control_plane_url', 'https://api.webkernelai.com'), '/');
        $path = '/api/v1/security/telemetry/ingest';
        $body = wp_json_encode(array('requests' => $requests));
        $timestamp = (string) time();
        $nonce = bin2hex(random_bytes(8));
        $body_hash = hash('sha256', $body);
        $canonical = "POST\n{$path}\n{$timestamp}\n{$nonce}\n{$body_hash}";

        $key = (strlen($hmac_secret) === 128 && ctype_xdigit($hmac_secret)) ? hex2bin($hmac_secret) : $hmac_secret;
        $signature = hash_hmac('sha256', $canonical, $key);

        wp_remote_post($base_url . $path, array(
            'timeout' => 2,
            'blocking' => false,
            'headers' => array(
                'Content-Type' => 'application/json',
                'X-WebKernelAI-Site-ID' => $site_id,
                'X-WebKernelAI-Timestamp' => $timestamp,
                'X-WebKernelAI-Nonce' => $nonce,
                'X-WebKernelAI-Signature' => $signature,
            ),
            'body' => $body,
        ));
    }
}
