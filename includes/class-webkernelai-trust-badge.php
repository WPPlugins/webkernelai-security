<?php
if (!defined('ABSPATH')) {
    exit;
}

class WebKernelAI_Trust_Badge {
    public static function init() {
        if (get_option('webkernelai_trust_badge_enabled', false)) {
            add_action('wp_enqueue_scripts', [__CLASS__, 'enqueue_badge']);
            add_filter('script_loader_tag', [__CLASS__, 'add_badge_attributes'], 10, 2);
        }
    }

    public static function enqueue_badge() {
        wp_enqueue_script(
            'webkernelai-trust-badge',
            'https://cdn.webkernelai.com/badge.js',
            [],
            '1.2.0',
            true
        );
    }

    public static function add_badge_attributes($tag, $handle) {
        if ('webkernelai-trust-badge' !== $handle) {
            return $tag;
        }
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        $theme = get_option('webkernelai_trust_badge_theme', 'dark');
        $variant = get_option('webkernelai_trust_badge_variant', 'secured');
        $position = get_option('webkernelai_trust_badge_position', 'right');

        $attrs = ' defer'
            . ' data-site="' . esc_attr($host) . '"'
            . ' data-theme="' . esc_attr($theme) . '"'
            . ' data-variant="' . esc_attr($variant) . '"'
            . ' data-position="' . esc_attr($position) . '"';

        return str_replace(' src=', $attrs . ' src=', $tag);
    }
}
