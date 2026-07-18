<?php
/**
 * Uninstall cleanup for WebKernelAI Security.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$webkernelai_security_legacy_option_keys = [
	'webkernelai_site_token',
	'wk_override_enabled',
	'wk_control_config',
	'wk_security_hardening_config',
	'wk_taxonomy_controls_config',
	'wk_text_controls_config',
	'wk_advanced_security_config',
	'wk_advanced_security_history',
	'wka_db_schema_version',
	'wk_allowed_origin',
];

$webkernelai_security_prefixed_option_keys = [
	'webkernelai_security_site_token',
	'webkernelai_security_override_enabled',
	'webkernelai_security_control_config',
	'webkernelai_security_db_schema_version',
	'webkernelai_security_allowed_origin',
	'webkernelai_security_hardening_config',
	'webkernelai_security_taxonomy_controls_config',
	'webkernelai_security_text_controls_config',
	'webkernelai_security_advanced_security_config',
	'webkernelai_security_advanced_security_history',
	'webkernelai_security_options_migrated',
	'wka_seo_redirects',
	'wka_seo_schemas',
];

foreach ( array_merge( $webkernelai_security_legacy_option_keys, $webkernelai_security_prefixed_option_keys ) as $webkernelai_security_option_key ) {
	delete_option( $webkernelai_security_option_key );
}

global $wpdb;

$webkernelai_security_meta_table = $wpdb->prefix . 'webkernelai_meta';

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- uninstall cleanup.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $webkernelai_security_meta_table ) );
