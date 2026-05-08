<?php
/**
 * Uninstall cleanup for WebKernelAI Security.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$legacy_options = [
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

$prefixed_options = [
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
];

foreach ( array_merge( $legacy_options, $prefixed_options ) as $option_name ) {
	delete_option( $option_name );
}

global $wpdb;
$table_name = $wpdb->prefix . 'webkernelai_meta';
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- uninstall cleanup.
$wpdb->query( "DROP TABLE IF EXISTS `{$table_name}`" );
