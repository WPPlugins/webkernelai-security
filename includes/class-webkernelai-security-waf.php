<?php
/**
 * Modular Web Application Firewall (WAF) rule engine.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lightweight, high-performance WAF.
 */
class WebKernelAI_Security_WAF {

	/**
	 * Initialize the WAF engine early.
	 */
	public static function init() {
		add_action( 'plugins_loaded', [ __CLASS__, 'evaluate_request' ], 1 );
	}

	/**
	 * Default built-in WAF rules matching common SQLi and XSS patterns.
	 */
	public static function default_rules() {
		return [
			[
				'id'         => 1001,
				'priority'   => 10,
				'name'       => 'SQL Injection Filter',
				'enabled'    => true,
				'conditions' => [
					[
						'field'   => 'REQUEST_URI',
						'type'    => 'regex',
						'pattern' => '/union\\s+(all\\s+)?select/i',
					],
					[
						'field'   => 'REQUEST_URI',
						'type'    => 'regex',
						'pattern' => '/concat\\(/i',
					],
				],
				'action'     => 'block',
			],
			[
				'id'         => 1002,
				'priority'   => 20,
				'name'       => 'Cross Site Scripting Filter',
				'enabled'    => true,
				'conditions' => [
					[
						'field'   => 'REQUEST_URI',
						'type'    => 'regex',
						'pattern' => '/<script[^>]*>/i',
					],
					[
						'field'   => 'REQUEST_URI',
						'type'    => 'regex',
						'pattern' => '/javascript:/i',
					],
				],
				'action'     => 'block',
			],
		];
	}

	/**
	 * Run the rule evaluation engine on the incoming HTTP request.
	 */
	public static function evaluate_request() {
		// Connected-Only Gate: WAF is inactive until paired with WebKernelAI Dashboard and enabled
		if ( ! class_exists( 'WebKernelAI_Security_Identity' ) || ! WebKernelAI_Security_Identity::is_connected() ) {
			return;
		}
		if ( ! get_option( 'webkernelai_security_override_enabled', false ) ) {
			return;
		}
		// Do not block REST API requests originating from WebKernelAI SaaS dashboard
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			$route = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
			if ( false !== strpos( $route, '/webkernelai/v1' ) ) {
				return;
			}
		}

		$rules = get_option( 'webkernelai_security_waf_rules', self::default_rules() );
		if ( ! is_array( $rules ) || empty( $rules ) ) {
			return;
		}

		// Sort rules by priority ASC
		usort(
			$rules,
			function ( $a, $b ) {
				return (int) ( $a['priority'] ?? 100 ) - (int) ( $b['priority'] ?? 100 );
			}
		);

		foreach ( $rules as $rule ) {
			if ( empty( $rule['enabled'] ) ) {
				continue;
			}

			$matched = false;
			foreach ( $rule['conditions'] as $condition ) {
				$field_value = self::get_field_value( $condition['field'] );
				if ( self::match_condition( $field_value, $condition ) ) {
					$matched = true;
					break;
				}
			}

			if ( $matched ) {
				self::execute_action( $rule );
			}
		}
	}

	/**
	 * Fetch field values from request globals.
	 */
	private static function get_field_value( $field ) {
		switch ( strtoupper( $field ) ) {
			case 'REQUEST_URI':
				return isset( $_SERVER['REQUEST_URI'] ) ? urldecode( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : '';
			case 'USER_AGENT':
				return isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
			case 'QUERY_STRING':
				return isset( $_SERVER['QUERY_STRING'] ) ? sanitize_text_field( wp_unslash( $_SERVER['QUERY_STRING'] ) ) : '';
			default:
				return '';
		}
	}

	/**
	 * Match condition parameters.
	 */
	private static function match_condition( $value, $condition ) {
		if ( empty( $value ) ) {
			return false;
		}
		$type    = $condition['type'] ?? 'contains';
		$pattern = $condition['pattern'] ?? '';

		if ( 'regex' === $type ) {
			return (bool) preg_match( $pattern, $value );
		}

		if ( 'contains' === $type ) {
			return false !== strpos( strtolower( $value ), strtolower( $pattern ) );
		}

		return false;
	}

	/**
	 * Block request or log event based on WAF action rules.
	 */
	private static function execute_action( $rule ) {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';
		
		// Log the WAF block
		WebKernelAI_Security_DB::log_event(
			'waf_block',
			'high',
			[
				'rule_id'   => $rule['id'],
				'rule_name' => $rule['name'],
				'ip'        => $ip,
			]
		);

		if ( 'block' === $rule['action'] ) {
			status_header( 403 );
			wp_die(
				esc_html__( 'Request blocked by WebKernelAI WAF protection rules.', 'webkernelai-security' ),
				esc_html__( 'Request Blocked', 'webkernelai-security' ),
				[ 'response' => 403 ]
			);
		}
	}
}
