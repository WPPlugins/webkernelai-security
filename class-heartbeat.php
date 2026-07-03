<?php
/**
 * Heartbeat construction and signing for WebKernelAI Security.
 *
 * Builds a signed heartbeat payload that the control-plane dispatcher sends to
 * the WebKernelAI dashboard at regular intervals.  The heartbeat reports the
 * current plugin version, environment, enabled modules, declared capabilities,
 * and an integrity hash of the main plugin file so the dashboard can detect
 * unexpected modifications.
 *
 * @package WebKernelAI_Security
 * @since   1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WebKernelAI_Security_Heartbeat
 *
 * Responsible for:
 *  - Assembling a complete heartbeat payload from the current environment.
 *  - Signing the payload with HMAC-SHA256 using the site's HMAC secret.
 *  - Tracking the last-sent timestamp to enforce a 5-minute minimum interval.
 *
 * @since 1.0.0
 */
class WebKernelAI_Security_Heartbeat {

	/**
	 * Minimum number of seconds between heartbeat transmissions.
	 *
	 * @since 1.0.0
	 * @var   int
	 */
	private const MIN_INTERVAL_SECONDS = 300; // 5 minutes.

	/**
	 * Declared capabilities advertised in every heartbeat.
	 *
	 * These strings tell the control plane which optional protocol features
	 * this plugin build supports.
	 *
	 * @since 1.0.0
	 * @var   string[]
	 */
	private const STATIC_CAPABILITIES = array(
		'signed_requests',
		'policy_packages',
		'ed25519',
		'hkdf',
	);

	// -------------------------------------------------------------------------
	// Private helpers
	// -------------------------------------------------------------------------

	/**
	 * Determine which security modules are currently active.
	 *
	 * A module is considered "enabled" when its corresponding option is truthy.
	 * The mapping between module slugs and option names is defined inline so
	 * that adding new modules requires editing only this method.
	 *
	 * @since  1.0.0
	 * @return string[] Array of enabled module slugs.
	 */
	private function get_enabled_modules(): array {
		/**
		 * Map of module slug => WordPress option name.
		 *
		 * Each entry reflects a feature that has a toggle in the plugin settings.
		 */
		$module_option_map = array(
			'waf'            => WebKernelAI_Security_Options::WAF_ENABLED,
			'seo'            => WebKernelAI_Security_Options::SEO_ENABLED,
			'malware_scanner' => WebKernelAI_Security_Options::MALWARE_SCANNER_ENABLED,
			'schema'         => WebKernelAI_Security_Options::SCHEMA_ENABLED,
			'hardening'      => WebKernelAI_Security_Options::HARDENING_ENABLED,
		);

		$enabled = array();

		foreach ( $module_option_map as $slug => $option_name ) {
			if ( (bool) get_option( $option_name, false ) ) {
				$enabled[] = $slug;
			}
		}

		return $enabled;
	}

	/**
	 * Determine which protocol capabilities are available in this environment.
	 *
	 * Capabilities are derived from the PHP extensions that are loaded at
	 * runtime.  The static capability list is always included; extensions
	 * gate the cryptography-specific entries.
	 *
	 * @since  1.0.0
	 * @return string[] Array of capability strings.
	 */
	private function get_capabilities(): array {
		$caps = self::STATIC_CAPABILITIES;

		// Advertise sodium only when the extension is available.
		if ( ! in_array( 'ed25519', $caps, true ) && function_exists( 'sodium_crypto_sign_keypair' ) ) {
			$caps[] = 'ed25519';
		}

		// Advertise hash-based key derivation if hash extension supports HKDF.
		if ( ! in_array( 'hkdf', $caps, true ) && function_exists( 'hash_hkdf' ) ) {
			$caps[] = 'hkdf';
		}

		return array_values( array_unique( $caps ) );
	}

	/**
	 * Compute a SHA-256 integrity hash of the main plugin file.
	 *
	 * This hash allows the control plane to detect unexpected modifications to
	 * the plugin's entry-point file, providing a lightweight tamper signal.
	 *
	 * Returns an empty string when the file cannot be read.
	 *
	 * @since  1.0.0
	 * @return string Hex-encoded SHA-256 hash prefixed with "sha256-", or empty string on error.
	 */
	private function compute_integrity_hash(): string {
		$main_file = WEBKERNELAI_SECURITY_PLUGIN_DIR . 'webkernelai-security.php';

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading local plugin file for integrity hash; no HTTP request involved.
		$contents = file_get_contents( $main_file );

		if ( false === $contents ) {
			return '';
		}

		return 'sha256-' . hash( 'sha256', $contents );
	}

	// -------------------------------------------------------------------------
	// Public API
	// -------------------------------------------------------------------------

	/**
	 * Assemble the unsigned heartbeat payload.
	 *
	 * Gathers all dynamic values (versions, active modules, capabilities,
	 * integrity hash) and returns a structured array ready to be signed.
	 *
	 * @since  1.0.0
	 * @global string $wp_version WordPress version string.
	 *
	 * @return array {
	 *     Unsigned heartbeat payload.
	 *
	 *     @type string   $site_id        Site UUID.
	 *     @type string   $plugin_version Plugin version from WEBKERNELAI_SECURITY_VERSION.
	 *     @type string   $wp_version     WordPress version string.
	 *     @type string   $php_version    PHP version string.
	 *     @type string[] $enabled_modules Slugs of currently active modules.
	 *     @type string[] $capabilities   Declared protocol capabilities.
	 *     @type string   $integrity_hash SHA-256 hash of the main plugin file.
	 *     @type int      $timestamp      Current Unix timestamp.
	 * }
	 */
	public function build_payload(): array {
		global $wp_version;

		return array(
			'site_id'         => (string) get_option( WebKernelAI_Security_Options::SITE_ID, '' ),
			'plugin_version'  => WEBKERNELAI_SECURITY_VERSION,
			'wp_version'      => (string) $wp_version,
			'php_version'     => PHP_VERSION,
			'enabled_modules' => $this->get_enabled_modules(),
			'capabilities'    => $this->get_capabilities(),
			'integrity_hash'  => $this->compute_integrity_hash(),
			'timestamp'       => time(),
		);
	}

	/**
	 * Sign a heartbeat payload with HMAC-SHA256.
	 *
	 * The canonical string used for signing is:
	 *
	 *   {site_id}{timestamp}{integrity_hash}
	 *
	 * The HMAC secret is retrieved via
	 * {@see WebKernelAI_Security_Identity::decrypt_hmac_secret()}.  If the
	 * secret cannot be retrieved (e.g. key management not yet initialised),
	 * this method returns an empty string so the caller can still send the
	 * payload with an empty signature rather than throwing.
	 *
	 * @since  1.0.0
	 *
	 * @param  array $payload Assembled payload as returned by {@see build_payload()}.
	 * @return string Hex-encoded HMAC-SHA256 signature, or empty string on failure.
	 */
	public function sign_payload( array $payload ): string {
		$secret = WebKernelAI_Security_Identity::decrypt_hmac_secret();

		if ( empty( $secret ) ) {
			return '';
		}

		$canonical = (string) $payload['site_id']
			. (string) $payload['timestamp']
			. (string) $payload['integrity_hash'];

		return hash_hmac( 'sha256', $canonical, $secret );
	}

	/**
	 * Build, sign, and return a complete heartbeat payload.
	 *
	 * Combines {@see build_payload()} and {@see sign_payload()} into a single
	 * call that the dispatcher can use directly.
	 *
	 * @since  1.0.0
	 *
	 * @return array Full signed heartbeat payload including the `signature` key.
	 *               The signature is an empty string if signing failed.
	 */
	public function get_signed_heartbeat(): array {
		$payload              = $this->build_payload();
		$payload['signature'] = $this->sign_payload( $payload );

		return $payload;
	}

	/**
	 * Determine whether a new heartbeat should be transmitted.
	 *
	 * Returns `true` when no previous heartbeat has been recorded, or when
	 * more than {@see MIN_INTERVAL_SECONDS} seconds have elapsed since the
	 * last transmission.
	 *
	 * @since  1.0.0
	 * @return bool True if the plugin should send a heartbeat now.
	 */
	public function should_send(): bool {
		$last_sent_raw = get_option( WebKernelAI_Security_Options::HEARTBEAT_LAST_SENT, '' );

		// No record yet — definitely send.
		if ( ! is_string( $last_sent_raw ) || '' === $last_sent_raw ) {
			return true;
		}

		$last_sent_ts = strtotime( $last_sent_raw );

		// Unparseable timestamp — treat as never sent.
		if ( false === $last_sent_ts ) {
			return true;
		}

		return ( time() - $last_sent_ts ) >= self::MIN_INTERVAL_SECONDS;
	}

	/**
	 * Record the current time as the most-recent successful heartbeat timestamp.
	 *
	 * Stores an ISO-8601 datetime string via {@see current_time()} so that the
	 * value is in the site's configured timezone and can be displayed in the UI
	 * without additional conversion.
	 *
	 * @since  1.0.0
	 * @return void
	 */
	public function record_sent(): void {
		update_option(
			WebKernelAI_Security_Options::HEARTBEAT_LAST_SENT,
			current_time( 'c' ),
			false
		);
	}
}
