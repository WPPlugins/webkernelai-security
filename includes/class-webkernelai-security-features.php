<?php
/**
 * Core security features implementation.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_Features {

	/**
	 * Setup and register all hooks for active security features.
	 */
	public static function init() {
		// 1. Account Monitoring Hooks
		add_action( 'user_register', [ __CLASS__, 'monitor_user_register' ], 10, 2 );
		add_action( 'delete_user', [ __CLASS__, 'monitor_user_delete' ], 10, 2 );
		add_action( 'profile_update', [ __CLASS__, 'monitor_profile_update' ], 10, 2 );
		add_action( 'add_user_role', [ __CLASS__, 'monitor_role_change' ], 10, 2 );
		add_action( 'remove_user_role', [ __CLASS__, 'monitor_role_change' ], 10, 2 );
		add_action( 'set_user_role', [ __CLASS__, 'monitor_set_user_role' ], 10, 3 );
		add_action( 'wp_login', [ __CLASS__, 'monitor_user_login' ], 10, 2 );
		add_action( 'wp_login_failed', [ __CLASS__, 'monitor_login_failed' ], 10, 1 );
		add_action( 'password_reset', [ __CLASS__, 'monitor_password_reset' ], 10, 2 );

		// 2. Brute Force Lockout
		add_filter( 'authenticate', [ __CLASS__, 'guard_brute_force' ], 30, 3 );

		// 3. Custom Login URL Routing
		add_action( 'init', [ __CLASS__, 'guard_login_url' ], 1 );

		// 4. XML-RPC & User Enumeration Controls
		add_filter( 'xmlrpc_enabled', [ __CLASS__, 'filter_xmlrpc_enabled' ], 999 );
		add_action( 'init', [ __CLASS__, 'guard_user_enumeration' ], 1 );
		add_filter( 'rest_prepare_user', [ __CLASS__, 'filter_rest_user_endpoint' ], 999, 3 );
		add_filter( 'rest_pre_dispatch', [ __CLASS__, 'restrict_user_endpoints' ], 10, 3 );
	}

	/**
	 * Get the combined hardening profile config or active options.
	 */
	private static function get_feature_config() {
		$config = get_option( WebKernelAI_Security_Options::HARDENING_CONFIG, [] );
		return is_array( $config ) ? $config : [];
	}

	/**
	 * 1. Admin & Account Telemetry Monitor Methods
	 */

	public static function monitor_user_register( $user_id, $userdata = [] ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}

		$is_admin = in_array( 'administrator', (array) $user->roles, true );
		$severity = $is_admin ? 'high' : 'low';
		$event    = $is_admin ? 'admin_created' : 'user_registered';

		WebKernelAI_Security_DB::log_event(
			$event,
			$severity,
			[
				'user_id'  => $user_id,
				'username' => $user->user_login,
				'email'    => $user->user_email,
				'roles'    => $user->roles,
			]
		);

		if ( $is_admin ) {
			self::dispatch_telemetry_beacon(
				'admin_created',
				'high',
				[
					'user_id'  => $user_id,
					'username' => $user->user_login,
					'email'    => $user->user_email,
					'roles'    => $user->roles,
					'time'     => current_time( 'mysql' ),
				]
			);
		}
	}


	public static function monitor_user_delete( $user_id, $reassign = null ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}

		$is_admin = in_array( 'administrator', (array) $user->roles, true );
		$severity = $is_admin ? 'high' : 'low';

		WebKernelAI_Security_DB::log_event(
			'user_deleted',
			$severity,
			[
				'user_id'  => $user_id,
				'username' => $user->user_login,
				'email'    => $user->user_email,
				'roles'    => $user->roles,
			]
		);
	}

	public static function monitor_profile_update( $user_id, $old_userdata ) {
		$user = get_userdata( $user_id );
		if ( ! $user || ! $old_userdata ) {
			return;
		}

		$old_email = $old_userdata->user_email ?? '';
		$new_email = $user->user_email;

		if ( $old_email !== $new_email ) {
			$is_admin = in_array( 'administrator', (array) $user->roles, true );
			WebKernelAI_Security_DB::log_event(
				'user_email_changed',
				$is_admin ? 'high' : 'low',
				[
					'user_id'   => $user_id,
					'username'  => $user->user_login,
					'old_email' => $old_email,
					'new_email' => $new_email,
				]
			);
		}
	}

	public static function monitor_role_change( $user_id, $role ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}

		$severity = ( 'administrator' === $role ) ? 'critical' : 'medium';
		WebKernelAI_Security_DB::log_event(
			'user_role_changed',
			$severity,
			[
				'user_id'  => $user_id,
				'username' => $user->user_login,
				'action'   => 'role_modified',
				'role'     => $role,
			]
		);
	}

	public static function monitor_set_user_role( $user_id, $role, $old_roles ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}

		$severity = ( 'administrator' === $role ) ? 'critical' : 'medium';
		WebKernelAI_Security_DB::log_event(
			'user_role_set',
			$severity,
			[
				'user_id'   => $user_id,
				'username'  => $user->user_login,
				'new_role'  => $role,
				'old_roles' => $old_roles,
			]
		);
	}

	public static function monitor_user_login( $user_login, $user ) {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';
		delete_transient( 'wka_lockout_' . md5( $ip ) );

		$is_admin = in_array( 'administrator', (array) $user->roles, true );
		WebKernelAI_Security_DB::log_event(
			'user_login_success',
			$is_admin ? 'medium' : 'low',
			[
				'username' => $user_login,
				'roles'    => $user->roles,
			],
			$user->ID
		);
	}

	public static function monitor_login_failed( $username ) {
		WebKernelAI_Security_DB::log_event(
			'user_login_failed',
			'medium',
			[
				'attempted_username' => $username,
			]
		);
	}

	public static function monitor_password_reset( $user, $new_pass ) {
		$is_admin = in_array( 'administrator', (array) $user->roles, true );
		WebKernelAI_Security_DB::log_event(
			'user_password_reset',
			$is_admin ? 'high' : 'low',
			[
				'username' => $user->user_login,
			],
			$user->ID
		);
	}

	/**
	 * 2. Brute Force Lockout
	 */

	public static function guard_brute_force( $user, $username, $password ) {
		if ( empty( $username ) ) {
			return $user;
		}

		$config = self::get_feature_config();
		if ( empty( $config['brute_force_enabled'] ) ) {
			return $user;
		}

		$ip = '0.0.0.0';
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			$ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
		}

		$transient_key = 'wka_lockout_' . md5( $ip );
		$attempts      = (int) get_transient( $transient_key );

		$limit = isset( $config['brute_force_limit'] ) ? absint( $config['brute_force_limit'] ) : 5;
		if ( $attempts >= $limit ) {
			$lockout_duration = isset( $config['brute_force_duration'] ) ? absint( $config['brute_force_duration'] ) : 1800; // default 30 mins
			
			// Exponential backoff multiplier if they keep trying
			if ( $attempts > $limit + 2 ) {
				$lockout_duration *= 2;
			}

			set_transient( $transient_key, $attempts + 1, $lockout_duration );

			WebKernelAI_Security_DB::log_event(
				'brute_force_blocked',
				'high',
				[
					'ip'       => $ip,
					'attempts' => $attempts,
				]
			);

			self::dispatch_telemetry_beacon(
				'brute_force_lockout',
				'high',
				[
					'ip'       => $ip,
					'attempts' => $attempts,
					'time'     => current_time( 'mysql' ),
				]
			);

			wp_die(

				esc_html__( 'Too many failed login attempts. Access temporarily blocked.', 'webkernelai-security' ),
				esc_html__( 'Locked Out', 'webkernelai-security' ),
				[ 'response' => 403 ]
			);
		}

		// Check if authenticating is a failure to increment count
		if ( is_wp_error( $user ) && ( 'invalid_username' === $user->get_error_code() || 'incorrect_password' === $user->get_error_code() ) ) {
			set_transient( $transient_key, $attempts + 1, HOUR_IN_SECONDS );
		}

		return $user;
	}

	/**
	 * 3. Custom Login URL Guard
	 */

	public static function guard_login_url() {
		$config = self::get_feature_config();
		if ( empty( $config['custom_login_enabled'] ) || empty( $config['custom_login_slug'] ) ) {
			return;
		}

		$slug = trim( (string) $config['custom_login_slug'] );
		
		// Parse requested path
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$path        = trim( wp_parse_url( $request_uri, PHP_URL_PATH ), '/' );

		$is_wp_login = ( false !== strpos( strtolower( $path ), 'wp-login.php' ) );
		
		if ( $is_wp_login ) {
			// 1. Check cookie bypass first (essential for form POST submissions)
			$expected_bypass = hash_hmac( 'sha256', 'wka_login_bypass|' . ( $_SERVER['REMOTE_ADDR'] ?? '' ), wp_salt( 'auth' ) );
			if ( isset( $_COOKIE['wka_login_bypass'] ) && hash_equals( $expected_bypass, sanitize_text_field( wp_unslash( $_COOKIE['wka_login_bypass'] ) ) ) ) {
				return; // Cookie matching, let login/POST continue
			}

			// 2. Check query key or allow bypass
			$secret_key = isset( $config['custom_login_secret'] ) ? trim( (string) $config['custom_login_secret'] ) : '';
			$token      = get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
			$fallback   = ! empty( $token ) ? hash( 'sha256', $token ) : 'no_token_fallback';

			// phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$provided   = isset( $_GET['wka_secret'] ) ? sanitize_text_field( wp_unslash( $_GET['wka_secret'] ) ) : '';

			if ( ( '' !== $secret_key && hash_equals( $secret_key, $provided ) ) || hash_equals( $fallback, $provided ) ) {
				// Set cookie valid for 10 minutes so subsequent POSTs/redirects work automatically
				$bypass_token = hash_hmac( 'sha256', 'wka_login_bypass|' . ( $_SERVER['REMOTE_ADDR'] ?? '' ), wp_salt( 'auth' ) );
				setcookie( 'wka_login_bypass', $bypass_token, time() + 600, '/', '', is_ssl(), true );
				return; // Secret matching, let login continue
			}

			// If no match, show 404
			status_header( 404 );
			nocache_headers();
			?>
			<!DOCTYPE html>
			<html lang="en">
			<head>
				<meta charset="utf-8">
				<title>Page not found</title>
				<style>
					body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f0f2f5; color: #3c434a; text-align: center; padding: 100px 20px; }
					h1 { font-size: 32px; font-weight: 700; margin-bottom: 10px; }
					p { font-size: 16px; color: #646970; }
					a { color: #2271b1; text-decoration: none; }
					a:hover { color: #135e96; }
				</style>
			</head>
			<body>
				<h1>Page not found</h1>
				<p>The page you are looking for does not exist.</p>
				<p><a href="<?php echo esc_url( home_url( '/' ) ); ?>">Go to Home</a></p>
			</body>
			</html>
			<?php
			exit;
		}

		// Handle custom slug path access
		if ( strtolower( $path ) === strtolower( $slug ) ) {
			$token  = get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
			$secret = ! empty( $config['custom_login_secret'] ) ? trim( (string) $config['custom_login_secret'] ) : hash( 'sha256', $token );
			
			// Set bypass cookie early
			setcookie( 'wka_login_bypass', '1', time() + 600, '/', '', is_ssl(), true );

			$login_url = add_query_arg( 'wka_secret', rawurlencode( $secret ), site_url( 'wp-login.php' ) );

			if ( ! defined( 'DONOTCACHEPAGE' ) ) {
				// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound
				define( 'DONOTCACHEPAGE', true );
			}

			nocache_headers();
			wp_safe_redirect( $login_url );
			exit;
		}
	}

	/**
	 * 4. XML-RPC & User Enumeration Controls
	 */

	public static function filter_xmlrpc_enabled( $enabled ) {
		$config = self::get_feature_config();
		if ( ! empty( $config['disable_xmlrpc'] ) ) {
			return false;
		}
		return $enabled;
	}

	public static function guard_user_enumeration() {
		$config = self::get_feature_config();
		if ( empty( $config['disable_user_enum'] ) ) {
			return;
		}

		// Detect standard ?author=N scanning
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['author'] ) && ! is_admin() ) {
			WebKernelAI_Security_DB::log_event(
				'user_enumeration_blocked',
				'medium',
				[
					// phpcs:ignore WordPress.Security.NonceVerification.Recommended
					'query' => 'author=' . sanitize_text_field( wp_unslash( $_GET['author'] ) ),
				]
			);
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	public static function filter_rest_user_endpoint( $response, $user, $request ) {
		$config = self::get_feature_config();
		if ( empty( $config['disable_user_enum'] ) ) {
			return $response;
		}

		// If user is not logged in, strip username/nicename fields to block API enumeration
		if ( ! is_user_logged_in() ) {
			$data = $response->get_data();
			if ( isset( $data['slug'] ) ) {
				$data['slug'] = 'hidden-user-' . $data['id'];
			}
			if ( isset( $data['name'] ) ) {
				$data['name'] = 'Masked User';
			}
			$response->set_data( $data );
		}

		return $response;
	}

	/**
	 * Restrict access to /wp/v2/users endpoint completely for anonymous users.
	 *
	 * @param mixed           $result  REST dispatch result.
	 * @param WP_REST_Server  $server  REST server instance.
	 * @param WP_REST_Request $request REST request object.
	 * @return mixed
	 */
	public static function restrict_user_endpoints( $result, $server, $request ) {
		$config = self::get_feature_config();
		if ( empty( $config['disable_user_enum'] ) ) {
			return $result;
		}

		$route = (string) $request->get_route();
		if ( preg_match( '#^/wp/v2/users#i', $route ) ) {
			if ( ! is_user_logged_in() ) {
				return new WP_Error(
					'rest_cannot_read',
					__( 'Sorry, you are not allowed to list users.', 'webkernelai-security' ),
					[ 'status' => 403 ]
				);
			}
		}

		return $result;
	}

	/**
	 * Sensitive File HTTP Exposure Checks
	 */

	public static function check_sensitive_files() {
		$files = [
			'.env',
			'wp-config.php',
			'composer.json',
			'composer.lock',
			'package.json',
			'package-lock.json',
			'yarn.lock',
			'readme.html',
			'readme.txt',
			'license.txt',
			'debug.log',
		];

		$exposed = [];

		foreach ( $files as $file ) {
			$filepath = ABSPATH . $file;
			if ( ! file_exists( $filepath ) ) {
				continue;
			}

			// Local loopback HTTP test to check accessibility
			$url      = site_url( $file );
			$response = wp_remote_get(
				$url,
				[
					'timeout'   => 3,
					'sslverify' => false,
				]
			);

			if ( ! is_wp_error( $response ) ) {
				$code = wp_remote_retrieve_response_code( $response );
				if ( 200 === $code ) {
					$body = substr( wp_remote_retrieve_body( $response ), 0, 100 );
					$is_php = 'php' === strtolower( pathinfo( $file, PATHINFO_EXTENSION ) );
					if ( $is_php ) {
						// For PHP files (like wp-config.php), they are only exposed if the raw source code (containing PHP tags) is leaked
						if ( false !== strpos( $body, '<?php' ) ) {
							$exposed[] = $file;
						}
					} else {
						// Make sure it wasn't a standard soft 404 / redirect to homepage
						if ( false === strpos( $body, '<html' ) || false !== strpos( strtolower( $file ), 'readme' ) ) {
							$exposed[] = $file;
						}
					}
				}
			}
		}

		return $exposed;
	}

	/**
	 * Generate Server protection block (.htaccess for Apache, Nginx directive config)
	 */

	public static function write_htaccess_protection( $enable = true ) {
		$htaccess_file = ABSPATH . '.htaccess';
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
		if ( ! file_exists( $htaccess_file ) || ! is_writable( $htaccess_file ) ) {
			return false;
		}

		$content = file_get_contents( $htaccess_file );

		$start_marker = '# BEGIN WebKernelAI Sensitive Files Security';
		$end_marker   = '# END WebKernelAI Sensitive Files Security';

		// Clean out existing block if present
		$pattern = '/' . preg_quote( $start_marker, '/' ) . '.*?' . preg_quote( $end_marker, '/' ) . '/s';
		$content = preg_replace( $pattern, '', $content );

		if ( $enable ) {
			$rules = implode(
				"\n",
				[
					$start_marker,
					'<FilesMatch "^(\.env|wp-config\.php|composer\.(json|lock)|package(-lock)?\.json|yarn\.lock|readme\.(html|txt)|license\.(txt|md)|debug\.log)$">',
					'    <IfModule mod_authz_core.c>',
					'        Require all denied',
					'    </IfModule>',
					'    <IfModule !mod_authz_core.c>',
					'        Order deny,allow',
					'        Deny from all',
					'    </IfModule>',
					'</FilesMatch>',
					$end_marker,
					'',
				]
			);
			$content = $rules . ltrim( $content );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_put_contents_file_put_contents, WordPress.Security.SafeInput.UnsafeWrite, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- Target is the core site server configuration file (.htaccess) in the WordPress root directory.
		return false !== file_put_contents( $htaccess_file, $content );
	}

	/**
	 * Audit File Permissions (777 permissions, core file modifications)
	 */

	public static function run_permissions_audit() {
		$paths = [
			'root'           => ABSPATH,
			'wp-config.php'  => ABSPATH . 'wp-config.php',
			'wp-content'     => WP_CONTENT_DIR,
			'wp-plugins'     => WP_PLUGIN_DIR,
			'wp-themes'      => get_theme_root(),
			'uploads'        => wp_upload_dir()['basedir'] ?? '',
		];

		$findings = [];

		foreach ( $paths as $name => $path ) {
			if ( ! $path || ! file_exists( $path ) ) {
				continue;
			}

			clearstatcache( true, $path );
			$perms = fileperms( $path );
			$octal = substr( sprintf( '%o', $perms ), -4 );

			// Check for highly insecure permissions
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
			$is_writable = is_writable( $path );
			$severity    = 'low';

			if ( '777' === substr( $octal, -3 ) ) {
				$severity = 'critical';
				$findings[] = [
					'path'        => str_replace( ABSPATH, '', $path ),
					'perms'       => $octal,
					'severity'    => $severity,
					'message'     => sprintf( 'Directory/File has insecure 777 permissions: %s', $name ),
					'remediation' => 'Change permission to 755 (directories) or 644 (files).',
				];
			} elseif ( $is_writable && in_array( $name, [ 'wp-config.php', 'root' ], true ) ) {
				$severity = 'high';
				$findings[] = [
					'path'        => str_replace( ABSPATH, '', $path ),
					'perms'       => $octal,
					'severity'    => $severity,
					'message'     => sprintf( 'Critical system path is writable: %s', $name ),
					'remediation' => 'Remove write permissions for public web server user.',
				];
			}
		}

		return $findings;
	}

	/**
	 * Send an immediate cryptographic signed telemetry beacon to the WebKernelAI Control Plane.
	 *
	 * @param string $event_type Event slug (e.g. 'plugin_deactivated', 'admin_created', 'brute_force_lockout').
	 * @param string $severity   'critical' | 'high' | 'medium' | 'low'.
	 * @param array  $details    Contextual data about the event.
	 * @return bool
	 */
	public static function dispatch_telemetry_beacon( $event_type, $severity = 'high', $details = [] ) {
		$site_id = (string) get_option( WebKernelAI_Security_Options::SITE_ID, '' );
		if ( empty( $site_id ) ) {
			return false;
		}

		$secret = WebKernelAI_Security_Identity::decrypt_hmac_secret();
		if ( empty( $secret ) ) {
			return false;
		}

		$control_plane_url = (string) get_option( WebKernelAI_Security_Options::CONTROL_PLANE_URL, '' );
		if ( empty( $control_plane_url ) ) {
			$allowed = (string) get_option( WebKernelAI_Security_Options::ALLOWED_ORIGIN, '' );
			$control_plane_url = ! empty( $allowed ) ? rtrim( $allowed, '/' ) : 'https://api.webkernelai.com';
		}

		$endpoint = rtrim( $control_plane_url, '/' ) . '/api/dashboard/wordpress/telemetry-beacon';
		$timestamp = (string) time();
		$nonce = wp_generate_password( 16, false );

		$payload = [
			'site_id'    => $site_id,
			'event_type' => $event_type,
			'severity'   => $severity,
			'details'    => $details,
			'timestamp'  => $timestamp,
		];

		$body_str = wp_json_encode( $payload );
		$body_hash = hash( 'sha256', $body_str );
		$canonical = "POST\n/api/dashboard/wordpress/telemetry-beacon\n{$timestamp}\n{$nonce}\n{$body_hash}";
		$signature = hash_hmac( 'sha256', $canonical, $secret );

		$args = [
			'method'      => 'POST',
			'timeout'     => 5,
			'redirection' => 2,
			'blocking'    => false, // Non-blocking async fire-and-forget
			'headers'     => [
				'Content-Type'            => 'application/json',
				'X-WebKernelAI-Site-ID'   => $site_id,
				'X-WebKernelAI-Timestamp' => $timestamp,
				'X-WebKernelAI-Nonce'     => $nonce,
				'X-WebKernelAI-Signature' => $signature,
			],
			'body'        => $body_str,
		];

		wp_remote_post( $endpoint, $args );
		return true;
	}

	/**
	 * Deactivation hook callback.
	 * Dispatches an instant tamper/deactivation alert to WebKernelAI cloud before plugin stops.
	 */
	public static function on_deactivation() {
		$current_user = wp_get_current_user();
		$actor = $current_user && $current_user->exists() ? $current_user->user_login : 'unknown';

		WebKernelAI_Security_DB::log_event(
			'plugin_deactivated',
			'critical',
			[
				'actor'       => $actor,
				'actor_email' => $current_user ? $current_user->user_email : '',
				'ip'          => isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0',
			]
		);

		self::dispatch_telemetry_beacon(
			'plugin_deactivated',
			'critical',
			[
				'actor'       => $actor,
				'actor_email' => $current_user ? $current_user->user_email : '',
				'ip'          => isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0',
				'time'        => current_time( 'mysql' ),
			]
		);
	}
}

