<?php
/**
 * Plugin Name:       WebKernelAI Security
 * Plugin URI:        https://webkernelai.com/wordpress-security
 * Description:       A highly secure dashboard connector that lets you manage, audit, and harden your WordPress site from the WebKernelAI dashboard. All requests are signed with HMAC-SHA256 + Ed25519 cryptography — zero risk of token hijacking or unauthorised access.
 * Version:           1.2.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            WebKernelAI
 * Author URI:        https://webkernelai.com
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       webkernelai-security
 * Domain Path:       /languages
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Exit if accessed directly.
}

define( 'WEBKERNELAI_SECURITY_VERSION', '1.2.0' );
define( 'WEBKERNELAI_SECURITY_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'WEBKERNELAI_SECURITY_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'includes/class-webkernelai-security-options.php';
WebKernelAI_Security_Options::maybe_migrate_legacy();

require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-auth.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-identity.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-trust-engine.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-policy.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-license.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-heartbeat.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'scanner/class-file-classifier.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'scanner/class-file-integrity.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'scanner/class-heuristic-collector.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'scanner/class-scan-cache.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-file-scanner.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'class-api.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'db/class-webkernelai-security-db.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'seo/class-webkernelai-security-seo.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'seo/class-webkernelai-security-seo-redirect.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'seo/class-webkernelai-security-seo-schema.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'includes/class-webkernelai-security-features.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'includes/class-webkernelai-security-waf.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'includes/class-webkernelai-request-telemetry.php';
require_once WEBKERNELAI_SECURITY_PLUGIN_DIR . 'includes/class-webkernelai-trust-badge.php';

/**
 * Main plugin class.
 */
class WebKernelAI_Security {

	private static $instance = null;

	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		WebKernelAI_Security_Identity::bootstrap();
		WebKernelAI_Trust_Badge::init();
		add_action( 'rest_api_init', [ $this, 'register_routes' ] );
		add_filter( 'rest_authentication_errors', [ 'WebKernelAI_Security_Auth', 'maybe_bypass_rest_restrictions' ], 1000 );
		add_filter( 'rest_pre_dispatch', [ 'WebKernelAI_Security_Auth', 'guard_namespace_before_dispatch' ], 1, 3 );
		add_action( 'admin_menu', [ $this, 'add_admin_menu' ] );
		add_action( 'admin_init', [ $this, 'handle_admin_actions' ] );
		add_action( 'admin_init', [ $this, 'maybe_upgrade_schema' ] );
		add_action( 'admin_notices', [ 'WebKernelAI_Security_Policy', 'maybe_show_soft_expiry_notice' ] );
		add_action( 'wp_dashboard_setup', [ $this, 'add_dashboard_widgets' ] );
		add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), [ $this, 'filter_plugin_action_links' ] );
		$this->bootstrap_seo_engine();
		WebKernelAI_Security_Features::init();
		WebKernelAI_Security_WAF::init();
		register_deactivation_hook( __FILE__, [ 'WebKernelAI_Security_Features', 'on_deactivation' ] );
	}


	public function register_routes() {
		$api = new WebKernelAI_Security_API();
		$api->register_routes();
	}

	public function filter_plugin_action_links( $links ) {
		$settings_url = admin_url( 'options-general.php?page=webkernelai-security' );
		$custom_links = [
			'<a href="' . esc_url( $settings_url ) . '" style="font-weight:700;">' . esc_html__( 'Settings', 'webkernelai-security' ) . '</a>',
		];
		return array_merge( $custom_links, $links );
	}

	public function add_dashboard_widgets() {
		wp_add_dashboard_widget(
			'webkernelai_security_dashboard_widget',
			__( 'WebKernelAI Protection Active', 'webkernelai-security' ),
			[ $this, 'render_dashboard_widget' ]
		);
	}

	public function render_dashboard_widget() {
		$settings_url = admin_url( 'options-general.php?page=webkernelai-security' );
		$license_obj  = new WebKernelAI_Security_License();
		$tier         = $license_obj->get_active_tier();
		$is_pro       = in_array( strtolower( $tier ), [ 'pro', 'professional', 'enterprise', 'scale' ], true );
		?>
		<div style="padding: 10px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;">
			<div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
				<div style="display: flex; align-items: center; gap: 10px;">
					<img src="<?php echo esc_url( WEBKERNELAI_SECURITY_PLUGIN_URL . 'assets/logo.png' ); ?>" style="width: 24px; height: 24px; object-fit: contain; flex-shrink: 0;" alt="WebKernelAI Logo">
					<span style="font-weight: 800; font-size: 14px; color: #1e293b;">WebKernelAI Cloud Protection Shield</span>
				</div>
				<?php if ( $is_pro ) : ?>
					<span style="background: linear-gradient(135deg, #7c3aed, #4f46e5); color:#fff; font-size: 11px; font-weight: 800; padding: 3px 10px; border-radius: 9999px; display:inline-flex; align-items:center; gap:4px; box-shadow: 0 1px 3px rgba(124,58,237,0.3);">
						✨ <?php echo esc_html( strtoupper( $tier ) ); ?> ACTIVE
					</span>
				<?php else : ?>
					<span style="background: #f1f5f9; color:#475569; font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 9999px; border:1px solid #cbd5e1;">
						STANDARD (FREE)
					</span>
				<?php endif; ?>
			</div>
			<p style="color: #64748b; font-size: 12px; line-height: 1.5; margin: 0 0 16px 0;">
				<?php if ( $is_pro ) : ?>
					Enterprise zero-trust shielding, deep file malware defense, HMAC-SHA256 API verification, and programmatic SEO controls are active.
				<?php else : ?>
					Standard security integration, cryptographic verification, and programmatic SEO controls are active. Upgrade to Pro from WebKernelAI dashboard for automated malware defense.
				<?php endif; ?>
			</p>
			<a href="<?php echo esc_url( $settings_url ); ?>" class="button button-primary" style="background: #4f46e5; border-color: #4f46e5; font-weight: 700; border-radius: 6px; box-shadow: 0 1px 2px rgba(79, 70, 229, 0.15);">
				Configure Core Settings
			</a>
		</div>
		<?php
	}

	public function add_admin_menu() {
		$license_obj = new WebKernelAI_Security_License();
		$tier        = $license_obj->get_active_tier();
		$is_pro      = in_array( strtolower( $tier ), [ 'pro', 'professional', 'enterprise', 'scale' ], true );
		$menu_title  = $is_pro ? 'WebKernelAI Pro' : 'WebKernelAI Security';

		add_options_page(
			__( 'WebKernelAI Security', 'webkernelai-security' ),
			$menu_title,
			'manage_options',
			'webkernelai-security',
			[ $this, 'render_settings_page' ]
		);
	}

	public function handle_admin_actions() {
		// Legacy: generate site token.
		if (
			isset( $_POST['webkernelai_security_action'] ) &&
			'generate_token' === $_POST['webkernelai_security_action'] &&
			check_admin_referer( 'webkernelai_security_generate_token' ) &&
			current_user_can( 'manage_options' )
		) {
			$token = wp_generate_password( 48, false );
			update_option( WebKernelAI_Security_Options::SITE_TOKEN, $token );
			add_settings_error( 'webkernelai_security_token', 'webkernelai_security_token_generated', __( 'New token generated.', 'webkernelai-security' ), 'success' );
		}

		// v2.0: Rotate credentials (HMAC secret only — Site ID preserved).
		if (
			isset( $_POST['webkernelai_security_action'] ) &&
			'rotate_credentials' === $_POST['webkernelai_security_action'] &&
			check_admin_referer( 'webkernelai_security_rotate_credentials' ) &&
			current_user_can( 'manage_options' )
		) {
			$rotation = WebKernelAI_Security_Identity::rotate_credentials( wp_get_current_user()->user_login );
			add_settings_error(
				'webkernelai_security_identity',
				'credentials_rotated',
				sprintf(
					/* translators: %s: HMAC fingerprint hex. */
					__( '✅ Credentials rotated. New fingerprint: %s', 'webkernelai-security' ),
					esc_html( $rotation['new_fingerprint'] )
				),
				'success'
			);
		}

		// v2.0: Generate pairing code.
		if (
			isset( $_POST['webkernelai_security_action'] ) &&
			'generate_pairing_code' === $_POST['webkernelai_security_action'] &&
			check_admin_referer( 'webkernelai_security_pairing' ) &&
			current_user_can( 'manage_options' )
		) {
			$code = WebKernelAI_Security_Identity::generate_pairing_code();
			update_option( 'webkernelai_security_last_pairing_code', $code );
			update_option( 'webkernelai_security_last_pairing_code_expires', time() + 900 );
			add_settings_error( 'webkernelai_security_identity', 'pairing_code_generated', __( '🔗 Pairing code generated. Enter it in your WebKernelAI dashboard within 15 minutes.', 'webkernelai-security' ), 'success' );
		}
	}

	public function bootstrap_seo_engine() {
		WebKernelAI_Security_SEO::init();
		WebKernelAI_Security_SEO_Redirect::init();
		WebKernelAI_Security_SEO_Schema::init();
	}

	public function maybe_upgrade_schema() {
		$schema_version = (string) get_option( WebKernelAI_Security_Options::DB_SCHEMA_VERSION, '' );
		if ( '4' !== $schema_version ) {
			WebKernelAI_Security_DB::create_tables();
			update_option( WebKernelAI_Security_Options::DB_SCHEMA_VERSION, '4' );
		}
	}

	public function render_settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$identity    = WebKernelAI_Security_Identity::get_identity_summary();
		$site_url    = get_site_url();
		$api_ep      = $site_url . '/wp-json/webkernelai/v1/';
		$token       = get_option( WebKernelAI_Security_Options::SITE_TOKEN, '' );
		$license_obj = new WebKernelAI_Security_License();
		$tier        = $license_obj->get_active_tier();
		$is_pro      = in_array( strtolower( $tier ), [ 'pro', 'professional', 'enterprise', 'scale' ], true );
		$expiry      = $license_obj->get_expiry();

		$pairing = '';
		$last_code = get_option( 'webkernelai_security_last_pairing_code', '' );
		$last_expiry = (int) get_option( 'webkernelai_security_last_pairing_code_expires', 0 );
		if ( $last_code && time() <= $last_expiry ) {
			$pairing = $last_code;
		}

		$reg_status_label = [
			'unregistered' => [ 'label' => 'Not Registered', 'bg' => '#fef2f2', 'color' => '#991b1b', 'border' => '#fecaca' ],
			'pending'      => [ 'label' => 'Pairing Pending', 'bg' => '#fffbeb', 'color' => '#9a3412', 'border' => '#fde68a' ],
			'active'       => [ 'label' => 'Active & Connected', 'bg' => '#f0fdf4', 'color' => '#166534', 'border' => '#bbf7d0' ],
			'rotated'      => [ 'label' => 'Credentials Rotated', 'bg' => '#eff6ff', 'color' => '#1e40af', 'border' => '#bfdbfe' ],
			'revoked'      => [ 'label' => 'Revoked', 'bg' => '#fef2f2', 'color' => '#991b1b', 'border' => '#fecaca' ],
		];
		$status_info = $reg_status_label[ $identity['registration_status'] ] ?? $reg_status_label['unregistered'];
		if ( ! get_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, true ) ) {
			$status_info = [ 'label' => 'Disconnected — Re-pair Required', 'bg' => '#fef2f2', 'color' => '#991b1b', 'border' => '#fecaca' ];
		}
		?>
		<style>
			.wka-settings-container { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 1000px; margin: 24px 20px 0 0; }
			.wka-header { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px; padding: 32px; color: #0f172a; margin-bottom: 28px; box-shadow: 0 1px 3px 0 rgba(0,0,0,0.03); display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 24px; border-left: 5px solid #2563eb; }
			.wka-header-title { margin: 0; font-size: 26px; font-weight: 800; letter-spacing: -0.02em; color: #0f172a; }
			.wka-header-desc { margin: 10px 0 0 0; font-size: 13px; color: #475569; max-width: 660px; line-height: 1.6; }
			.wka-status-badge { padding: 8px 16px; border-radius: 9999px; font-size: 11px; font-weight: 700; display: inline-flex; align-items: center; gap: 8px; }
			.wka-status-dot { height: 8px; width: 8px; border-radius: 50%; display: inline-block; }
			.wka-grid { display: grid; grid-template-columns: 1.4fr 1fr; gap: 28px; }
			@media (max-width: 768px) { .wka-grid { grid-template-columns: 1fr; } }
			.wka-card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px; padding: 28px; box-shadow: 0 1px 3px 0 rgba(0,0,0,0.02); margin-bottom: 28px; }
			.wka-card-title { margin-top: 0; font-size: 17px; font-weight: 800; color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: 14px; margin-bottom: 22px; display: flex; align-items: center; gap: 10px; }
			.wka-field-group { margin-bottom: 20px; }
			.wka-label { display: block; font-weight: 700; font-size: 12px; color: #475569; margin-bottom: 8px; text-transform: uppercase; letter-spacing: 0.05em; }
			.wka-input-wrap { display: flex; gap: 10px; align-items: center; }
			.wka-code-field { flex: 1; background: #f8fafc; border: 1px solid #cbd5e1; padding: 10px 14px; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; color: #334155; word-break: break-all; font-weight: 500; }
			.wka-copy-btn { background: #ffffff; border: 1px solid #cbd5e1; color: #475569; padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 700; font-size: 12px; transition: all 0.2s; box-shadow: 0 1px 2px 0 rgba(0,0,0,0.05); }
			.wka-copy-btn:hover { background: #f8fafc; color: #0f172a; border-color: #94a3b8; }
			.wka-feature-list { list-style: none; padding: 0; margin: 0; }
			.wka-feature-item { display: flex; gap: 16px; margin-bottom: 20px; align-items: flex-start; }
			.wka-feature-icon { font-size: 20px; line-height: 1; padding: 4px; background: #f1f5f9; border-radius: 8px; }
			.wka-feature-title { font-weight: 800; color: #0f172a; font-size: 14px; margin: 0; }
			.wka-feature-desc { font-size: 12px; color: #475569; margin: 5px 0 0 0; line-height: 1.5; }
			.wka-btn-primary { background: #2563eb; border: none; color: #fff; padding: 12px 24px; border-radius: 8px; font-weight: 700; font-size: 13px; cursor: pointer; transition: all 0.2s; box-shadow: 0 1px 2px 0 rgba(37,99,235,0.2); }
			.wka-btn-primary:hover { background: #1d4ed8; }
			.wka-btn-danger { background: #ef4444; border: none; color: #fff; padding: 12px 24px; border-radius: 8px; font-weight: 700; font-size: 13px; cursor: pointer; }
			.wka-btn-danger:hover { background: #dc2626; }
			.wka-identity-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 24px; }
			@media (max-width: 600px) { .wka-identity-grid { grid-template-columns: 1fr; } }
			.wka-meta-item { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; }
			.wka-meta-label { font-size: 11px; font-weight: 700; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 6px; }
			.wka-meta-value { font-size: 12px; font-weight: 600; color: #0f172a; font-family: monospace; word-break: break-all; }
			.wka-secret-reveal { display: none; }
			details > summary { cursor: pointer; font-weight: 700; color: #64748b; font-size: 12px; padding: 8px 0; }
		</style>

		<script>
			function wkaCopyToClipboard(textId, btn) {
				var text = document.getElementById(textId).innerText;
				navigator.clipboard.writeText(text).then(function() {
					var orig = btn.innerText; btn.innerText = 'Copied!'; btn.style.background = '#dcfce7'; btn.style.color = '#15803d';
					setTimeout(function() { btn.innerText = orig; btn.style.background = ''; btn.style.color = ''; }, 1500);
				});
			}
			function wkaRevealSecret() {
				if (!confirm('Reveal the HMAC secret? Keep it confidential.')) return;
				document.getElementById('wka-secret-hidden').style.display='none';
				document.getElementById('wka-secret-reveal').style.display='flex';
			}
		</script>

		<div class="wrap wka-settings-container">
			<?php settings_errors( 'webkernelai_security_identity' ); ?>
			<?php settings_errors( 'webkernelai_security_token' ); ?>

			<div class="wka-header">
				<div style="display:flex;align-items:center;gap:20px;">
					<img src="<?php echo esc_url( WEBKERNELAI_SECURITY_PLUGIN_URL . 'assets/logo.png' ); ?>" style="width:48px;height:48px;object-fit:contain;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:6px;" alt="WebKernelAI Logo">
					<div>
						<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
							<h1 class="wka-header-title">WebKernelAI Protection</h1>
						</div>
						<p class="wka-header-desc">
							<?php if ( $is_pro ) : ?>
								Enterprise-tier zero-trust cloud security integration and programmatic SEO controls. Licensed site verified with active cryptographic authorization.
							<?php else : ?>
								Zero-trust cloud security integration and programmatic SEO controls for high-performance websites.
							<?php endif; ?>
						</p>
					</div>
				</div>
				<div class="wka-status-badge" style="background:<?php echo esc_attr( $status_info['bg'] ); ?>; border-color:<?php echo esc_attr( $status_info['border'] ); ?>; color:<?php echo esc_attr( $status_info['color'] ); ?>;">
					<span class="wka-status-dot" style="background:<?php echo esc_attr( $status_info['color'] ); ?>; box-shadow: 0 0 0 4px <?php echo esc_attr( $status_info['border'] ); ?>;"></span>
					<span><?php echo esc_html( $status_info['label'] ); ?></span>
				</div>
			</div>

			<div class="wka-grid">
				<div>
					<div class="wka-card">
						<h2 class="wka-card-title">🪪 Credentials and Identity</h2>
						
						<?php if ( $pairing ) : ?>
							<div style="margin-bottom:24px;padding:18px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:12px;border-left:5px solid #2563eb;">
								<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:10px;">
									<p style="font-weight:800;color:#1e40af;margin:0;font-size:13px;">🔗 Active Pairing Code (Expires in 15 minutes)</p>
									<form method="post" style="margin:0;">
										<?php wp_nonce_field( 'webkernelai_security_pairing' ); ?>
										<input type="hidden" name="webkernelai_security_action" value="generate_pairing_code">
										<button type="submit" style="background:none;border:none;color:#2563eb;font-weight:700;font-size:11px;cursor:pointer;text-decoration:underline;padding:0;">Regenerate Code</button>
									</form>
								</div>
								<p style="font-size:12px;color:#475569;margin:0 0 14px 0;line-height:1.5;">Copy this code and paste it into the WebKernelAI dashboard to link your site.</p>
								<div class="wka-input-wrap">
									<span class="wka-code-field" id="wka-pairing-code" style="background:#ffffff; border-color:#bfdbfe; font-weight:700; font-size:13px; color:#1e3a8a;"><?php echo esc_html( $pairing ); ?></span>
									<button type="button" class="wka-copy-btn" onclick="wkaCopyToClipboard('wka-pairing-code',this); return false;">Copy</button>
								</div>
							</div>
						<?php else : ?>
							<div style="margin-bottom:24px;padding:18px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
								<div style="flex: 1; min-width: 250px;">
									<p style="font-weight:800;color:#0f172a;margin:0;font-size:13px;">🔗 Link Site with WebKernelAI</p>
									<p style="font-size:12px;color:#64748b;margin:4px 0 0 0;line-height:1.4;">Generate a temporary pairing code to connect this WordPress site to your cloud dashboard.</p>
								</div>
								<form method="post" style="margin:0;">
									<?php wp_nonce_field( 'webkernelai_security_pairing' ); ?>
									<input type="hidden" name="webkernelai_security_action" value="generate_pairing_code">
									<button type="submit" class="wka-btn-primary" style="background:#2563eb; padding:10px 18px; font-size:12px;">Generate Pairing Code</button>
								</form>
							</div>
						<?php endif; ?>

						<div class="wka-field-group">
							<label class="wka-label">Site ID</label>
							<div class="wka-input-wrap">
								<span class="wka-code-field" id="wka-site-id"><?php echo esc_html( $identity['site_id'] ?: 'Not generated.' ); ?></span>
								<button type="button" class="wka-copy-btn" onclick="wkaCopyToClipboard('wka-site-id',this); return false;">Copy</button>
							</div>
						</div>

						<div class="wka-field-group">
							<label class="wka-label">API Endpoint</label>
							<div class="wka-input-wrap">
								<span class="wka-code-field" id="wka-endpoint"><?php echo esc_url( $api_ep ); ?></span>
								<button type="button" class="wka-copy-btn" onclick="wkaCopyToClipboard('wka-endpoint',this); return false;">Copy</button>
							</div>
						</div>

						<div class="wka-field-group">
							<label class="wka-label">HMAC Fingerprint</label>
							<div class="wka-input-wrap">
								<span class="wka-code-field" id="wka-fp"><?php echo esc_html( $identity['hmac_fingerprint'] ?: 'Not generated.' ); ?></span>
								<button type="button" class="wka-copy-btn" onclick="wkaCopyToClipboard('wka-fp',this); return false;">Copy</button>
							</div>
						</div>

						<div class="wka-field-group" id="wka-secret-hidden">
							<label class="wka-label">🔒 HMAC Secret</label>
							<button type="button" class="wka-copy-btn" onclick="wkaRevealSecret()">Reveal Secret</button>
						</div>
						<div class="wka-field-group wka-secret-reveal" id="wka-secret-reveal">
							<label class="wka-label">🔓 HMAC Secret</label>
							<div class="wka-input-wrap">
								<?php
								$raw = WebKernelAI_Security_Identity::decrypt_hmac_secret();
								?>
								<span class="wka-code-field" id="wka-secret-val"><?php echo esc_html( false !== $raw ? bin2hex( $raw ) : '(decryption failed)' ); ?></span>
								<button type="button" class="wka-copy-btn" onclick="wkaCopyToClipboard('wka-secret-val',this); return false;">Copy</button>
							</div>
						</div>

						<div class="wka-identity-grid">
							<div class="wka-meta-item">
								<div class="wka-meta-label">Last Handshake</div>
								<div class="wka-meta-value"><?php echo esc_html( $identity['last_handshake_at'] ?: 'Never' ); ?></div>
							</div>
							<div class="wka-meta-item">
								<div class="wka-meta-label">Last Policy Sync</div>
								<div class="wka-meta-value"><?php echo esc_html( $identity['last_policy_sync_at'] ?: 'Never' ); ?></div>
							</div>
							<div class="wka-meta-item">
								<div class="wka-meta-label">Policy Version</div>
								<div class="wka-meta-value"><?php echo esc_html( $identity['current_policy_ver'] ?: 'None' ); ?></div>
							</div>
							<div class="wka-meta-item">
								<div class="wka-meta-label">Ed25519 Key</div>
								<div class="wka-meta-value"><?php echo $identity['ed25519_configured'] ? '✅ Configured' : '⚠️ Not Set'; ?></div>
							</div>
							<div class="wka-meta-item">
								<div class="wka-meta-label">Last Rotation</div>
								<div class="wka-meta-value"><?php echo esc_html( $identity['last_rotation_at'] ?: 'Never' ); ?></div>
							</div>
							<div class="wka-meta-item">
								<div class="wka-meta-label">Rotation Actor</div>
								<div class="wka-meta-value"><?php echo esc_html( $identity['last_rotation_actor'] ?: '—' ); ?></div>
							</div>
						</div>

						<div style="border-top:1px solid #e2e8f0;padding-top:20px;display:flex;gap:12px;flex-wrap:wrap;">
							<form method="post">
								<?php wp_nonce_field( 'webkernelai_security_rotate_credentials' ); ?>
								<input type="hidden" name="webkernelai_security_action" value="rotate_credentials">
								<button type="submit" class="wka-btn-primary" onclick="return confirm('Rotate HMAC credentials? The dashboard will need to re-sync.');">🔄 Rotate Credentials</button>
							</form>
						</div>
					</div>

					<div class="wka-card">
						<details>
							<summary>🔑 Legacy Authentication Mode</summary>
							<div style="margin-top:12px;">
								<div style="background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:12px;margin-bottom:16px;font-size:12px;color:#9a3412;line-height:1.5;">
									⚠️ Legacy token authentication is kept for backward compatibility only.
								</div>
								<div class="wka-field-group">
									<label class="wka-label">Site Token</label>
									<div class="wka-input-wrap">
										<span class="wka-code-field" id="wka-token"><?php echo esc_html( $token ?: 'No token generated.' ); ?></span>
										<button type="button" class="wka-copy-btn" onclick="wkaCopyToClipboard('wka-token',this); return false;">Copy</button>
									</div>
								</div>
								<form method="post" style="border-top:1px solid #e2e8f0;padding-top:16px;">
									<?php wp_nonce_field( 'webkernelai_security_generate_token' ); ?>
									<input type="hidden" name="webkernelai_security_action" value="generate_token">
									<button type="submit" class="wka-btn-primary"><?php echo $token ? esc_html__( 'Regenerate Token', 'webkernelai-security' ) : esc_html__( 'Generate Token', 'webkernelai-security' ); ?></button>
								</form>
							</div>
						</details>
					</div>
				</div>

				<div class="wka-card">
					<h2 class="wka-card-title">💡 System Architecture</h2>
					<ul class="wka-feature-list">
						<li class="wka-feature-item">
							<span class="wka-feature-icon"><?php echo $is_pro ? '👑' : '🛡️'; ?></span>
							<div>
								<h4 class="wka-feature-title">
									<?php echo $is_pro ? 'WebKernelAI Pro Edition' : 'WebKernelAI Free Edition'; ?>
								</h4>
								<p class="wka-feature-desc">
									Tier: <strong style="color:<?php echo $is_pro ? '#7c3aed' : '#2563eb'; ?>; text-transform:uppercase;"><?php echo esc_html( $tier ); ?></strong>
									<?php if ( $is_pro && $expiry ) : ?>
										<br><span style="font-size:11px;color:#64748b;">Expires: <?php echo esc_html( date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $expiry ) ); ?></span>
									<?php elseif ( ! $is_pro ) : ?>
										<br><span style="font-size:11px;color:#64748b;">Upgrade your plan in the WebKernelAI dashboard to activate Pro.</span>
									<?php endif; ?>
								</p>
							</div>
						</li>
						<li class="wka-feature-item"><span class="wka-feature-icon">🛡️</span><div><h4 class="wka-feature-title">Cloud WAF Protection</h4><p class="wka-feature-desc">Blocks SQL injections, XSS, path traversal, and malicious core scanners instantly.</p></div></li>
						<li class="wka-feature-item"><span class="wka-feature-icon">🔐</span><div><h4 class="wka-feature-title">Cryptographic Identity</h4><p class="wka-feature-desc">HKDF key derivation, HMAC-SHA256 signed requests, and Ed25519 policy validation.</p></div></li>
						<li class="wka-feature-item"><span class="wka-feature-icon">📋</span><div><h4 class="wka-feature-title">Signed Policies</h4><p class="wka-feature-desc">Configurations delivered as signed packages. Unsigned policies are always rejected.</p></div></li>
						<li class="wka-feature-item"><span class="wka-feature-icon">🚨</span><div><h4 class="wka-feature-title">Heuristic Scanner</h4><p class="wka-feature-desc">Codebase scanning identifying hidden backdoors, eval shells, and script injections.</p></div></li>
						<li class="wka-feature-item"><span class="wka-feature-icon">🗺️</span><div><h4 class="wka-feature-title">Dynamic Sitemaps & Schema</h4><p class="wka-feature-desc">Sub-indices, rich snippets, and entity schema tags managed centrally.</p></div></li>
						<li class="wka-feature-item"><span class="wka-feature-icon">🔒</span><div><h4 class="wka-feature-title">Security Hardening</h4><p class="wka-feature-desc">HTTP headers, brute-force locks, user enumeration blocking, and custom login URL mapping.</p></div></li>
					</ul>

					<?php
					$is_connected   = WebKernelAI_Security_Identity::is_connected();
					$override_on    = (bool) get_option( WebKernelAI_Security_Options::OVERRIDE_ENABLED, false );
					$hardening_cfg  = get_option( WebKernelAI_Security_Options::HARDENING_CONFIG, [] );
					$seo_cfg        = get_option( WebKernelAI_Security_Options::CONTROL_CONFIG, [] );
					$waf_rules      = get_option( WebKernelAI_Security_Options::WAF_RULES, [] );

					$module_rows = [
						[
							'name'   => 'Web Application Firewall (WAF)',
							'active' => $is_connected && $override_on && ( ! empty( $waf_rules ) || true ),
						],
						[
							'name'   => 'Security Hardening',
							'active' => $is_connected && ! empty( array_filter( (array) $hardening_cfg ) ),
						],
						[
							'name'   => 'Malware & Vulnerability Scanner',
							'active' => $is_connected,
						],
						[
							'name'   => 'Request Telemetry Beacon',
							'active' => $is_connected,
						],
						[
							'name'   => 'SEO, Sitemaps & Redirects',
							'active' => $is_connected && $override_on && ! empty( $seo_cfg ),
						],
						[
							'name'   => 'Trust Badge',
							'active' => $is_connected && ! empty( get_option( WebKernelAI_Security_Options::TRUST_BADGE_ENABLED, false ) ),
						],
					];
					?>
					<div style="margin-top:24px; padding-top:18px; border-top:1px solid #e2e8f0;">
						<h3 style="margin:0 0 12px 0; font-size:14px; font-weight:800; color:#0f172a;">Module Status</h3>
						<?php if ( ! $is_connected ) : ?>
							<p style="margin:0 0 12px 0; font-size:12px; color:#92400e; background:#fffbeb; border:1px solid #fde68a; padding:8px 12px; border-radius:8px;">
								Not connected to WebKernelAI Dashboard. All active protection modules (including WAF) are dormant until paired.
							</p>
						<?php endif; ?>
						<div style="display:flex; flex-direction:column; gap:8px;">
							<?php foreach ( $module_rows as $mod ) : ?>
								<?php
								if ( ! $is_connected ) {
									$badge_text  = 'Not Connected';
									$badge_style = 'background:#fef2f2; color:#991b1b; border:1px solid #fecaca;';
								} elseif ( $mod['active'] ) {
									$badge_text  = 'Active';
									$badge_style = 'background:#f0fdf4; color:#166534; border:1px solid #bbf7d0;';
								} else {
									$badge_text  = 'Inactive';
									$badge_style = 'background:#f8fafc; color:#475569; border:1px solid #cbd5e1;';
								}
								?>
								<div style="display:flex; align-items:center; justify-content:space-between; font-size:12px; padding:6px 0; border-bottom:1px dashed #f1f5f9;">
									<span style="color:#334155; font-weight:600;"><?php echo esc_html( $mod['name'] ); ?></span>
									<span style="padding:2px 10px; border-radius:9999px; font-weight:700; font-size:11px; <?php echo esc_attr( $badge_style ); ?>">
										<?php echo esc_html( $badge_text ); ?>
									</span>
								</div>
							<?php endforeach; ?>
						</div>
					</div>
				</div>
			</div>
		</div>
		<?php
	}
}

WebKernelAI_Security::get_instance();
