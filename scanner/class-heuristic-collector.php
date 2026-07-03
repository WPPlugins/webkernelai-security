<?php
/**
 * Heuristic Data Collector.
 *
 * Scans files to extract heuristic indicators of malicious behavior.
 * Coverage: command injection, SQL injection, XSS, SSRF, LFI/RFI,
 *           SEO spam, crypto mining, redirect injection, web shells,
 *           phishing kits, data exfiltration, and obfuscation payloads.
 *
 * @package WebKernelAI_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WebKernelAI_Security_Heuristic_Collector {

	/**
	 * Analyze a file's content and extract indicator matches.
	 *
	 * @param string $abs_path Absolute path to the file.
	 * @return array List of heuristic indicators found.
	 */
	public static function analyze( $abs_path ) {
		if ( ! file_exists( $abs_path ) || ! is_readable( $abs_path ) ) {
			return [];
		}

		if ( filesize( $abs_path ) > 1.5 * 1024 * 1024 ) {
			return []; // Skip very large files
		}

		$content = file_get_contents( $abs_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $content ) {
			return [];
		}

		$indicators = [];

		$heuristics = [

			// ── COMMAND INJECTION ────────────────────────────────────────────
			// Shell execution via user-controlled input — highest risk signal
			'command_exec'          => '/\b(shell_exec|exec|system|passthru)\b\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|_SERVER)/i',

			// General dangerous function calls
			'dangerous_functions'   => '/\b(eval|shell_exec|system|exec|passthru|proc_open|popen|pcntl_exec)\b\s*\(/i',

			// Dynamic code generation / eval-based execution
			'dynamic_code_exec'     => '/\b(create_function|call_user_func|call_user_func_array)\b\s*\(|preg_replace\s*\(\s*[\'"].*?\/e[\'"]/i',

			// ── SQL INJECTION ─────────────────────────────────────────────────
			// Raw SQL with user-controlled variable concatenation
			'sql_injection'         => '/\$(?:wpdb)\s*->\s*(?:query|get_results|get_row|get_var|prepare)\s*\(\s*["\'][^"\']*["\'\s]*\.\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)/i',

			// Unsanitized SQL string building patterns
			'sql_raw_concat'        => '/(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\s+.{0,60}\.\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|[a-zA-Z_]+\s*=\s*\$_)/i',

			// ── XSS / HTML INJECTION ──────────────────────────────────────────
			// Direct echo of unescaped user input
			'xss_echo'              => '/(?:echo|print)\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)/i',

			// Inline script injection patterns
			'xss_script_inject'     => '/<script[^>]*>.*?(?:document\.cookie|localStorage|location\.href|eval\s*\()/is',

			// ── SERVER-SIDE REQUEST FORGERY (SSRF) ───────────────────────────
			// curl/wp_remote fetching a user-supplied URL
			'ssrf'                  => '/\b(?:curl_setopt|wp_remote_get|wp_remote_post|wp_safe_remote_get)\b\s*\(.*?\$(?:_GET|_POST|_REQUEST|_COOKIE)/i',

			// ── LOCAL / REMOTE FILE INCLUSION (LFI/RFI) ──────────────────────
			'dynamic_includes'      => '/\b(include|require|include_once|require_once)\b\s*\(?\s*\$(?:[a-zA-Z_0-9]+)/i',

			// ── OBFUSCATION & ENCODING PAYLOADS ──────────────────────────────
			'encoded_payloads'      => '/\b(base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\b\s*\(/i',
			'obfuscation'           => '/\$\$[a-zA-Z_\x7f-\xff]|\bchr\(\d+\)\s*\.\s*\bchr\(|[\'"]\\x[0-9a-fA-F]{2}/i',

			// ── FILESYSTEM WRITES ─────────────────────────────────────────────
			'filesystem_writes'     => '/\b(file_put_contents|fwrite|fputs|mkdir|chmod|unlink)\b\s*\(/i',

			// ── SEO SPAM INJECTION ────────────────────────────────────────────
			// Hidden keyword stuffing / invisible link injection
			'seo_spam'              => '/(?:style\s*=\s*["\'].*?(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|position\s*:\s*absolute)[^"\']*["\'].*?<a\s|<a\s[^>]*href=[^>]*>.*?(?:viagra|cialis|casino|poker|loan|payday|seo\s+service|buy\s+followers))/is',

			// Cloaked spam links (href hidden behind visibility tricks)
			'cloaked_links'         => '/\b(?:viagra|cialis|casino|poker|payday.?loan|cheap.?seo|buy.?backlinks|replica.?watch)\b/i',

			// ── REDIRECT INJECTION ────────────────────────────────────────────
			// PHP header redirect to external user-controlled URL
			'redirect_injection'    => '/header\s*\(\s*[\'"]Location:\s*[\'"\s]*\.\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)/i',

			// wp_redirect to user-controlled URL
			'wp_redirect_injection' => '/wp_redirect\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)/i',

			// ── CRYPTO MINING ─────────────────────────────────────────────────
			'crypto_mining'         => '/(?:coinhive|cryptonight|coin-hive|monero.*miner|cryptoloot|webmine|minero\.to)/i',

			// ── KNOWN ABUSE DOMAINS / C2 ─────────────────────────────────────
			// Only flag truly known-bad domains, not any https:// URL
			'remote_downloads'      => '/\bcurl_exec\b\s*\(|https?:\/\/(?:pastebin\.com|paste\.ee|hastebin\.com|privatebin\.net|bit\.ly|tinyurl\.com|ow\.ly|coinhive\.com|cryptonight\.stream|coin-hive\.com|raw\.githubusercontent\.com\/[^\/]+\/[^\/]+\/[^\/]+\/(?:shell|backdoor|hack|c99|r57|webshell))/i',

			// ── HIDDEN IFRAME (drive-by download) ────────────────────────────
			'hidden_iframe'         => '/<iframe[^>]*?style\s*=\s*[\'"][^\'\"]*?(?:display\s*:\s*none|width\s*:\s*0|height\s*:\s*0)/i',

			// ── PHISHING KIT INDICATORS ───────────────────────────────────────
			'phishing_kit'          => '/<form[^>]*action=[^>]*(?:paypal|chase|bankofamerica|wellsfargo|hsbc|barclays|amazon.*login|apple.*id)/i',

			// ── SUSPICIOUS JS ─────────────────────────────────────────────────
			'suspicious_js'         => '/\bdocument\.write\s*\(|\bwindow\.location\.(?:replace|href)\s*=/i',

			// ── ADMIN ACCOUNT CREATION ────────────────────────────────────────
			'admin_creation'        => '/wp_insert_user\s*\(|wp_create_user\s*\(/i',

			// ── PHP REFLECTION (code introspection — used in exploits) ────────
			'reflection'            => '/\b(ReflectionFunction|ReflectionClass|ReflectionMethod)\b/i',

			// ── DATA EXFILTRATION ─────────────────────────────────────────────
			// Sending DB credentials or cookies to external server
			'data_exfiltration'     => '/(?:mail|wp_mail)\s*\(.*?\$(?:_SERVER\[.REMOTE_ADDR.\]|wpdb->(?:dbpassword|dbuser))/i',

			// ── KNOWN C2/SPAM DOMAINS ─────────────────────────────────────────
			'suspicious_urls'       => '/pastebin\.com|coinhive\.com|adskeep|adsterra|mgid\.com|propellerads\.com/i',
		];

		// Check for long lines (frequent in obfuscated malware)
		$lines = explode( "\n", $content );
		$long_line_detected = false;
		foreach ( $lines as $line ) {
			if ( strlen( $line ) > 800 ) {
				$long_line_detected = true;
				break;
			}
		}

		if ( $long_line_detected ) {
			$indicators[] = [
				'id'       => 'long_lines',
				'count'    => 1,
				'snippets' => [ 'Line length exceeds 800 characters — common in obfuscated payloads.' ],
			];
		}

		// Calculate entropy of variable names / content (Shannon Entropy approximation)
		$entropy = self::calculate_entropy( $content );
		if ( $entropy > 5.5 ) {
			$indicators[] = [
				'id'       => 'high_entropy',
				'count'    => 1,
				'snippets' => [ sprintf( 'High file entropy detected: %f — potential obfuscated payload.', $entropy ) ],
			];
		}

		foreach ( $heuristics as $id => $regex ) {
			if ( preg_match_all( $regex, $content, $matches ) ) {
				$snippets = [];
				foreach ( array_slice( $matches[0], 0, 5 ) as $match ) {
					$snippets[] = substr( trim( $match ), 0, 100 );
				}
				$indicators[] = [
					'id'       => $id,
					'count'    => count( $matches[0] ),
					'snippets' => $snippets,
				];
			}
		}

		return $indicators;
	}

	/**
	 * Approximate Shannon entropy of a string.
	 */
	private static function calculate_entropy( $str ) {
		$len = strlen( $str );
		if ( $len === 0 ) {
			return 0.0;
		}
		$char_counts = count_chars( $str, 1 );
		$entropy = 0.0;
		foreach ( $char_counts as $val ) {
			$p = $val / $len;
			$entropy -= $p * log( $p, 2 );
		}
		return $entropy;
	}
}
