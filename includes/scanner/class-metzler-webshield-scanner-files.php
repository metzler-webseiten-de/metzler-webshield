<?php
if ( ! defined( 'ABSPATH' ) ) exit;
class Metzler_Webshield_Scanner_Files {

    /** Injected code sits at the start or end of a file; huge files (bundled libraries, dumps) are read up to here. */
    const MAX_READ_BYTES = 3 * 1024 * 1024;

    /**
     * Signatures that describe what legitimate plugins also do (calling a method named in the request, writing
     * uploaded base64 data to a file). Good for unknown files, too loose for plugin files that match their release
     * on wordpress.org: in 20 popular plugins they hit Elementor and UpdraftPlus. Those files only get the
     * signatures of real malware.
     */
    const HEURISTIC_RULES = array( 'dyn-exec-input', 'rot13-static', 'system-cmd-input', 'dropper-base64-file' );
    public function run_step($payload): array {
        $step = $payload['step'] ?? 'init';
        
        if ( $step === 'init' ) {
            Metzler_Webshield_Logger::log(__("Starting heuristic malware search (complete file system scan)...", "metzler-webshield"), "files" );
            
            // ABSPATH covers wp-admin, wp-includes and usually wp-content, which only needs its own walk when it lives elsewhere
            $root_dir = rtrim(ABSPATH, '/\\');
            $content_dir = rtrim(WP_CONTENT_DIR, '/\\');
            $directories = $this->get_all_directories($root_dir);
            $directories[] = $root_dir;
            if ( ! str_starts_with( wp_normalize_path($content_dir) . '/', wp_normalize_path($root_dir) . '/' ) ) {
                $directories = array_merge($directories, $this->get_all_directories($content_dir));
                $directories[] = $content_dir;
            }
            
            $directories = array_values(array_unique($directories));
            $next_payload = array('step' => 'process', 'index' => 0);
            // Without a writable storage directory the list travels in the payload
            if ( ! Metzler_Webshield_Storage::save_scan_list( 'directories', $directories ) ) {
                $next_payload['directories'] = $directories;
            }
            
            return array(
                'complete' => false,
                'next_payload' => $next_payload,
                'message' => 'Scanning file system...'
            );
        }
        
        if ( $step === 'process' ) {
            $directories = $payload['directories'] ?? Metzler_Webshield_Storage::load_scan_list( 'directories' );
            $index = isset($payload['index']) ? intval($payload['index']) : 0;
            $batch_size = 20; 
            
            $total = count($directories);
            $end = min($index + $batch_size, $total);
            $checked = 0;
            $upload_dir = wp_upload_dir();
            $uploads_base = str_replace('\\', '/', $upload_dir['basedir']);
            
            $bad_extensions = array('php', 'phtml', 'php5', 'sh', 'exe', 'pl', 'cgi');
            $bad_filenames = array('.user.ini', 'php.ini', 'web.config');
              
              // Core and plugin files that match the official wp.org checksums are skipped
              $core_checksums = get_transient( 'metzler_webshield_core_checksums' );
              if ( !is_array($core_checksums) ) $core_checksums = array();
              $core_checksums_en = get_transient( 'metzler_webshield_core_checksums_en' );
              if ( !is_array($core_checksums_en) ) $core_checksums_en = array();
              $plugin_verified = get_transient( 'metzler_webshield_plugin_verified' );
              if ( !is_array($plugin_verified) ) $plugin_verified = array();
            
            // Malware Signatures (Heuristics) - Obfuscated in code to prevent self-detection (False Positive on scanner itself)
            $malware_patterns = array(
                // 1. Generic Obfuscation & Dynamic Execution
                'dyn-exec-input' => array( '\\$[a-zA-Z-�][a-zA-Z0-9_-�]*\s*\(\s*\\$_(POST|GET|REQUEST|FILES)', __('Dynamic function execution with user input (Dropper heuristic)', 'metzler-webshield') ),
                'rot13-static' => array( 'str_rot13\s*\(\s*["\'\']\w+["\'\']\s*\)', __('str_rot13 on static strings (Obfuscation heuristic)', 'metzler-webshield') ),
                'system-cmd-input' => array( '(system|shell_exec|exec|passthru)\s*\(\s*(base64_decode|gzinflate|str_rot13|\\$_(POST|GET|REQUEST|COOKIE|HEADER))', __('Dangerous system commands with user input', 'metzler-webshield') ),
                'dropper-base64-file' => array( 'file_put_contents\s*\([^;]*?,\s*base64_decode', __('File Dropper heuristic (Base64 to file)', 'metzler-webshield') ), // [^;] keeps the match inside one statement
                'eval-gzuncompress-base64' => array( 'eval\s*\(\s*gzuncompress\s*\(\s*base64_decode', __('Gzuncompress/Base64 obfuscation', 'metzler-webshield') ),
                'preg-replace-e' => array( 'preg_replace\s*\(\s*["\'\']\/(.*?)\/e["\'\']', __('preg_replace /e code execution', 'metzler-webshield') ),
                'assert-base64' => array( 'assert\s*\(\s*base64_decode', __('Assert Base64 code execution', 'metzler-webshield') ),
                // 2. Legacy/Specific Signatures
                'eval-base64' => array( 'eval\s*\(\s*base64_decode\s*\(', __('Base64-encoded backdoor (Dropper)', 'metzler-webshield') ),
                'preg-replace-e-legacy' => array( 'preg_replace\s*\(\s*[\'"](.)(.*?)\\\\1[a-z]*e[a-z]*[\'"]', __('Deprecated preg_replace injection (/e modifier)', 'metzler-webshield') ),
                'wso-shell' => array( 'FilesM[a]n', __('Web Shell signature (WSO/F-Man)', 'metzler-webshield') ),
                'b3-74k-shell' => array( 'b37[4]k', __('Web Shell signature (b3-74k)', 'metzler-webshield') ),
                'globals-var-func' => array( '\\$GLOBALS\\[\\w+\\]\s*\(\s*\\$GLOBALS', __('Hidden variable-function injection', 'metzler-webshield') ),
                'post-payload-exec' => array( '\\$_POST\\[\\w+\\]\s*\(\s*\\$_POST', __('Direct POST payload execution', 'metzler-webshield') ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification
                'assert-input' => array( 'assert\s*\(\s*\\$_', __('Assert injection (PHP <= 7.1)', 'metzler-webshield') ),
                'eval-gzinflate-base64' => array( 'eval\s*\(\s*gzinflate\s*\(\s*base64_decode', __('Compressed Base64 backdoor', 'metzler-webshield') ),
                // 3. Campaign signatures (lock360 backdoor)
                'lock360-split-name' => array( '["\'][.]["\']\s*[.]\s*["\']ht[a]ccess["\']|["\']robots["\']\s*[.]\s*["\'][.]txt["\']', __('Split .htaccess/robots.txt file name to evade scanners (lock360 backdoor)', 'metzler-webshield') ),
                'lock360-curl-ua' => array( 'CURLOPT_USERAGENT\s*,\s*["\'][a-z0-9]["\']\s*\)', __('Single character cURL user agent of a remote controlled backdoor (lock360)', 'metzler-webshield') ),
                // 4. Generated backdoors with random names (a POST field decoded into code, written to a hidden temp file,
                //    included and deleted) and the one-shot tools sent through them
                'request-char-decoder' => array( 'chr\s*\((?:\s*\()*\s*\(int\)\s*\\$\w+\s*\)\s*-\s*ord\s*\(', __('Request data decoded character by character into code (remote controlled backdoor)', 'metzler-webshield') ),
                'temp-include-unlink' => array( 'include(?:_once)?\s*\(?\s*(\\$\w+)\s*\)?\s*;\s*@?\s*unlink\s*\(\s*\1\s*\)', __('Code written to a temporary file, run and deleted right away (dropper heuristic)', 'metzler-webshield') ),
                // The request check is a separate condition (third value): as a lookahead over the whole file it ran out of backtracking on large files and silently missed
                'eval-input-closing-tag' => array( 'eval\s*\(\s*["\']\?>["\']\s*\.\s*\\$\w+', __('Request data run as PHP code (remote controlled backdoor)', 'metzler-webshield'), '\\$_(?:POST|REQUEST|COOKIE)\b' ),
                'backdoor-tool-exit' => array( 'die\s*\(\s*["\']!(?:end|ended|success)!["\']\s*\)', __('Exit marker of a backdoor tool that reports its result to the attacker', 'metzler-webshield') )
            );
            
            for ( $i = $index; $i < $end; $i++ ) {
                $dir = $directories[$i];
                if ( ! is_dir($dir) ) continue;
                
                $files = scandir($dir);
                foreach ( $files as $file ) {
                    if ( $file === '.' || $file === '..' ) continue;
                    
                    $full_path = $dir . DIRECTORY_SEPARATOR . $file;
                    if ( is_file($full_path) ) {
                        $relative_path = ltrim(str_replace(ABSPATH, '', $full_path), '/\\');
                        $relative_path = str_replace('\\', '/', $relative_path);
                        if ( Metzler_Webshield_Storage::is_own_file($full_path) || Metzler_Webshield_Findings::is_ignored( $relative_path ) ) {
                            continue;
                        }
                        $checked++;

                        $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));
                        $basename = strtolower(basename($file));
                        $normalized_path = str_replace('\\', '/', $full_path);
                        $is_in_uploads = ( str_starts_with( $normalized_path, $uploads_base ) );
                        
                        $threat_found = false;
                        $threat_reason = '';
                        $threat_rule = '';
                        
                        // Rule 1: No executable code files allowed in Uploads
                        if ( $is_in_uploads ) {
                            if ( in_array($ext, $bad_extensions, true) || in_array($basename, $bad_filenames, true) ) {
                                // Backup and staging plugins lock down their folders with silent index.php and deny-only web.config files
                                $is_harmless = self::is_protection_file($full_path) || ( $ext === 'php' && self::is_inert_php($full_path) );
                                if ( ! $is_harmless ) {
                                    $threat_found = true;
                                    $threat_rule = 'uploads-exec';
                                    $threat_reason = __('Executable code file in uploads directory.', 'metzler-webshield');
                                }
                            }
                        }
                        
                        // Rule 2: Secure .htaccess and web.config (also in Root)
                        if ( !$threat_found && $basename === '.htaccess' ) {
                            $content = file_get_contents($full_path);
                            // auto_prepend_file is fine for the firewall bootstrap (extended protection), not for anything else
                            if ( preg_match('/php_flag\s+engine\s+(on|1)/i', $content) ||
                                 Metzler_Webshield_Firewall_Setup::has_foreign_prepend( $content ) ||
                                 preg_match('/(sethandler|addhandler|addtype)\s+[^>\n]*php/i', $content) ) {
                                $threat_found = true;
                                $threat_rule = 'htaccess-php-handler';
                                $threat_reason = __('Dangerous PHP activation in .htaccess file.', 'metzler-webshield');
                            } elseif ( $this->is_backdoor_allowlist_htaccess( $content ) ) {
                                $threat_found = true;
                                $threat_rule = 'htaccess-lock360';
                                $threat_reason = __('.htaccess blocks all PHP files except a list of backdoor names (lock360 pattern).', 'metzler-webshield');
                            }
                        }
                        if ( !$threat_found && ( $basename === '.user.ini' || $basename === 'php.ini' ) ) {
                            if ( Metzler_Webshield_Firewall_Setup::has_foreign_prepend( (string) file_get_contents($full_path) ) ) {
                                $threat_found = true;
                                $threat_rule = 'ini-prepend';
                                $threat_reason = __('PHP file injected into every request via auto_prepend_file.', 'metzler-webshield');
                            }
                        }
                        if ( !$threat_found && $basename === 'web.config' ) {
                            $content = strtolower(file_get_contents($full_path));
                            if ( str_contains( $content, 'php' ) && str_contains( $content, 'handler' ) ) {
                                $threat_found = true;
                                $threat_rule = 'webconfig-handler';
                                $threat_reason = __('Dangerous handler in web.config file.', 'metzler-webshield');
                            }
                        }
                        
                        // Rule 2b: PHP code in a hidden file without PHP extension (.lock, .created, .db_convert):
                        // backdoor tools hide there, another file includes them
                        if ( !$threat_found && self::is_hidden_php($full_path, $basename, $ext) ) {
                            $threat_found = true;
                            $threat_rule = 'hidden-php';
                            $threat_reason = __('Hidden file with PHP code, disguised as a lock or data file (tool of a remote controlled backdoor).', 'metzler-webshield');
                        }

                        // Rule 3: Scan PHP files (anywhere) for malware heuristics. Only core files that match
                        // WordPress.org are skipped. Plugin files are checked even when they match their release on
                        // wordpress.org: plugin updates are published by the authors without a review, and hijacked
                        // author accounts have shipped backdoors that way (June 2024).
                        if ( !$threat_found && in_array($ext, array('php', 'phtml', 'php5')) && ! $this->is_verified_original( $relative_path, $full_path, $core_checksums, $core_checksums_en ) ) {
                            
                            // Heuristic scan
                            $content = (string) file_get_contents( $full_path, false, null, 0, self::MAX_READ_BYTES );
                            $size = (int) @filesize( $full_path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                            if ( $size > self::MAX_READ_BYTES ) {
                                // ...and the last 512 KB, where droppers append themselves
                                $handle = @fopen( $full_path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
                                if ( $handle ) {
                                    fseek( $handle, -512 * 1024, SEEK_END );
                                    $content .= "\n" . (string) fread( $handle, 512 * 1024 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
                                    fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
                                }
                            }
                            $is_wporg = isset( $plugin_verified[ $relative_path ] ) && Metzler_Webshield_Scanner_Core::hash_matches( $plugin_verified[ $relative_path ], md5_file( $full_path ) );
                            foreach ( $malware_patterns as $rule_id => $rule ) {
                                if ( $is_wporg && in_array( $rule_id, self::HEURISTIC_RULES, true ) ) continue;
                                if ( isset( $rule[2] ) && ! preg_match( '/' . $rule[2] . '/', $content ) ) continue;
                                $searched = $rule_id === 'dyn-exec-input' ? self::without_upload_handler_calls( $content ) : $content;
                                // Firewall logs record attack payloads behind an exit guard, where they never run
                                if ( preg_match('/' . $rule[0] . '/is', $searched) && ! self::is_inert_php($full_path) ) {
                                    $threat_found = true;
                                    $threat_rule = $rule_id;
                                    $threat_reason = __('Malware signature found:', 'metzler-webshield') . ' ' . $rule[1];
                                    if ( $is_wporg ) {
                                        $threat_rule .= '-wporg';
                                        $threat_reason .= ' ' . __('The file is identical to the release on wordpress.org: either the plugin itself was compromised (supply chain attack), or this is a false alarm. Check whether there are reports about this plugin version before you delete anything.', 'metzler-webshield');
                                    }
                                    break;
                                }
                            }

                            // Community signatures (open YARA rule sets, see signatures/LICENSES.md). Also for plugin
                            // files identical to their wordpress.org release: a backdoor shipped in an official
                            // update matches its checksums, only the content gives it away. There only the rules
                            // for known malware, like the built-in heuristics are skipped there.
                            if ( ! $threat_found ) {
                                $signature = Metzler_Webshield_Signatures::match( $content, $size, $is_wporg );
                                if ( $signature && ! self::is_inert_php($full_path) ) {
                                    $threat_found = true;
                                    $threat_rule = 'sig:' . $signature['id'];
                                    $threat_reason = sprintf(
                                        /* translators: 1: description of the malware, 2: rule name, 3: rule author, 4: rule set */
                                        __('Malware signature found: %1$s (rule %2$s by %3$s, %4$s)', 'metzler-webshield'),
                                        '' !== $signature['description'] ? $signature['description'] : $signature['name'],
                                        $signature['name'],
                                        '' !== $signature['author'] ? $signature['author'] : __('unknown author', 'metzler-webshield'),
                                        $signature['source_name']
                                    );
                                    if ( $is_wporg ) {
                                        $threat_rule .= '-wporg';
                                        $threat_reason .= ' ' . __('The file is identical to the release on wordpress.org: either the plugin itself was compromised (supply chain attack), or this is a false alarm. Check whether there are reports about this plugin version before you delete anything.', 'metzler-webshield');
                                    }
                                }
                            }
                        }
                        
                        if ( $threat_found ) {
                            $relative_path = ltrim(str_replace(ABSPATH, '', $full_path), '/\\');
                            $relative_path = str_replace('\\', '/', $relative_path);
                            
                            $actions = '<br><button type="button" class="button button-small metzler-webshield-q-safe" data-path="'.esc_attr($relative_path).'">' . esc_html__('Mark as safe', 'metzler-webshield') . '</button> ';
                            $actions .= '<button type="button" class="button button-small button-primary metzler-webshield-q-move" data-path="'.esc_attr($relative_path).'" style="background:#d63638;border-color:#d63638;">' . esc_html__('Move to quarantine', 'metzler-webshield') . '</button>';
                            $actions .= Metzler_Webshield_Findings::lab_button( $relative_path );
                            
                            /* translators: 1: threat reason, 2: file path, 3: action buttons */
                            Metzler_Webshield_Logger::log(sprintf( __('Critical: %1$s (%2$s)%3$s', 'metzler-webshield'), $threat_reason, $relative_path, $actions ), "files", "error");
                            Metzler_Webshield_Findings::report( $relative_path, $full_path, 'files', $threat_rule );
                        }
                    }
                }
            }
            
            if ( $end >= $total ) {
                Metzler_Webshield_Logger::log(__("Deep scan of the file system completed.", "metzler-webshield"), "files", "success");
                return array('complete' => true, 'checked' => $checked, 'message' => __('Deep scan completed.', 'metzler-webshield'));
            }
            
            return array(
                'complete' => false,
                'checked' => $checked,
                'next_payload' => isset($payload['directories']) ? array('step' => 'process', 'directories' => $directories, 'index' => $end) : array('step' => 'process', 'index' => $end),
                /* translators: 1: current index, 2: total directories */
                'message' => sprintf(__('Scanning directories (%1$d/%2$d)...', 'metzler-webshield'), $end, $total)
            );
        }
        
        return array('complete' => true);
    }
    
    /**
     * Files plugins create to lock down their own folders (backup storage, caches): a silent
     * index.php, or .htaccess / web.config that only restrict access. Anything that enables PHP,
     * grants access or rewrites requests does not qualify.
     */
    public static function is_protection_file( string $path ): bool {
        $content = (string) @file_get_contents( $path ); // phpcs:ignore
        switch ( strtolower( basename( $path ) ) ) {
            case 'index.php':
                return self::is_strictly_dummy_index( trim( $content ) );
            case '.htaccess':
                // Access granted only to non-executable files (e.g. <FilesMatch "\.log$">) is fine
                $content = preg_replace_callback( '/<Files(?:Match)?\s+"?([^">]*)"?\s*>.*?<\/Files(?:Match)?>/is', function ( $block ) {
                    $allows_code = preg_match( '/ph(p|t|ar)|\.\*|^\*$|^\.$/i', $block[1] );
                    return $allows_code ? $block[0] : '';
                }, $content );
                return ! preg_match( '/php_(flag|value|admin_flag|admin_value)|auto_(prepend|append)_file|(sethandler|addhandler|addtype|forcetype)\s+[^\n]*php|allow\s+from\s+all|require\s+all\s+granted|rewrite(rule|cond)/i', $content );
            case 'web.config':
                return ! preg_match( '/handler|rewrite|<allow\s/i', $content );
        }
        return false;
    }

    /**
     * A hidden file (name starting with a dot) without PHP extension that starts with PHP code, like the
     * .lock, .created and .db_convert tools a backdoor drops and includes. The web server never runs them
     * directly, so legitimate code has no reason to live there. Checks only the first bytes.
     * WordPress' own .maintenance file is fine as long as it only sets $upgrading, and so is the
     * PHP-CS-Fixer configuration (.php_cs, .php_cs.dist) that libraries in vendor folders ship.
     */
    private static function is_hidden_php( string $path, string $basename, string $ext ): bool {
        if ( ! str_starts_with( $basename, '.' ) || in_array( $ext, array( 'php', 'phtml', 'php5' ), true )
            || in_array( $basename, array( '.htaccess', '.user.ini' ), true ) ) {
            return false;
        }
        $head = (string) @file_get_contents( $path, false, null, 0, 512 ); // phpcs:ignore
        if ( ! preg_match( '/\A(?:\xEF\xBB\xBF)?\s*<\?(?:php\b|=)/i', $head ) ) {
            return false;
        }
        if ( $basename === '.maintenance' ) {
            return ! preg_match( '/\A<\?php\s+\$upgrading\s*=\s*\d+;\s*(?:\?>\s*)?\z/', $head ); // Longer than 512 bytes is no core file either
        }
        if ( in_array( $basename, array( '.php_cs', '.php_cs.dist' ), true ) ) {
            $config = (string) @file_get_contents( $path, false, null, 0, 64 * 1024 ); // phpcs:ignore
            // Releases before 2.0 used the namespace Symfony\CS
            return ! preg_match( '/\b(?:PhpCsFixer|Symfony\\\\CS)\\\\(?:Config|Finder)\b/', $config ) || preg_match( '/\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\b|\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|unlink|file_put_contents|fwrite|curl_exec)\s*\(/i', $config );
        }
        return true;
    }

    /**
     * The import of Elegant Themes' Divi, Extra and Bloom picks between wp_handle_upload() and wp_handle_sideload():
     *     $handle_file = "wp_handle_{$file_context}"; $upload = $handle_file( $_FILES['file'], ...
     * The fixed prefix right before the call rules out any other kind of function. Only these calls are
     * taken out, everything else in the file is still searched.
     */
    private static function without_upload_handler_calls( string $content ): string {
        $cleaned = preg_replace( '/(\$\w+)\s*=\s*"wp_handle_\{\$\w+\}"\s*;\s*(?:\$\w+\s*=\s*)?\1\s*\(\s*\$_FILES\b/', '', $content );
        return is_string( $cleaned ) ? $cleaned : $content;
    }

    /**
     * PHP files that can never run code, only hold data behind a .php extension so the web server
     * does not hand them out: firewall logs and caches (NinjaFirewall, Wordfence wflogs), empty or
     * silent index.php files of page caches (only under that name), and WP-Optimize's cache configuration.
     *
     * The first statement has to be an unconditional exit/die (with nothing but a literal as message)
     * or __halt_compiler(). Whatever follows is never executed, also not when the file is included.
     * A conditional guard like defined('ABSPATH') || exit does not count, code after it runs on include.
     */
    public static function is_inert_php( string $path ): bool {
        $content = (string) @file_get_contents( $path, false, null, 0, 2 * 1024 * 1024 ); // phpcs:ignore
        if ( str_starts_with( $content, "\xEF\xBB\xBF" ) ) {
            $content = substr( $content, 3 );
        }

        // Any other new PHP file stays reported even if empty, attackers test write access that way
        if ( strtolower( basename( $path ) ) === 'index.php' && self::is_strictly_dummy_index( trim( $content ) ) ) {
            return true;
        }

        // WP-Optimize writes its config as one json_decode() of a single-quoted literal, nothing else
        if ( preg_match( '/\A<\?php\s+if \(!defined\(\'ABSPATH\'\)\) die\(\'No direct access allowed\'\);\s+\$GLOBALS\[\'wpo_cache_config\'\] = json_decode\(\'(?:[^\'\\\\]|\\\\.)*\', true\);\s*\z/s', $content ) ) {
            return true;
        }

        if ( ! preg_match( '/\A<\?php\s/i', $content ) ) {
            return false;
        }

        // Only the guard matters, the rest of the file may be anything
        $tokens = token_get_all( substr( $content, 0, 512 ) );
        $tokens = array_values( array_filter( $tokens, function ( $token ) {
            return ! is_array( $token ) || ! in_array( $token[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true );
        } ) );
        $kind = $tokens[1] ?? null;
        if ( ! is_array( $tokens[0] ) || $tokens[0][0] !== T_OPEN_TAG || ! is_array( $kind ) ) {
            return false;
        }
        if ( $kind[0] === T_HALT_COMPILER ) {
            return true;
        }
        if ( $kind[0] !== T_EXIT ) {
            return false;
        }

        // exit; exit(); exit('text'); exit(1); each ended by ; or a closing tag
        $rest = array_slice( $tokens, 2, 4 );
        $end = function ( $token ) {
            return $token === ';' || ( is_array( $token ) && $token[0] === T_CLOSE_TAG );
        };
        if ( isset( $rest[0] ) && $end( $rest[0] ) ) {
            return true;
        }
        if ( ( $rest[0] ?? null ) !== '(' ) {
            return false;
        }
        if ( ( $rest[1] ?? null ) === ')' ) {
            return isset( $rest[2] ) && $end( $rest[2] );
        }
        $literal = is_array( $rest[1] ?? null ) && in_array( $rest[1][0], array( T_CONSTANT_ENCAPSED_STRING, T_LNUMBER ), true );
        return $literal && ( $rest[2] ?? null ) === ')' && isset( $rest[3] ) && $end( $rest[3] );
    }

    /**
     * The lock360 backdoor denies every PHP file and then allows only its own entry points,
     * which breaks the site while keeping the backdoor reachable. Hardening rules deny PHP
     * without re-allowing a whole list of file names.
     */
    private function is_backdoor_allowlist_htaccess( string $content ): bool {
        if ( ! preg_match_all('/<FilesMatch\s+"([^"]*)"\s*>(.*?)<\/FilesMatch>/is', $content, $blocks, PREG_SET_ORDER) ) {
            return false;
        }
        $denies_php = false;
        $allowed_names = 0;
        foreach ( $blocks as $block ) {
            $is_deny  = (bool) preg_match('/deny\s+from\s+all|require\s+all\s+denied/i', $block[2]);
            $is_allow = (bool) preg_match('/allow\s+from\s+all|require\s+all\s+granted/i', $block[2]);
            if ( $is_deny && stripos($block[1], 'php') !== false && ! preg_match('/\.php\b.*\|/i', $block[1]) ) {
                $denies_php = true;
            }
            if ( $is_allow ) {
                $allowed_names = max( $allowed_names, preg_match_all('/[\w-]+(?:\\\\)?\.php/i', $block[1]) );
            }
        }
        return $denies_php && $allowed_names >= 3;
    }

    /**
     * True for core files that match WordPress.org and for files the lab marked clean. Plugin files matching
     * wordpress.org are no longer skipped, see Rule 3.
     */
    private function is_verified_original( string $relative_path, string $full_path, array $core_checksums, array $core_checksums_en ): bool {
        $expected = array();
        foreach ( array( $core_checksums, $core_checksums_en ) as $source ) {
            if ( isset($source[$relative_path]) ) {
                $expected[] = $source[$relative_path];
            }
        }
        if ( empty($expected) ) {
            // Premium plugins and themes have no wp.org checksums, the lab may have approved the file instead
            return Metzler_Webshield_Auto_Submit::is_cloud_clean( $relative_path, $full_path );
        }
        $actual = md5_file($full_path);
        foreach ( $expected as $hashes ) {
            if ( Metzler_Webshield_Scanner_Core::hash_matches( $hashes, $actual ) ) {
                return true;
            }
        }
        $all_hashes = array_merge( ...array_map( function ( $hashes ) { return (array) $hashes; }, $expected ) );
        return Metzler_Webshield_Scanner_Core::matches_except_line_endings( $all_hashes, $full_path );
    }

    private function get_all_directories($base) {
        $dirs = array();
        if ( ! is_dir($base) ) return $dirs;
        
        try {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::SELF_FIRST
            );
            
            foreach ( $iterator as $path ) {
                if ( $path->isDir() ) {
                    $dirs[] = $path->getPathname();
                }
            }
        } catch (Exception $e) {
            /* translators: %s: error message */
            Metzler_Webshield_Logger::log(sprintf( __("Could not read directory: %s", "metzler-webshield"), $e->getMessage() ), "files", "warning");
        }
        
        return $dirs;
    }

    /**
     * Verify that an index.php file contains strictly dummy silence comments, exit/die,
     * or directory listing prevention headers (e.g., 404 Not Found),
     * with ZERO executable statements, functions, variables, or payloads.
     */
    public static function is_strictly_dummy_index( string $content ): bool {
        // Standard silence and directory protection files are strictly under 500 bytes
        if ( strlen( $content ) > 500 ) {
            return false;
        }

        // Plain text without any opening tag is never executed (also no short tags like <? or <?=)
        if ( strpos( $content, '<?' ) === false ) {
            return true;
        }

        $tokens = token_get_all( $content );
        $allowed_strings = array( 'defined', 'header', 'http_response_code', 'exit', 'die' );

        foreach ( $tokens as $token ) {
            if ( is_array( $token ) ) {
                $type = $token[0];
                $val  = $token[1];

                // Allowed non-executable tokens: PHP open tag, comments, phpdoc, whitespace, close tag, exit/die
                if ( in_array( $type, array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_EXIT ), true ) ) {
                    continue;
                }
                // Allowed safe protection functions / WP check
                if ( $type === T_STRING && in_array( strtolower( $val ), $allowed_strings, true ) ) {
                    continue;
                }
                // Allowed server variable (e.g. $_SERVER['SERVER_PROTOCOL'])
                if ( $type === T_VARIABLE && $val === '$_SERVER' ) {
                    continue;
                }
                // Allowed string literals & HTTP status codes (e.g. 'ABSPATH', ' 404 Not Found', 404)
                if ( $type === T_CONSTANT_ENCAPSED_STRING || $type === T_LNUMBER ) {
                    continue;
                }
                // Allowed boolean logic (e.g. defined('ABSPATH') || exit;)
                if ( in_array( $type, array( T_BOOLEAN_OR, T_BOOLEAN_AND ), true ) ) {
                    continue;
                }

                // Any other PHP token (malicious functions, user variables, eval, backticks, assignments) -> alert!
                return false;
            } else {
                // Allowed punctuation associated with exit, header(), defined(), array access, string concatenation
                if ( in_array( $token, array( ';', '(', ')', '!', '[', ']', '.', ',' ), true ) ) {
                    continue;
                }

                // Any other character (e.g. assignment '=', execution backtick '`') means executable content!
                return false;
            }
        }

        return true;
    }
}

