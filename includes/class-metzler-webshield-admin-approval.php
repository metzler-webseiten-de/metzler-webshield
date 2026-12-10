<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Approval of new administrators (opt-in, works without the cloud connection).
 *
 * Backdoor accounts are the most common thing attackers leave behind: an exploited plugin or a stolen session creates
 * a new administrator. With this setting an account that gains administrator rights cannot sign in, and existing
 * sessions of it stop working, until an approved administrator confirms it through the link in an email. The link
 * proves access to the mailbox, signing in proves the password, so a hijacked session alone cannot approve.
 *
 * "Approved" is a list of user IDs kept in an option: administrators that existed when the setting was turned on,
 * plus everyone approved since. Whether an account is an administrator is decided from its rights at every request,
 * so accounts written straight into the database (SQL injection) are held back as well, not only those created
 * through WordPress functions.
 */
class Metzler_Webshield_Admin_Approval {

    const OPTION          = 'metzler_webshield_admin_approval';
    const APPROVED_OPTION = 'metzler_webshield_approved_admins';
    const META            = 'metzler_webshield_pending_admin';
    const PAGE            = 'metzler-webshield-approve-admin';
    const TOKEN_TTL       = 604800; // 7 days

    /** Re-entrancy guard: capability filters of other plugins may ask for the current user while we determine it. */
    private static $checking = false;

    /** @var array<int, true> Pending accounts found while determining the current user, held at shutdown */
    private static $detected = array();

    public static function init(): void {
        if ( ! self::is_active() ) {
            return;
        }
        add_action( 'added_user_meta', array( __CLASS__, 'on_user_meta_change' ), 10, 3 );
        add_action( 'updated_user_meta', array( __CLASS__, 'on_user_meta_change' ), 10, 3 );
        add_action( 'granted_super_admin', array( __CLASS__, 'hold' ) );
        add_action( 'deleted_user', array( __CLASS__, 'forget' ) );
        add_filter( 'authenticate', array( __CLASS__, 'block_sign_in' ), 99980 );
        add_filter( 'determine_current_user', array( __CLASS__, 'block_session' ), 999 );

        add_action( 'admin_menu', array( __CLASS__, 'register_page' ) );
        add_action( 'admin_post_metzler_webshield_admin_decision', array( __CLASS__, 'handle_decision' ) );
        add_action( 'admin_post_metzler_webshield_resend_approval', array( __CLASS__, 'handle_resend' ) );
        add_filter( 'user_row_actions', array( __CLASS__, 'row_actions' ), 10, 2 );
        add_action( 'admin_notices', array( __CLASS__, 'render_notices' ) );
    }

    public static function is_active(): bool {
        return get_option( self::OPTION, '0' ) === '1' && ! Metzler_Webshield_Login_Guard::disabled_by_constant();
    }

    /**
     * Turning the setting on approves every current administrator.
     */
    public static function enable(): void {
        $ids = get_users( array(
            'capability__in' => Metzler_Webshield_Login_Guard::ADMIN_CAPS,
            'fields'         => 'ID',
        ) );
        if ( is_multisite() ) {
            foreach ( get_super_admins() as $login ) {
                $super = get_user_by( 'login', $login );
                if ( $super ) {
                    $ids[] = $super->ID;
                }
            }
        }
        $ids[] = get_current_user_id();

        $ids = array_values( array_unique( array_filter( array_map( 'intval', $ids ) ) ) );
        update_option( self::APPROVED_OPTION, $ids );
        foreach ( $ids as $id ) {
            delete_user_meta( $id, self::META );
        }
    }

    /**
     * @return int[]
     */
    public static function approved(): array {
        return array_map( 'intval', (array) get_option( self::APPROVED_OPTION, array() ) );
    }

    public static function is_pending( WP_User $user ): bool {
        return self::is_active()
            && $user->exists()
            && ! in_array( (int) $user->ID, self::approved(), true )
            && Metzler_Webshield_Login_Guard::has_admin_rights( $user );
    }

    public static function pending_message(): string {
        return __( 'This administrator account must be approved by another administrator before it can be used. The administrators have been notified by email.', 'metzler-webshield' );
    }

    public static function on_user_meta_change( $meta_id, $user_id, $meta_key ): void {
        global $wpdb;
        if ( $meta_key !== $wpdb->get_blog_prefix() . 'capabilities' ) {
            return;
        }
        self::hold( (int) $user_id );
    }

    /**
     * Holds back an account that just gained administrator rights: sessions end, approvers get an email.
     *
     * @param int|WP_User $user
     * @param string      $via  setup: the request that gave the rights; sign-in or session: the account itself, whose
     *                          rights were given past WordPress (straight in the database)
     */
    public static function hold( $user, string $via = 'setup' ): void {
        $user = $user instanceof WP_User ? $user : new WP_User( (int) $user );
        $existing = get_user_meta( $user->ID, self::META, true );
        if ( ! self::is_pending( $user ) ) {
            // Rights taken away again: a later promotion asks anew
            if ( is_array( $existing ) ) {
                delete_user_meta( $user->ID, self::META );
                Metzler_Webshield_Logger::resolve_path_logs( 'data-approval="' . (int) $user->ID . '"' );
            }
            return;
        }
        if ( is_array( $existing ) ) {
            return;
        }

        $ip = Metzler_Webshield_Login_Guard::request_ip();
        $record = array(
            'created' => time(),
            'actor'   => get_current_user_id(),
            'cli'     => defined( 'WP_CLI' ) && WP_CLI,
            'ip'      => $ip,
            'country' => Metzler_Webshield_Login_Guard::country_of( $ip ),
            'via'     => in_array( $via, array( 'setup', 'sign-in', 'session' ), true ) ? $via : 'setup',
            'new'     => strtotime( $user->user_registered . ' UTC' ) > time() - 600,
        );
        $token = self::issue_token( $record );
        update_user_meta( $user->ID, self::META, $record );
        WP_Session_Tokens::get_instance( $user->ID )->destroy_all();

        $recipients = self::send_request( $user, $record, $token );

        Metzler_Webshield_Logger::log(
            sprintf(
                /* translators: 1: username, 2: user ID, 3: who created the account, 4: where the request came from, e.g. "Sign-in attempt from IP 1.2.3.4, Germany", 5: number of administrators notified */
                __( 'New administrator %1$s (ID %2$d) is waiting for approval. Set up by %3$s. %4$s. Approval requested from %5$d administrator(s) by email.', 'metzler-webshield' ),
                esc_html( $user->user_login ),
                $user->ID,
                esc_html( self::actor_label( $record, $user ) ),
                esc_html( self::origin_heading( $record ) . ' ' . self::origin_label( $record ) ),
                count( $recipients )
            ) . '<span data-approval="' . (int) $user->ID . '"></span>',
            'login',
            $record['actor'] && $record['actor'] !== $user->ID ? 'info' : 'warning'
        );
    }

    /**
     * Stores the hash of a new approval token in the record and returns the token for the email.
     */
    private static function issue_token( array &$record ): string {
        $token = wp_generate_password( 40, false );
        $record['token'] = hash_hmac( 'sha256', $token, wp_salt( 'auth' ) );
        $record['expires'] = time() + self::TOKEN_TTL;
        return $token;
    }

    private static function token_valid( array $record, string $token ): bool {
        return '' !== $token
            && isset( $record['token'], $record['expires'] )
            && (int) $record['expires'] >= time()
            && hash_equals( (string) $record['token'], hash_hmac( 'sha256', $token, wp_salt( 'auth' ) ) );
    }

    public static function forget( $user_id ): void {
        $approved = array_values( array_diff( self::approved(), array( (int) $user_id ) ) );
        update_option( self::APPROVED_OPTION, $approved );
    }

    /**
     * @param WP_User|WP_Error|null $user
     * @return WP_User|WP_Error|null
     */
    public static function block_sign_in( $user ) {
        if ( ! $user instanceof WP_User || ! self::is_pending( $user ) ) {
            return $user;
        }

        $record = get_user_meta( $user->ID, self::META, true );
        if ( ! is_array( $record ) ) {
            self::hold( $user, 'sign-in' );
        } else {
            $ip = Metzler_Webshield_Login_Guard::request_ip();
            $record['attempt'] = array( 'time' => time(), 'ip' => $ip, 'country' => Metzler_Webshield_Login_Guard::country_of( $ip ) );
            update_user_meta( $user->ID, self::META, $record );
        }

        return new WP_Error( 'metzler_webshield_admin_pending', self::pending_message() );
    }

    /**
     * Sessions and application passwords of a pending administrator do not count, whichever way it was created.
     *
     * @param int|false $user_id
     * @return int|false
     */
    public static function block_session( $user_id ) {
        if ( ! $user_id || self::$checking ) {
            return $user_id;
        }
        self::$checking = true;
        $pending = self::is_pending( new WP_User( (int) $user_id ) );
        self::$checking = false;

        if ( ! $pending ) {
            return $user_id;
        }
        if ( empty( self::$detected ) ) {
            add_action( 'shutdown', array( __CLASS__, 'hold_detected' ) );
        }
        self::$detected[ (int) $user_id ] = true;
        return false;
    }

    public static function hold_detected(): void {
        foreach ( array_keys( self::$detected ) as $user_id ) {
            self::hold( $user_id, 'session' );
        }
        self::$detected = array();
    }

    /**
     * @return string[] Email addresses the request went to
     */
    private static function send_request( WP_User $user, array $record, string $token ): array {
        $recipients = array();
        foreach ( self::approved() as $id ) {
            $approver = get_userdata( $id );
            if ( $approver && $approver->ID !== $user->ID && is_email( $approver->user_email ) && Metzler_Webshield_Login_Guard::has_admin_rights( $approver ) ) {
                $recipients[] = $approver->user_email;
            }
        }
        if ( empty( $recipients ) ) {
            $recipients[] = get_option( 'admin_email' );
        }
        $recipients = array_values( array_unique( array_filter( $recipients, 'is_email' ) ) );

        $site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
        $url = self::approval_url( $user->ID, $token );
        /* translators: 1: site name, 2: username */
        $subject = sprintf( __( '[%1$s] New administrator waiting for approval: %2$s', 'metzler-webshield' ), $site, $user->user_login );
        $lines = array(
            $record['new']
                /* translators: %s: site name */
                ? sprintf( __( 'A new administrator account was created on %s:', 'metzler-webshield' ), $site )
                /* translators: %s: site name */
                : sprintf( __( 'An account on %s was given administrator rights:', 'metzler-webshield' ), $site ),
            '',
            /* translators: 1: username, 2: email address */
            sprintf( __( 'Account: %1$s (%2$s)', 'metzler-webshield' ), $user->user_login, $user->user_email ),
            /* translators: %s: who created the account */
            sprintf( __( 'Set up by: %s', 'metzler-webshield' ), self::actor_label( $record, $user ) ),
            self::origin_heading( $record ) . ' ' . self::origin_label( $record ),
            /* translators: %s: date and time */
            sprintf( __( 'Time: %s', 'metzler-webshield' ), Metzler_Webshield_Login_Guard::format_time( (int) $record['created'] ) ),
            '',
            __( 'The account cannot sign in until an administrator approves it. If you or a colleague set it up, approve it here (you will be asked to sign in):', 'metzler-webshield' ),
            $url,
            '',
            __( 'If nobody you know set it up, your site may have been hacked: reject the account on the same page, change the passwords of all administrators and run a Smart Scan.', 'metzler-webshield' ),
            '',
            __( 'The link is valid for 7 days.', 'metzler-webshield' ),
        );

        $sent = array();
        foreach ( $recipients as $email ) {
            if ( wp_mail( $email, $subject, implode( "\n", $lines ) ) ) {
                $sent[] = $email;
            }
        }
        return $sent;
    }

    private static function approval_url( int $user_id, string $token ): string {
        return add_query_arg( array( 'page' => self::PAGE, 'user' => $user_id, 'token' => $token ), admin_url( 'admin.php' ) );
    }

    private static function actor_label( array $record, WP_User $user ): string {
        if ( ! empty( $record['cli'] ) ) {
            return __( 'WP-CLI (command line on the server)', 'metzler-webshield' );
        }
        if ( 'setup' !== ( $record['via'] ?? 'setup' ) ) {
            return __( 'unknown, the rights were given past WordPress, e.g. straight in the database (typical of a hack)', 'metzler-webshield' );
        }
        $actor = $record['actor'] ? get_userdata( (int) $record['actor'] ) : false;
        if ( ! $actor ) {
            return __( 'nobody signed in (a script, a plugin or an attack)', 'metzler-webshield' );
        }
        if ( $actor->ID === $user->ID ) {
            return __( 'the account itself', 'metzler-webshield' );
        }
        return $actor->user_login;
    }

    /**
     * The address shown is always that of the request that brought the account to light: the one that gave the
     * rights, or the account's own sign-in when the rights were given past WordPress. The heading says which.
     */
    private static function origin_heading( array $record ): string {
        if ( ! empty( $record['cli'] ) ) {
            return __( 'Set up on:', 'metzler-webshield' );
        }
        if ( 'sign-in' === ( $record['via'] ?? 'setup' ) ) {
            return __( 'Sign-in attempt from:', 'metzler-webshield' );
        }
        if ( 'session' === ( $record['via'] ?? 'setup' ) ) {
            return __( 'Used from:', 'metzler-webshield' );
        }
        return __( 'Set up from:', 'metzler-webshield' );
    }

    private static function origin_label( array $record ): string {
        if ( ! empty( $record['cli'] ) ) {
            return __( 'the server (command line)', 'metzler-webshield' );
        }
        $ip = (string) ( $record['ip'] ?? '' );
        if ( ! empty( $record['country']['name'] ) ) {
            /* translators: 1: IP address, 2: country */
            return sprintf( __( 'IP %1$s, %2$s', 'metzler-webshield' ), $ip, $record['country']['name'] );
        }
        /* translators: %s: IP address */
        return sprintf( __( 'IP %s', 'metzler-webshield' ), $ip );
    }

    /** Reached only through the link in the email, so it has no menu entry. */
    public static function register_page(): void {
        add_submenu_page( 'options.php', __( 'Approve administrator', 'metzler-webshield' ), '', 'manage_options', self::PAGE, array( __CLASS__, 'render_page' ) );
    }

    public static function render_page(): void {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- the token from the email authorizes the view
        $user_id = isset( $_GET['user'] ) ? absint( $_GET['user'] ) : 0;
        $token = isset( $_GET['token'] ) ? sanitize_text_field( wp_unslash( $_GET['token'] ) ) : '';
        // phpcs:enable
        $user = $user_id ? get_userdata( $user_id ) : false;
        $record = $user ? get_user_meta( $user_id, self::META, true ) : null;

        echo '<div class="wrap"><h1>' . esc_html__( 'Approve new administrator', 'metzler-webshield' ) . '</h1>';

        if ( ! $user || ! is_array( $record ) || ! self::is_pending( $user ) ) {
            self::render_page_notice( __( 'No approval is pending for this account. It was approved or rejected already, or no longer has administrator rights.', 'metzler-webshield' ) );
            return;
        }
        if ( get_current_user_id() === $user->ID ) {
            self::render_page_notice( __( 'An account cannot approve itself.', 'metzler-webshield' ) );
            return;
        }
        if ( ! self::token_valid( $record, $token ) ) {
            self::render_page_notice( __( 'This approval link is invalid or has expired. Send a new one from the user list ("Resend approval email").', 'metzler-webshield' ) );
            return;
        }

        $rows = array(
            __( 'Account', 'metzler-webshield' )   => $user->user_login . ' (' . $user->user_email . ')',
            __( 'Roles', 'metzler-webshield' )     => implode( ', ', $user->roles ) ?: '-',
            __( 'Set up by', 'metzler-webshield' ) => self::actor_label( $record, $user ),
            rtrim( self::origin_heading( $record ), ':' ) => self::origin_label( $record ),
            __( 'Time', 'metzler-webshield' )      => Metzler_Webshield_Login_Guard::format_time( (int) $record['created'] ),
        );
        if ( ! empty( $record['attempt'] ) ) {
            $rows[ __( 'Last sign-in attempt', 'metzler-webshield' ) ] = Metzler_Webshield_Login_Guard::format_time( (int) $record['attempt']['time'] ) . ', ' . self::origin_label( $record['attempt'] );
        }
        ?>
        <p><?php echo esc_html( $record['new'] ? __( 'This administrator account was created recently and cannot sign in yet.', 'metzler-webshield' ) : __( 'This account was given administrator rights recently and cannot sign in yet.', 'metzler-webshield' ) ); ?></p>
        <table class="form-table" role="presentation">
            <?php foreach ( $rows as $metzler_webshield_label => $metzler_webshield_value ) : ?>
                <tr><th scope="row"><?php echo esc_html( $metzler_webshield_label ); ?></th><td><?php echo esc_html( $metzler_webshield_value ); ?></td></tr>
            <?php endforeach; ?>
        </table>
        <?php if ( self::looks_hacked( $record, $user ) ) : ?>
            <div class="notice notice-warning inline"><p><?php echo esc_html__( 'No other administrator was signed in when this account got its rights. That is typical of a hack. Approve only if you know who set it up and why.', 'metzler-webshield' ); ?></p></div>
        <?php endif; ?>
        <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:flex; gap:8px; margin-top:16px;">
            <input type="hidden" name="action" value="metzler_webshield_admin_decision">
            <input type="hidden" name="user" value="<?php echo (int) $user->ID; ?>">
            <input type="hidden" name="token" value="<?php echo esc_attr( $token ); ?>">
            <?php wp_nonce_field( 'metzler_webshield_admin_decision_' . $user->ID ); ?>
            <button type="submit" name="decision" value="approve" class="button button-primary"><?php echo esc_html__( 'Approve administrator', 'metzler-webshield' ); ?></button>
            <button type="submit" name="decision" value="reject" class="button" style="color:#b32d2e; border-color:#b32d2e;"><?php echo esc_html__( 'Reject and remove administrator rights', 'metzler-webshield' ); ?></button>
        </form>
        </div>
        <?php
    }

    private static function render_page_notice( string $message ): void {
        echo '<div class="notice notice-info inline"><p>' . esc_html( $message ) . '</p></div>';
        echo '<p><a href="' . esc_url( admin_url( 'users.php' ) ) . '">' . esc_html__( 'Go to the user list', 'metzler-webshield' ) . '</a></p></div>';
    }

    public static function handle_decision(): void {
        $user_id = isset( $_POST['user'] ) ? absint( $_POST['user'] ) : 0;
        check_admin_referer( 'metzler_webshield_admin_decision_' . $user_id );
        $token = isset( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';
        $decision = isset( $_POST['decision'] ) ? sanitize_key( wp_unslash( $_POST['decision'] ) ) : '';
        $user = get_userdata( $user_id );
        $record = $user ? get_user_meta( $user_id, self::META, true ) : null;

        if ( ! current_user_can( 'manage_options' ) || ! $user || get_current_user_id() === $user_id
            || ! is_array( $record ) || ! self::is_pending( $user ) || ( 'reject' !== $decision && ! self::token_valid( $record, $token ) ) ) {
            wp_die( esc_html__( 'This approval link is invalid or has expired.', 'metzler-webshield' ), '', array( 'response' => 403 ) );
        }

        $approver = wp_get_current_user()->user_login;
        if ( 'approve' === $decision ) {
            update_option( self::APPROVED_OPTION, array_values( array_unique( array_merge( self::approved(), array( $user_id ) ) ) ) );
            delete_user_meta( $user_id, self::META );
            /* translators: 1: approved username, 2: approving administrator */
            $message = sprintf( __( 'Administrator %1$s was approved by %2$s.', 'metzler-webshield' ), esc_html( $user->user_login ), esc_html( $approver ) );
            self::notify_approved( $user, $approver );
        } elseif ( 'reject' === $decision ) {
            if ( is_multisite() && is_super_admin( $user_id ) ) {
                revoke_super_admin( $user_id );
            }
            $user->remove_all_caps();
            delete_user_meta( $user_id, self::META );
            WP_Session_Tokens::get_instance( $user_id )->destroy_all();
            /* translators: 1: rejected username, 2: rejecting administrator */
            $message = sprintf( __( 'Administrator %1$s was rejected by %2$s, the account has no rights on this site any more. Delete it in the user list if nobody needs it.', 'metzler-webshield' ), esc_html( $user->user_login ), esc_html( $approver ) );
        } else {
            wp_die( esc_html__( 'Unknown decision.', 'metzler-webshield' ) );
        }

        Metzler_Webshield_Logger::resolve_path_logs( 'data-approval="' . $user_id . '"' );
        Metzler_Webshield_Logger::log( $message, 'login', 'success' );

        wp_safe_redirect( add_query_arg( 'metzler_webshield_decision', $decision, admin_url( 'users.php' ) ) );
        exit;
    }

    private static function notify_approved( WP_User $user, string $approver ): void {
        $switched = function_exists( 'switch_to_user_locale' ) && switch_to_user_locale( $user->ID );
        $site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
        wp_mail(
            $user->user_email,
            /* translators: %s: site name */
            sprintf( __( '[%s] Your administrator account was approved', 'metzler-webshield' ), $site ),
            /* translators: 1: site name, 2: approving administrator, 3: sign-in URL */
            sprintf( __( "Your administrator account on %1\$s was approved by %2\$s. You can sign in now:\n%3\$s", 'metzler-webshield' ), $site, $approver, wp_login_url() )
        );
        if ( $switched ) {
            restore_previous_locale();
        }
    }

    public static function handle_resend(): void {
        $user_id = isset( $_GET['user'] ) ? absint( $_GET['user'] ) : 0;
        check_admin_referer( 'metzler_webshield_resend_approval_' . $user_id );
        $user = get_userdata( $user_id );
        $record = $user ? get_user_meta( $user_id, self::META, true ) : null;
        if ( ! current_user_can( 'manage_options' ) || ! $user || ! is_array( $record ) || ! self::is_pending( $user ) ) {
            wp_die( esc_html__( 'No approval is pending for this account.', 'metzler-webshield' ), '', array( 'response' => 403 ) );
        }

        $token = self::issue_token( $record );
        update_user_meta( $user_id, self::META, $record );
        self::send_request( $user, $record, $token );

        wp_safe_redirect( add_query_arg( 'metzler_webshield_decision', 'resent', admin_url( 'users.php' ) ) );
        exit;
    }

    public static function row_actions( $actions, $user ) {
        if ( ! $user instanceof WP_User || ! current_user_can( 'manage_options' ) || ! is_array( get_user_meta( $user->ID, self::META, true ) ) || ! self::is_pending( $user ) ) {
            return $actions;
        }
        $url = wp_nonce_url(
            add_query_arg( array( 'action' => 'metzler_webshield_resend_approval', 'user' => $user->ID ), admin_url( 'admin-post.php' ) ),
            'metzler_webshield_resend_approval_' . $user->ID
        );
        $actions['metzler_webshield_pending'] = '<span style="color:#b32d2e;">' . esc_html__( 'Waiting for approval', 'metzler-webshield' ) . '</span> · <a href="' . esc_url( $url ) . '">' . esc_html__( 'Resend approval email', 'metzler-webshield' ) . '</a>';
        return $actions;
    }

    public static function render_notices(): void {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        $messages = array(
            'approve' => __( 'The administrator was approved and can sign in now.', 'metzler-webshield' ),
            'reject'  => __( 'The account was rejected and has no rights on this site any more.', 'metzler-webshield' ),
            'resent'  => __( 'The approval email was sent again to all administrators.', 'metzler-webshield' ),
        );
        $decision = isset( $_GET['metzler_webshield_decision'] ) ? sanitize_key( wp_unslash( $_GET['metzler_webshield_decision'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ( isset( $messages[ $decision ] ) ) {
            echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $messages[ $decision ] ) . '</p></div>';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only decides where the banner is redundant
        if ( isset( $_GET['page'] ) && self::PAGE === $_GET['page'] ) {
            return;
        }
        foreach ( get_users( array( 'meta_key' => self::META ) ) as $pending ) { // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
            $record = get_user_meta( $pending->ID, self::META, true );
            if ( is_array( $record ) && self::is_pending( $pending ) ) {
                self::render_banner( $pending, $record );
            }
        }
    }

    /**
     * Standing banner for an administrator that waits for approval, on every admin page until it is decided.
     * Rejecting works from here; approving only through the email, which a stolen session cannot read.
     */
    private static function render_banner( WP_User $user, array $record ): void {
        $hacked = self::looks_hacked( $record, $user );
        $resend = wp_nonce_url(
            add_query_arg( array( 'action' => 'metzler_webshield_resend_approval', 'user' => $user->ID ), admin_url( 'admin-post.php' ) ),
            'metzler_webshield_resend_approval_' . $user->ID
        );
        ?>
        <div class="notice <?php echo $hacked ? 'notice-error' : 'notice-warning'; ?>">
            <p>
                <strong><?php esc_html_e( 'Metzler Webshield:', 'metzler-webshield' ); ?></strong>
                <?php
                /* translators: %s: username */
                echo wp_kses( sprintf( __( 'The administrator account %s is waiting for approval and cannot sign in.', 'metzler-webshield' ), '<strong>' . esc_html( $user->user_login ) . '</strong>' ), array( 'strong' => array() ) );
                ?>
            </p>
            <p>
                <?php
                /* translators: %s: who created the account */
                echo esc_html( sprintf( __( 'Set up by: %s', 'metzler-webshield' ), self::actor_label( $record, $user ) ) );
                echo '<br>' . esc_html( self::origin_heading( $record ) . ' ' . self::origin_label( $record ) );
                ?>
            </p>
            <p>
                <?php
                echo esc_html( $hacked
                    ? __( 'If nobody you know set it up, reject it now and change the passwords of all administrators. To approve it, use the link in the email to the administrators.', 'metzler-webshield' )
                    : __( 'Approve it through the link in the email to the administrators.', 'metzler-webshield' ) );
                ?>
            </p>
            <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin:0 0 10px;">
                <input type="hidden" name="action" value="metzler_webshield_admin_decision">
                <input type="hidden" name="user" value="<?php echo (int) $user->ID; ?>">
                <?php wp_nonce_field( 'metzler_webshield_admin_decision_' . $user->ID ); ?>
                <button type="submit" name="decision" value="reject" class="button" style="color:#b32d2e; border-color:#b32d2e;" onclick="return confirm(<?php echo esc_attr( wp_json_encode( __( 'Remove all rights of this account?', 'metzler-webshield' ) ) ); ?>);"><?php esc_html_e( 'Reject and remove administrator rights', 'metzler-webshield' ); ?></button>
                <a href="<?php echo esc_url( $resend ); ?>"><?php esc_html_e( 'Resend approval email', 'metzler-webshield' ); ?></a>
            </form>
        </div>
        <?php
    }

    /** Nobody else was signed in when the account got its rights, or the rights were given past WordPress. */
    private static function looks_hacked( array $record, WP_User $user ): bool {
        if ( ! empty( $record['cli'] ) ) {
            return false;
        }
        return 'setup' !== ( $record['via'] ?? 'setup' ) || ! $record['actor'] || (int) $record['actor'] === $user->ID;
    }
}
