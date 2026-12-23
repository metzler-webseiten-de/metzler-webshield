#!/usr/bin/env bash
# Runs inside the wordpress:cli container, started by run.sh
set -euo pipefail

E2E=/src/tests/e2e
cd /var/www/html

# The image ships the MariaDB client, which warns when WP-CLI calls it as mysql or mysqldump.
# Wrappers under the old names start the new binaries, so the log only shows real problems.
WRAPPERS=$(mktemp -d)
for pair in mysql:mariadb mysqldump:mariadb-dump; do
    if command -v "${pair#*:}" >/dev/null; then
        printf '#!/bin/sh\nexec %s "$@"\n' "$(command -v "${pair#*:}")" > "$WRAPPERS/${pair%%:*}"
        chmod +x "$WRAPPERS/${pair%%:*}"
    fi
done
export PATH="$WRAPPERS:$PATH"

# The image runs WP-CLI with PHP's default 128 MB, too little to unpack WordPress and the big plugins
wp() { php -d memory_limit=1G /usr/local/bin/wp "$@"; }

# Popular plugins, including the kinds that write .htaccess, drop-ins or generated files
ACTIVATE=(
    woocommerce elementor wpforms-lite contact-form-7 wordpress-seo updraftplus
    w3-total-cache litespeed-cache jetpack all-in-one-wp-migration duplicator
    really-simple-ssl formidable siteorigin-panels so-widgets-bundle cookie-law-info
    redirection wp-mail-smtp classic-editor advanced-custom-fields
)
# Installed but not activated: other firewalls would interfere with Webshield, wp-optimize is the base of a premium copy
INSTALL_ONLY=( wordfence better-wp-security all-in-one-wp-security-and-firewall wp-file-manager sucuri-scanner wp-optimize )

echo "::group::Install WordPress"
wp core download --quiet
wp config create --dbname=wordpress --dbuser=wordpress --dbpass=wordpress --dbhost=db --skip-check --quiet
chmod 644 wp-config.php
wp core install --url=http://localhost --title="Webshield E2E" --admin_user=e2e-tester \
    --admin_password="$(head -c 18 /dev/urandom | base64)" --admin_email=e2e@example.com --skip-email --quiet
echo "::endgroup::"

echo "::group::Install plugins"
for slug in "${ACTIVATE[@]}"; do
    wp plugin install "$slug" --activate --quiet || echo "::warning::Could not install $slug"
done
for slug in "${INSTALL_ONLY[@]}"; do
    wp plugin install "$slug" --quiet || echo "::warning::Could not install $slug"
done
# WPForms 2.0 replaces the first wp-admin page after activation with its setup wizard,
# which would hide the admin pages the login guard test opens
wp option update wpforms_setup_wizard_disabled 1 --quiet
# A premium edition is not on wp.org, the files it shares with the free one still count as verified.
# The copy keeps the free edition's UpdraftCentral upload code, which the dropper heuristic matches.
cp -r wp-content/plugins/wp-optimize wp-content/plugins/wp-optimize-premium
wp plugin list --fields=name,status,version
echo "::endgroup::"

echo "::group::Install Metzler Webshield from source"
mkdir -p wp-content/plugins/metzler-webshield
cp -r /src/admin /src/assets /src/includes /src/metzler-webshield.php /src/uninstall.php /src/readme.txt \
    wp-content/plugins/metzler-webshield/
wp plugin activate metzler-webshield
echo "::endgroup::"

scan() {
    wp eval 'Metzler_Webshield_Queue::cron_start_scan();'
}

# Plugin data files from inert.txt: those marked "before" and "static" exist when the FIM baseline is built
plant_inert() {
    while IFS="|" read -r sample target when; do
        # A Windows checkout (core.autocrlf) ends every line with CR
        sample="${sample// /}"; target="${target// /}"; when="${when// /}"; when="${when//$'\r'/}"
        [[ -z "$sample" || "$sample" == \#* ]] && continue
        if [[ "$1" == "$when" || ( "$1" == "before" && "$when" == "static" ) ]]; then
            mkdir -p "$(dirname "$target")"
            cp "$E2E/samples/inert/$sample" "$target"
        elif [[ "$1" == "after" && "$when" != "static" ]]; then
            printf '\n' >> "$target" # Logs and caches are rewritten all the time
        fi
    done < "$E2E/inert.txt"
}

echo "::group::Scan the clean site"
plant_inert before
# FTP uploads in ASCII mode change only the line breaks: CRLF in an LF plugin and an LF core file,
# LF in a plugin wp.org ships with CRLF. None of it is a modification.
wp plugin install image-map-hotspots --quiet
sed -i 's/$/\r/' wp-content/plugins/akismet/class.akismet.php wp-includes/class-wp-error.php
find wp-content/plugins/image-map-hotspots -type f \( -name '*.php' -o -name '*.css' -o -name '*.js' -o -name '*.txt' \) -exec sed -i 's/\r$//' {} +
# The first scan creates the FIM baseline, the second one compares against it
scan
plant_inert after
scan
# Replacing an installed plugin with a package (a manual update via upload) is no new install
wp plugin install akismet --force --quiet
echo "::endgroup::"
status=0
wp eval-file "$E2E/check.php" clean || status=1

# Pretend the site is connected with telemetry sharing on, so findings are recorded as shareable.
# telemetry.php stubs the HTTP layer, nothing is sent to the real API.
wp option update metzler_webshield_is_licensed 1 --quiet
wp option update metzler_webshield_license_token e2e-test-key --quiet
wp option update metzler_webshield_enable_telemetry 1 --quiet

echo "::group::Plant samples and scan again"
wp eval 'global $wpdb; $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}metzler_webshield_logs");'
while IFS="|" read -r sample target expected; do
    sample="${sample// /}"; target="${target// /}"; target="${target//$'\r'/}"
    [[ -z "$sample" || "$sample" == \#* ]] && continue
    [[ "$sample" == @* && "$sample" != "@append" ]] || mkdir -p "$(dirname "$target")"
    if [[ "$sample" == "@append" ]]; then
        echo "// e2e: modified copy" >> "$target"
    elif [[ "$sample" == "@plugin-install" ]]; then
        wp plugin install "$target" --quiet < /dev/null
    elif [[ "$sample" == "@option" ]]; then
        wp option update "$target" "$(cat "$E2E/samples/db-injection.txt")" --quiet < /dev/null
    elif [[ "$sample" == "@post" ]]; then
        wp post create --user=1 --post_title="$target" --post_status=publish --post_content="$(cat "$E2E/samples/db-spam-links.txt")" --quiet < /dev/null
    elif [[ "$sample" == "@user-cap" ]]; then
        # A given password keeps WP-CLI from printing the generated one into the log
        wp user create "$target" "$target@example.com" --role=editor --user_pass="$(head -c 18 /dev/urandom | base64)" --quiet < /dev/null
        wp user add-cap "$target" install_plugins < /dev/null
    else
        cp "$E2E/samples/$sample" "$target"
    fi
done < "$E2E/expected.txt"
scan
echo "::endgroup::"
wp eval-file "$E2E/check.php" detect "$E2E/expected.txt" || status=1
wp eval-file "$E2E/check.php" findings "$E2E/expected.txt" || status=1

echo "::group::Scan once more"
scan
echo "::endgroup::"
# Still everything detected (installs are no scan result and must stay), but nothing listed twice
wp eval-file "$E2E/check.php" detect "$E2E/expected.txt" || status=1
wp eval-file "$E2E/check.php" unique || status=1
wp eval-file "$E2E/telemetry.php" || status=1
wp eval-file "$E2E/lab.php" || status=1

echo "::group::Sign-in location check and admin approval"
# Real sign-ins over HTTP against PHP's built-in server; the must-use plugin fakes visitor IPs, the API and email
mkdir -p wp-content/mu-plugins
cp "$E2E/login-guard-stub.php" wp-content/mu-plugins/
wp option update home http://localhost:8080 --quiet
wp option update siteurl http://localhost:8080 --quiet
wp config set DISABLE_WP_CRON true --raw --quiet
php -S 127.0.0.1:8080 -t /var/www/html >/tmp/php-server.log 2>&1 &
SERVER=$!
sleep 1
echo "::endgroup::"
wp eval-file "$E2E/login-guard.php" || { status=1; tail -n 40 /tmp/php-server.log; }
kill "$SERVER"

exit $status
