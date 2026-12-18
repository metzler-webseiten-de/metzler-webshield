#!/usr/bin/env bash
# Firewall test in a real WordPress: trusted clients and public REST reads, settings, dashboard widget,
# rate limiter, plugin mode and auto_prepend_file mode. Runs inside the wordpress:cli container, started
# by run-waf.sh. Only WordPress and Metzler Webshield are installed, so it takes about a minute.
set -euo pipefail

E2E=/src/tests/e2e
cd /var/www/html

wp() { php -d memory_limit=512M /usr/local/bin/wp "$@"; }

echo "::group::Install WordPress and Metzler Webshield"
wp core download --quiet
wp config create --dbname=wordpress --dbuser=wordpress --dbpass=wordpress --dbhost=db --skip-check --quiet
chmod 644 wp-config.php
wp config set DISABLE_WP_CRON true --raw --quiet
wp core install --url=http://localhost:8080 --title="Webshield WAF E2E" --admin_user=e2e-tester \
    --admin_password="$(head -c 18 /dev/urandom | base64)" --admin_email=e2e@example.com --skip-email --quiet
wp rewrite structure '/%postname%/' --quiet
mkdir -p wp-content/plugins/metzler-webshield
cp -r /src/admin /src/assets /src/includes /src/metzler-webshield.php /src/uninstall.php /src/readme.txt \
    wp-content/plugins/metzler-webshield/
wp plugin activate metzler-webshield --quiet
wp post create --post_title="E2E post" --post_status=publish --quiet
echo "::endgroup::"

php -S 127.0.0.1:8080 -t /var/www/html "$E2E/waf-router.php" >/tmp/php-server.log 2>&1 &
SERVER=$!
sleep 1

status=0
wp eval-file "$E2E/trusted-clients.php" || { status=1; tail -n 40 /tmp/php-server.log; }
kill "$SERVER"
exit $status
