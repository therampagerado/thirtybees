<?php
/** Enable TLS URLs only in the disposable loopback installation used by CI. */
require __DIR__.'/../../config/config.inc.php';
$domain = (string)Configuration::get('PS_SHOP_DOMAIN');
if (!preg_match('/^(127\.0\.0\.1|localhost)(:[0-9]+)?$/D', $domain)) {
    throw new RuntimeException('The HTTPS test fixture must use a loopback shop domain');
}
foreach (['PS_SSL_ENABLED', 'PS_SSL_ENABLED_EVERYWHERE'] as $name) {
    Configuration::updateGlobalValue($name, true);
    foreach (Shop::getShops(false, null, true) as $shop) {
        Configuration::updateValue($name, true, false, null, (int)$shop);
    }
}
