<?php
declare(strict_types=1);

/**
 * Front controller for the demo storefront.
 *
 * This is the real entry point Apache serves. It sends the same insecure response
 * that serve.py reproduces for machines without PHP: outdated version banners, a
 * flagless session cookie, and no security headers. A hardened app would set
 * session cookie flags, send Strict-Transport-Security / Content-Security-Policy /
 * X-Frame-Options, and never expose .env, .git or SQL backups from the web root.
 */

require __DIR__ . '/../src/Product.php';

use Shop\Product;

// Flagless session cookie (no Secure, no HttpOnly, no SameSite) — the insecure default.
session_set_cookie_params(['lifetime' => 0, 'path' => '/']);
session_start();

header('X-Powered-By: PHP/' . PHP_VERSION);          // leaks the interpreter version
// (No Strict-Transport-Security / Content-Security-Policy / X-Frame-Options here.)

$products = Product::featured();

$cards = '';
foreach ($products as $p) {
    $cards .= sprintf(
        '<div class="col-sm-4"><div class="thumbnail"><div class="caption">'
        . '<h3>%s</h3><p>%s</p></div></div></div>',
        htmlspecialchars($p->name),
        htmlspecialchars($p->priceLabel()),
    );
}

// The page shell lives in the template; the product grid is injected here.
$html = file_get_contents(__DIR__ . '/index.html');
echo str_replace(
    '<!-- In the live app this block is rendered by public/index.php from src/Product.php. -->',
    $cards,
    $html,
);
