<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

/**
 * Read-only report of unresolved back-office authorization operations.
 *
 * Usage: php tools/admin-authorization-report.php --limit=1000
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$rootDir = dirname(__DIR__);
if (!defined('_PS_ADMIN_DIR_')) {
    $configuredAdminDir = getenv('TB_ADMIN_DIR');
    define(
        '_PS_ADMIN_DIR_',
        $configuredAdminDir !== false && $configuredAdminDir !== ''
            ? $configuredAdminDir
            : $rootDir.DIRECTORY_SEPARATOR.'admin-dev'
    );
}

require_once $rootDir.DIRECTORY_SEPARATOR.'config'.DIRECTORY_SEPARATOR.'config.inc.php';

$options = getopt('', ['limit::']);
$limit = isset($options['limit']) ? (int)$options['limit'] : 1000;
$audit = new Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationAudit();
$events = $audit->getUnresolvedOperations($limit);

echo json_encode(
    [
        'mode' => Thirtybees\Core\Security\AdminAuthorization\AdminRequestAuthorizer::getConfiguredMode(),
        'unresolvedCount' => count($events),
        'operations' => $events,
    ],
    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
).PHP_EOL;
