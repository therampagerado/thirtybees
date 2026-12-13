<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Compatibility boundary for legacy back-office PHP entry points.
 *
 * Observe mode records use of an old URL and lets the historical script run.
 * Protected modes stop the request before the script can reach its sink. This
 * class intentionally never redirects and never creates a CSRF token: callers
 * must migrate to the explicitly tokenized AdminEndpoint controller instead.
 */
class AdminLegacyEndpointGuard
{
    const REASON = 'legacy_direct_endpoint';

    /**
     * @param string $endpoint repository-relative endpoint name
     * @return void
     */
    public static function enter(string $endpoint): void
    {
        $mode = AdminRequestAuthorizer::getConfiguredMode();
        $context = class_exists('\\Context') ? \Context::getContext() : null;
        $employee = $context && isset($context->employee) ? $context->employee : null;

        (new AdminAuthorizationAudit())->recordLegacyEndpoint(
            $endpoint,
            static::detectOperation($endpoint),
            $mode,
            $employee && isset($employee->id) ? (int)$employee->id : 0,
            $employee && isset($employee->id_profile) ? (int)$employee->id_profile : 0,
            strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'))
        );

        if (static::allowsLegacyExecution($mode)) {
            return;
        }

        http_response_code(410);
        if (!headers_sent()) {
            header('Cache-Control: no-store');
            header('X-Content-Type-Options: nosniff');
        }
        if (static::wantsJson($endpoint)) {
            if (!headers_sent()) {
                header('Content-Type: application/json; charset=utf-8');
            }
            echo json_encode([
                'success' => false,
                'error' => 'legacy_admin_endpoint_disabled',
            ]);
        } else {
            if (!headers_sent()) {
                header('Content-Type: text/plain; charset=utf-8');
            }
            echo 'This legacy back-office endpoint is disabled. Use the routed admin controller.';
        }
        exit;
    }

    /** @return bool */
    public static function allowsLegacyExecution(string $mode): bool
    {
        return $mode === AdminRequestAuthorizer::MODE_AUDIT;
    }

    /** @return string */
    public static function detectOperation(string $endpoint): string
    {
        $endpoint = static::sanitizeEndpoint($endpoint);
        if ($endpoint === 'admin-dev/ajax.php') {
            $signals = [
                'ajaxProductFilter' => 'referrer-product',
                'ajaxFillProducts' => 'referrer-products',
                'getAvailableFields' => 'import-fields',
                'ajaxProductPackItems' => 'product-pack-items',
                'getChildrenCategories' => 'category-children',
                'getNotifications' => 'notifications',
                'markNotificationsRead' => 'mark-notifications-read',
                'searchCategory' => 'category-search',
                'getParentCategoriesId' => 'category-parents',
                'getZones' => 'zones',
                'getEmailHTML' => 'email-html',
            ];
            foreach ($signals as $parameter => $operation) {
                if (isset($_GET[$parameter]) || isset($_POST[$parameter])) {
                    return 'legacy:'.$operation;
                }
            }
            return 'legacy:unknown-ajax';
        }

        $operations = [
            'admin-dev/displayImage.php' => 'legacy:customization-file',
            'admin-dev/drawer.php' => 'legacy:stats-graph',
            'admin-dev/get-file-admin.php' => 'legacy:product-download',
            'admin-dev/grider.php' => 'legacy:stats-grid',
            'admin-dev/pdf.php' => 'legacy:pdf',
        ];
        return $operations[$endpoint] ?? 'legacy:unknown';
    }

    /** @return bool */
    private static function wantsJson(string $endpoint): bool
    {
        return static::sanitizeEndpoint($endpoint) === 'admin-dev/ajax.php'
            || isset($_GET['ajax'])
            || isset($_POST['ajax']);
    }

    /** @return string */
    private static function sanitizeEndpoint(string $endpoint): string
    {
        return substr((string)preg_replace('/[^A-Za-z0-9_.\/-]/', '', $endpoint), 0, 160);
    }
}
