<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 * @license Open Software License (OSL 3.0)
 */
namespace Thirtybees\Core\Security\AdminAuthorization;

use AdminController;
use ReflectionMethod;

/** Invoked by Dispatcher, outside the overridable controller lifecycle. */
class AdminControllerDispatchGuard
{
    private $audit;

    public function __construct(?AdminAuthorizationAudit $audit = null)
    {
        $this->audit = $audit ?: new AdminAuthorizationAudit();
    }

    public function run(AdminController $controller, ?string $mode = null, ?callable $beforeRun = null): void
    {
        $declaringClass = (new ReflectionMethod($controller, 'run'))->getDeclaringClass()->getName();
        if ($declaringClass !== 'ControllerCore') {
            $mode = $mode ?? AdminRequestAuthorizer::getConfiguredMode();
            try {
                $context = $controller->getAdminDispatchAuthorizationContext();
                $this->audit->recordRunOverride($context, $declaringClass);
                $blocked = $this->mustBlock($context, $mode);
            } catch (\Throwable $e) {
                // Observation must preserve compatibility even if an override
                // cannot supply normal controller metadata. Protection cannot
                // assume that an unidentified lifecycle is safe.
                $blocked = $mode !== AdminRequestAuthorizer::MODE_AUDIT;
            }
            if ($blocked) {
                http_response_code(403);
                if (!headers_sent()) {
                    header('Cache-Control: no-store');
                    header('Content-Type: application/json; charset=utf-8');
                }
                echo json_encode(['success' => false, 'error' => AdminAuthorizationDecision::DENY_LIFECYCLE_OVERRIDE]);
                return;
            }
        }
        if (!$controller->authorizeAdminDispatch($mode)) {
            $controller->displayAdminAuthorizationDenial();
            return;
        }
        if ($beforeRun !== null) {
            $beforeRun();
        }
        $controller->run();
    }

    private function mustBlock(AdminRequestContext $context, string $mode): bool
    {
        if (in_array($context->getControllerName(), ['AdminLogin', 'AdminNotFound'], true)) {
            return false;
        }
        return $mode === AdminRequestAuthorizer::MODE_STRICT
            || ($mode === AdminRequestAuthorizer::MODE_CORE_STRICT
                && $context->getOrigin() !== AdminRequestContext::ORIGIN_THIRD_PARTY_MODULE);
    }
}
