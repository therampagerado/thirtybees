<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Employee;
use Throwable;

/**
 * Fail-closed enforcement for controllers that opt into the new boundary.
 *
 * Unlike the compatibility assessor, this class never falls back to legacy
 * tabAccess decisions. Unknown, ambiguous, or incompletely scoped operations
 * are denied.
 */
class AdminRequestEnforcer
{
    /** @var AdminScopeAuthorizer */
    private $scopeAuthorizer;

    public function __construct(?AdminScopeAuthorizer $scopeAuthorizer = null)
    {
        $this->scopeAuthorizer = $scopeAuthorizer ?: new AdminScopeAuthorizer();
    }

    /**
     * @param AdminRequestContext $context
     * @param AdminOperationResolution $resolution
     * @param Employee|null $employee
     * @param mixed $presentedToken
     * @param string $expectedToken
     * @return AdminAuthorizationDecision
     */
    public function enforce(
        AdminRequestContext $context,
        AdminOperationResolution $resolution,
        ?Employee $employee,
        $presentedToken,
        string $expectedToken
    ): AdminAuthorizationDecision {
        $operationKey = $resolution->getOperationKey();

        if (!$employee || !(int)$employee->id || (int)$employee->id !== $context->getEmployeeId()) {
            return $this->deny(AdminAuthorizationDecision::DENY_NOT_AUTHENTICATED, $operationKey);
        }

        if ($resolution->isAmbiguous()) {
            return $this->deny(AdminAuthorizationDecision::DENY_AMBIGUOUS, $operationKey);
        }

        $policy = $resolution->getPolicy();
        if (!$resolution->isKnown() || !$policy) {
            return $this->deny(AdminAuthorizationDecision::DENY_UNKNOWN_OPERATION, $operationKey);
        }

        if (!in_array($context->getMethod(), $policy->getMethods(), true)) {
            return $this->deny(AdminAuthorizationDecision::DENY_METHOD, $operationKey);
        }

        if ($policy->isTokenRequired()) {
            if (!is_scalar($presentedToken)
                || (string)$presentedToken === ''
                || $expectedToken === ''
                || !hash_equals($expectedToken, (string)$presentedToken)
            ) {
                return $this->deny(AdminAuthorizationDecision::DENY_TOKEN, $operationKey);
            }
        }

        if ((AdminOperationPolicyRegistry::requiresSuperAdmin($context->getControllerClass())
            || AdminOperationPolicyRegistry::requiresSuperAdmin($policy->getResourceClass()))
            && !$employee->isSuperAdmin()
        ) {
            return $this->deny(AdminAuthorizationDecision::DENY_PERMISSION, $operationKey);
        }

        foreach ($policy->getPermissions() as $permission) {
            if (!$this->hasPermission($employee, $policy->getResourceClass(), $permission)) {
                return $this->deny(AdminAuthorizationDecision::DENY_PERMISSION, $operationKey);
            }
        }

        if ($policy->getScopeResolver() !== null) {
            $scope = $this->scopeAuthorizer->authorize($context, $policy->getScopeResolver(), $employee);
            if (!$scope->isResolved()) {
                return $this->deny(AdminAuthorizationDecision::DENY_SCOPE_UNRESOLVED, $operationKey);
            }
            if (!$scope->isAllowed()) {
                return $this->deny(AdminAuthorizationDecision::DENY_SCOPE, $operationKey);
            }
        }

        return new AdminAuthorizationDecision(
            true,
            true,
            AdminAuthorizationDecision::ALLOW,
            AdminRequestAuthorizer::MODE_STRICT,
            $operationKey
        );
    }

    /**
     * @param Employee $employee
     * @param string $resourceClass
     * @param string $permission
     * @return bool
     */
    private function hasPermission(Employee $employee, string $resourceClass, string $permission): bool
    {
        if ($permission === AdminOperationPolicy::PERMISSION_SUPER_ADMIN) {
            return $employee->isSuperAdmin();
        }
        if ($permission === AdminOperationPolicy::PERMISSION_SELF) {
            // Reserved for operations whose implementation can only read or
            // mutate the authenticated employee's own state.
            return (int)$employee->id > 0;
        }

        try {
            return $employee->hasAccess($resourceClass, $permission);
        } catch (Throwable $e) {
            return false;
        }
    }

    /**
     * @param string $reason
     * @param string $operationKey
     * @return AdminAuthorizationDecision
     */
    private function deny(string $reason, string $operationKey): AdminAuthorizationDecision
    {
        return new AdminAuthorizationDecision(
            false,
            true,
            $reason,
            AdminRequestAuthorizer::MODE_STRICT,
            $operationKey
        );
    }
}
