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
 * Central shop and shop-group authority check for declared operation scopes.
 */
class AdminScopeAuthorizer
{
    /** @var callable */
    private $resolver;
    private $moduleResolvers;

    /**
     * @param callable|null $resolver function(AdminRequestContext, string): AdminScopeResolution
     */
    public function __construct(?callable $resolver = null, array $moduleResolvers = [])
    {
        AdminScopeResolverRegistry::validateModuleResolvers($moduleResolvers);
        $this->moduleResolvers = $moduleResolvers;
        $this->resolver = $resolver ?: static function (AdminRequestContext $context, string $scope) {
            return (new AdminScopeResolver())->resolve($context, $scope);
        };
    }

    /**
     * All resolved targets must be within the employee's authority. This is
     * deliberate for operations that can affect shared objects or bulk sets.
     */
    public function authorize(AdminRequestContext $context, string $scope, Employee $employee): AdminScopeAuthorization
    {
        try {
            if (isset($this->moduleResolvers[$scope])) {
                $module = (string)$context->getModuleName();
                if ($module === '' || strpos($scope, strtolower($module).'.') !== 0
                    || $context->getControllerType() !== 'moduleadmin') {
                    return new AdminScopeAuthorization(false, false, 'scope_module_mismatch');
                }
                $resolution = $this->moduleResolvers[$scope]->resolve($context);
                if ($resolution->isResolved()) {
                    $resolution = (new AdminScopeResolver())->restrictToContext($context, $resolution);
                }
            } else {
                $resolution = call_user_func($this->resolver, $context, $scope);
            }
            if (!$resolution instanceof AdminScopeResolution || !$resolution->isResolved()) {
                $reason = $resolution instanceof AdminScopeResolution
                    ? $resolution->getReason()
                    : 'invalid_scope_resolution';
                return new AdminScopeAuthorization(false, false, $reason);
            }

            foreach ($resolution->getShopIds() as $shopId) {
                if (!$employee->hasAuthOnShop($shopId)) {
                    return new AdminScopeAuthorization(true, false, 'shop_not_authorized');
                }
            }
            foreach ($resolution->getShopGroupIds() as $shopGroupId) {
                if (!$employee->hasAuthOnShopGroup($shopGroupId)) {
                    return new AdminScopeAuthorization(true, false, 'shop_group_not_authorized');
                }
            }
            return new AdminScopeAuthorization(true, true);
        } catch (Throwable $e) {
            return new AdminScopeAuthorization(false, false, 'scope_resolution_failed');
        }
    }
}
