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

    /**
     * @param callable|null $resolver function(AdminRequestContext, string): AdminScopeResolution
     */
    public function __construct(?callable $resolver = null)
    {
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
            $resolution = call_user_func($this->resolver, $context, $scope);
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
