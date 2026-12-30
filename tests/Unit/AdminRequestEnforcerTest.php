<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Unit;

use PHPUnit\Framework\TestCase as Unit;
use Employee;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationDecision;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolution;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestEnforcer;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeAuthorizer;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolution;

class AdminRequestEnforcerTest extends Unit
{
    /** @return void */
    public function testSuperadminPolicyRejectsOrdinaryProfile()
    {
        $decision = (new AdminRequestEnforcer())->enforce(
            $this->context('GET'),
            $this->resolution([AdminOperationPolicy::PERMISSION_SUPER_ADMIN], false),
            $this->employee(false),
            '',
            'expected'
        );

        $this->assertFalse($decision->isAllowed());
        $this->assertSame(AdminAuthorizationDecision::DENY_PERMISSION, $decision->getReason());
    }

    /** @return void */
    public function testSuperadminWithValidTokenPassesDeclaredMutation()
    {
        $decision = (new AdminRequestEnforcer())->enforce(
            $this->context('POST'),
            $this->resolution([AdminOperationPolicy::PERMISSION_SUPER_ADMIN], true),
            $this->employee(true),
            'expected',
            'expected'
        );

        $this->assertTrue($decision->isAllowed());
        $this->assertSame(AdminAuthorizationDecision::ALLOW, $decision->getReason());
    }

    /** @return void */
    public function testWrongTokenIsRejectedBeforePermission()
    {
        $decision = (new AdminRequestEnforcer())->enforce(
            $this->context('POST'),
            $this->resolution([AdminOperationPolicy::PERMISSION_EDIT], true),
            $this->employee(false, true),
            'attacker-token',
            'expected'
        );

        $this->assertFalse($decision->isAllowed());
        $this->assertSame(AdminAuthorizationDecision::DENY_TOKEN, $decision->getReason());
    }

    /** @return void */
    public function testSelfPermissionAllowsOnlyAuthenticatedEmployeesOwnStateOperation()
    {
        $decision = (new AdminRequestEnforcer())->enforce(
            $this->context('POST'),
            $this->resolution([AdminOperationPolicy::PERMISSION_SELF], true),
            $this->employee(false, false),
            'expected',
            'expected'
        );

        $this->assertTrue($decision->isAllowed());
        $this->assertSame(AdminAuthorizationDecision::ALLOW, $decision->getReason());

        $unauthenticated = (new AdminRequestEnforcer())->enforce(
            $this->context('POST'),
            $this->resolution([AdminOperationPolicy::PERMISSION_SELF], true),
            null,
            'expected',
            'expected'
        );

        $this->assertFalse($unauthenticated->isAllowed());
        $this->assertSame(AdminAuthorizationDecision::DENY_NOT_AUTHENTICATED, $unauthenticated->getReason());
    }

    /** @return void */
    public function testUnknownAndAmbiguousOperationsFailClosed()
    {
        $unknown = new AdminOperationResolution(
            'process:custom',
            'custom',
            AdminOperationResolution::SOURCE_UNKNOWN,
            null
        );
        $ambiguous = new AdminOperationResolution(
            'view:list',
            'list',
            AdminOperationResolution::SOURCE_EXPLICIT,
            $this->policy([AdminOperationPolicy::PERMISSION_VIEW], false),
            true
        );
        $enforcer = new AdminRequestEnforcer();

        $this->assertSame(
            AdminAuthorizationDecision::DENY_UNKNOWN_OPERATION,
            $enforcer->enforce($this->context('GET'), $unknown, $this->employee(false), '', '')->getReason()
        );
        $this->assertSame(
            AdminAuthorizationDecision::DENY_AMBIGUOUS,
            $enforcer->enforce($this->context('GET'), $ambiguous, $this->employee(false), '', '')->getReason()
        );
    }

    /** @return void */
    public function testUnresolvedAndUnauthorizedScopesAreDistinct()
    {
        $policy = new AdminOperationPolicy(
            'process:save',
            [AdminOperationPolicy::PERMISSION_EDIT],
            'AdminProductsController',
            true,
            ['POST'],
            true,
            'product_shop'
        );
        $resolution = new AdminOperationResolution(
            'process:save',
            'save',
            AdminOperationResolution::SOURCE_EXPLICIT,
            $policy
        );

        $unresolvedAuthorizer = new AdminScopeAuthorizer(static function () {
            return AdminScopeResolution::unresolved('missing_product');
        });
        $unauthorizedAuthorizer = new AdminScopeAuthorizer(static function () {
            return AdminScopeResolution::shops([2]);
        });

        $unresolved = (new AdminRequestEnforcer($unresolvedAuthorizer))->enforce(
            $this->context('POST'),
            $resolution,
            $this->employee(false, true, true),
            'expected',
            'expected'
        );
        $unauthorized = (new AdminRequestEnforcer($unauthorizedAuthorizer))->enforce(
            $this->context('POST'),
            $resolution,
            $this->employee(false, true, false),
            'expected',
            'expected'
        );

        $this->assertSame(AdminAuthorizationDecision::DENY_SCOPE_UNRESOLVED, $unresolved->getReason());
        $this->assertSame(AdminAuthorizationDecision::DENY_SCOPE, $unauthorized->getReason());
    }

    /** @return void */
    public function testAuthorizedShopScopePasses()
    {
        $scopeAuthorizer = new AdminScopeAuthorizer(static function () {
            return AdminScopeResolution::shops([2, 3]);
        });
        $policy = new AdminOperationPolicy(
            'process:save',
            [AdminOperationPolicy::PERMISSION_EDIT],
            'AdminProductsController',
            true,
            ['POST'],
            true,
            'product_shop'
        );
        $decision = (new AdminRequestEnforcer($scopeAuthorizer))->enforce(
            $this->context('POST'),
            new AdminOperationResolution('process:save', 'save', AdminOperationResolution::SOURCE_EXPLICIT, $policy),
            $this->employee(false, true, true),
            'expected',
            'expected'
        );

        $this->assertTrue($decision->isAllowed());
    }

    private function context(string $method): AdminRequestContext
    {
        return new AdminRequestContext(
            'AdminProductsController',
            'AdminProducts',
            'admin',
            null,
            AdminRequestContext::ORIGIN_CORE,
            $method,
            false,
            7,
            2,
            [],
            [],
            []
        );
    }

    private function resolution(array $permissions, bool $tokenRequired): AdminOperationResolution
    {
        $policy = $this->policy($permissions, $tokenRequired);
        return new AdminOperationResolution(
            $policy->getKey(),
            'mode',
            AdminOperationResolution::SOURCE_EXPLICIT,
            $policy
        );
    }

    private function policy(array $permissions, bool $tokenRequired): AdminOperationPolicy
    {
        return new AdminOperationPolicy(
            $tokenRequired ? 'handler:mode' : 'view:list',
            $permissions,
            'AdminProductsController',
            $tokenRequired,
            [$tokenRequired ? 'POST' : 'GET'],
            $tokenRequired
        );
    }

    private function employee(bool $superadmin, bool $permission = false, bool $shopAuthority = false): Employee
    {
        return new class($superadmin, $permission, $shopAuthority) extends Employee {
            private $superadminResult;
            private $permissionResult;
            private $shopAuthorityResult;

            public function __construct($superadmin, $permission, $shopAuthority)
            {
                $this->id = 7;
                $this->id_profile = 2;
                $this->superadminResult = $superadmin;
                $this->permissionResult = $permission;
                $this->shopAuthorityResult = $shopAuthority;
            }

            public function isSuperAdmin()
            {
                return $this->superadminResult;
            }

            public function hasAccess($tab, $permission)
            {
                return $this->permissionResult;
            }

            public function hasAuthOnShop($idShop)
            {
                return $this->shopAuthorityResult;
            }

            public function hasAuthOnShopGroup($idShopGroup)
            {
                return $this->shopAuthorityResult;
            }
        };
    }
}
