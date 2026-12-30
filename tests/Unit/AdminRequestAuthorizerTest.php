<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Unit;

use PHPUnit\Framework\TestCase as Unit;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationAudit;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationDecision;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolution;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestAuthorizer;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;

class AdminRequestAuthorizerTest extends Unit
{
    /**
     * @return void
     */
    public function testAuditModeRecordsUnknownOperationWithoutEnforcement()
    {
        $context = $this->createContext(AdminRequestContext::ORIGIN_CORE);
        $resolution = $this->createUnknownResolution();

        $decision = (new AdminRequestAuthorizer(AdminRequestAuthorizer::MODE_AUDIT))
            ->assess($context, $resolution);

        $this->assertFalse($decision->isAllowed());
        $this->assertFalse($decision->isEnforced());
        $this->assertTrue($decision->usesLegacyFallback());
        $this->assertSame(AdminAuthorizationDecision::DENY_UNKNOWN_OPERATION, $decision->getReason());
    }

    /**
     * @return void
     */
    public function testCoreStrictWouldDenyUnknownCoreOperation()
    {
        $decision = (new AdminRequestAuthorizer(AdminRequestAuthorizer::MODE_CORE_STRICT))
            ->assess($this->createContext(AdminRequestContext::ORIGIN_CORE), $this->createUnknownResolution());

        $this->assertTrue($decision->isEnforced());
        $this->assertFalse($decision->usesLegacyFallback());
    }

    /**
     * @return void
     */
    public function testCoreStrictKeepsThirdPartyFallback()
    {
        $decision = (new AdminRequestAuthorizer(AdminRequestAuthorizer::MODE_CORE_STRICT))
            ->assess(
                $this->createContext(AdminRequestContext::ORIGIN_THIRD_PARTY_MODULE),
                $this->createUnknownResolution()
            );

        $this->assertFalse($decision->isEnforced());
        $this->assertTrue($decision->usesLegacyFallback());
    }

    /**
     * @return void
     */
    public function testStrictWouldDenyUnknownThirdPartyOperation()
    {
        $decision = (new AdminRequestAuthorizer(AdminRequestAuthorizer::MODE_STRICT))
            ->assess(
                $this->createContext(AdminRequestContext::ORIGIN_THIRD_PARTY_MODULE),
                $this->createUnknownResolution()
            );

        $this->assertTrue($decision->isEnforced());
    }

    /**
     * @return void
     */
    public function testKnownPolicyIsAllowedInAssessment()
    {
        $policy = new AdminOperationPolicy(
            'process:save',
            [AdminOperationPolicy::PERMISSION_EDIT],
            'AdminProductsController',
            true,
            ['POST'],
            true
        );
        $resolution = new AdminOperationResolution(
            'process:save',
            'save',
            AdminOperationResolution::SOURCE_STANDARD,
            $policy
        );

        $decision = (new AdminRequestAuthorizer(AdminRequestAuthorizer::MODE_STRICT))
            ->assess($this->createContext(AdminRequestContext::ORIGIN_CORE), $resolution);

        $this->assertTrue($decision->isAllowed());
        $this->assertSame(AdminAuthorizationDecision::ALLOW, $decision->getReason());
    }

    /**
     * @return void
     */
    public function testMethodMismatchIsVisibleToAudit()
    {
        $policy = new AdminOperationPolicy(
            'ajax:save',
            [AdminOperationPolicy::PERMISSION_EDIT],
            'AdminProductsController',
            true,
            ['POST'],
            true
        );
        $resolution = new AdminOperationResolution(
            'ajax:save',
            'save',
            AdminOperationResolution::SOURCE_EXPLICIT,
            $policy
        );

        $decision = (new AdminRequestAuthorizer(AdminRequestAuthorizer::MODE_AUDIT))
            ->assess($this->createContext(AdminRequestContext::ORIGIN_CORE, 'GET'), $resolution);

        $this->assertFalse($decision->isAllowed());
        $this->assertFalse($decision->isEnforced());
        $this->assertSame(AdminAuthorizationDecision::DENY_METHOD, $decision->getReason());
    }

    /**
     * @return void
     */
    public function testAuditEventDoesNotContainRawRequestSecrets()
    {
        $context = new AdminRequestContext(
            'AdminImportController<script>',
            'AdminImport',
            'admin',
            null,
            AdminRequestContext::ORIGIN_CORE,
            'POST',
            true,
            7,
            3,
            ['token' => 'secret-token', 'action' => 'import_file'],
            ['password' => 'secret-password', 'filename' => 'customers.csv'],
            []
        );
        $resolution = new AdminOperationResolution(
            'ajax:importFile',
            'importFile',
            AdminOperationResolution::SOURCE_UNKNOWN,
            null
        );
        $decision = (new AdminRequestAuthorizer(AdminRequestAuthorizer::MODE_AUDIT))
            ->assess($context, $resolution);

        $event = (new AdminAuthorizationAudit())->createDecisionEvent($context, $resolution, $decision);
        $encoded = json_encode($event);

        $this->assertStringNotContainsString('secret-token', $encoded);
        $this->assertStringNotContainsString('secret-password', $encoded);
        $this->assertStringNotContainsString('customers.csv', $encoded);
        $this->assertSame('AdminImportControllerscript', $event['controller']);
    }

    /**
     * @param string $origin
     * @param string $method
     * @return AdminRequestContext
     */
    private function createContext(string $origin, string $method = 'POST'): AdminRequestContext
    {
        return new AdminRequestContext(
            'AdminProductsController',
            'AdminProducts',
            $origin === AdminRequestContext::ORIGIN_CORE ? 'admin' : 'moduleadmin',
            $origin === AdminRequestContext::ORIGIN_CORE ? null : 'examplemodule',
            $origin,
            $method,
            false,
            1,
            2,
            [],
            [],
            []
        );
    }

    /**
     * @return AdminOperationResolution
     */
    private function createUnknownResolution(): AdminOperationResolution
    {
        return new AdminOperationResolution(
            'process:customAction',
            'customAction',
            AdminOperationResolution::SOURCE_UNKNOWN,
            null
        );
    }
}
