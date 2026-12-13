<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Unit;

use Codeception\Test\Unit;
use Employee;
use RuntimeException;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationMode;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestAuthorizer;

class AdminAuthorizationModeTest extends Unit
{
    /** @return void */
    public function testDefaultIsObserveAuditMode()
    {
        $mode = $this->modeManager($store);
        $state = $mode->getState();

        $this->assertSame(AdminRequestAuthorizer::MODE_AUDIT, $state['requestedMode']);
        $this->assertSame(AdminRequestAuthorizer::MODE_AUDIT, $state['effectiveMode']);
        $this->assertSame('default', $state['source']);
    }

    /** @return void */
    public function testFingerprintChangeSuspendsDatabaseProtection()
    {
        $store = [
            AdminAuthorizationMode::CONFIG_MODE => AdminRequestAuthorizer::MODE_CORE_STRICT,
            AdminAuthorizationMode::CONFIG_FINGERPRINT => 'old-policy',
        ];
        $state = $this->modeManager($store)->getState();

        $this->assertSame(AdminRequestAuthorizer::MODE_CORE_STRICT, $state['requestedMode']);
        $this->assertSame(AdminRequestAuthorizer::MODE_AUDIT, $state['effectiveMode']);
        $this->assertTrue($state['suspended']);
    }

    /** @return void */
    public function testSuperadminCanIncreaseOneReadyStage()
    {
        $mode = $this->modeManager($store);
        $state = $mode->setRequestedMode(
            AdminRequestAuthorizer::MODE_CORE_STRICT,
            $this->employee(true),
            ['coreEnforcementReady' => true, 'fullEnforcementReady' => false]
        );

        $this->assertSame(AdminRequestAuthorizer::MODE_CORE_STRICT, $state['effectiveMode']);
        $this->assertSame(AdminOperationPolicyRegistry::getFingerprint(), $store[AdminAuthorizationMode::CONFIG_FINGERPRINT]);
    }

    /** @return void */
    public function testCannotSkipFromObserveToProtectEverything()
    {
        $mode = $this->modeManager($store);

        $this->expectException(RuntimeException::class);
        $mode->setRequestedMode(
            AdminRequestAuthorizer::MODE_STRICT,
            $this->employee(true),
            ['coreEnforcementReady' => true, 'fullEnforcementReady' => true]
        );
    }

    /** @return void */
    public function testReadinessAndSuperadminAreEnforcedInsideModeManager()
    {
        $mode = $this->modeManager($store);
        try {
            $mode->setRequestedMode(
                AdminRequestAuthorizer::MODE_CORE_STRICT,
                $this->employee(true),
                ['coreEnforcementReady' => false]
            );
            $this->fail('Readiness was not enforced');
        } catch (RuntimeException $e) {
            $this->assertStringContainsString('not ready', $e->getMessage());
        }

        $this->expectException(RuntimeException::class);
        $mode->setRequestedMode(
            AdminRequestAuthorizer::MODE_CORE_STRICT,
            $this->employee(false),
            ['coreEnforcementReady' => true]
        );
    }

    /** @return void */
    public function testConfigurationOverrideIsAuthoritativeAndLocked()
    {
        $store = [
            AdminAuthorizationMode::CONFIG_MODE => AdminRequestAuthorizer::MODE_AUDIT,
        ];
        $mode = $this->modeManager($store, AdminRequestAuthorizer::MODE_CORE_STRICT);
        $state = $mode->getState();

        $this->assertSame(AdminRequestAuthorizer::MODE_CORE_STRICT, $state['effectiveMode']);
        $this->assertTrue($state['locked']);

        $this->expectException(RuntimeException::class);
        $mode->setRequestedMode(
            AdminRequestAuthorizer::MODE_AUDIT,
            $this->employee(true),
            ['coreEnforcementReady' => true]
        );
    }

    private function modeManager(&$store, $override = null): AdminAuthorizationMode
    {
        if (!is_array($store ?? null)) {
            $store = [];
        }
        return new AdminAuthorizationMode(
            static function ($key) use (&$store) {
                return array_key_exists($key, $store) ? $store[$key] : false;
            },
            static function ($key, $value) use (&$store) {
                $store[$key] = $value;
                return true;
            },
            static function () use ($override) {
                return $override;
            }
        );
    }

    private function employee(bool $superadmin): Employee
    {
        return new class($superadmin) extends Employee {
            private $superadminResult;

            public function __construct($superadmin)
            {
                $this->id = 9;
                $this->id_profile = 2;
                $this->superadminResult = $superadmin;
            }

            public function isSuperAdmin()
            {
                return $this->superadminResult;
            }
        };
    }
}
