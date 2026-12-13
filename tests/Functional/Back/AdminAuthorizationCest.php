<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Functional\Back;

use Tests\Support\FunctionalTester;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationMode;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestAuthorizer;

class AdminAuthorizationCest
{
    /** @return void */
    public function testSuperadminCanReviewNativeAuthorizationDashboard(FunctionalTester $I)
    {
        $token = $I->getAdminToken('AdminAuthorization');
        $I->amLoggedInToBackOffice();
        $I->amOnPage('/admin-dev/index.php?controller=AdminAuthorization&token='.$token);

        $I->seeResponseCodeIs(200);
        $I->see('Authorization rollout');
        $I->see('Protection mode');
        $I->see('Readiness');
        $I->see('New authorization findings');
        $I->withoutErrors();
    }

    /** @return void */
    public function testSuperadminCanAdvanceOneReadyStageFromDashboard(FunctionalTester $I)
    {
        $previousMode = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE);
        $previousFingerprint = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT);

        try {
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_MODE,
                AdminRequestAuthorizer::MODE_AUDIT
            );
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_FINGERPRINT,
                AdminOperationPolicyRegistry::getFingerprint()
            );

            $token = $I->getAdminToken('AdminAuthorization');
            $I->amLoggedInToBackOffice();
            $I->amOnPage('/admin-dev/index.php?controller=AdminAuthorization&token='.$token);
            $I->submitForm(
                'form.form-horizontal',
                [
                    'authorizationMode' => AdminRequestAuthorizer::MODE_CORE_STRICT,
                    'confirmAuthorizationMode' => '1',
                ],
                'submitAdminAuthorizationMode'
            );

            $I->seeResponseCodeIs(200);
            $I->see(AdminRequestAuthorizer::MODE_CORE_STRICT);
            $I->withoutErrors();
        } finally {
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_MODE,
                $previousMode ?: AdminRequestAuthorizer::MODE_AUDIT
            );
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_FINGERPRINT,
                $previousFingerprint ?: AdminOperationPolicyRegistry::getFingerprint()
            );
        }
    }

    /** @return void */
    public function testLoginRemainsReachableInCoreProtectionMode(FunctionalTester $I)
    {
        $previousMode = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE);
        $previousFingerprint = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT);

        try {
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_MODE,
                AdminRequestAuthorizer::MODE_CORE_STRICT
            );
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_FINGERPRINT,
                AdminOperationPolicyRegistry::getFingerprint()
            );

            $I->amOnPage('/admin-dev/index.php?controller=AdminLogin');
            $I->seeResponseCodeIs(200);
            $I->seeElement('#login_form');
            $I->withoutErrors();
        } finally {
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_MODE,
                $previousMode ?: AdminRequestAuthorizer::MODE_AUDIT
            );
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_FINGERPRINT,
                $previousFingerprint ?: AdminOperationPolicyRegistry::getFingerprint()
            );
        }
    }
}
