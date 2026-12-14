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
        $I->dontSee('Back to list');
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

    /** @return void */
    public function testRoutedEndpointRejectsInvalidTokenAndAcceptsLegitimateRequest(FunctionalTester $I)
    {
        $fingerprint = AdminOperationPolicyRegistry::getFingerprint();
        $token = $I->getAdminToken('AdminEndpoint');
        try {
            $I->amLoggedInToBackOffice();

            $I->amOnPage('/admin-dev/index.php?controller=AdminEndpoint&ajax=1&action=CountryZones&token=invalid');
            $I->seeResponseCodeIs(403);
            $I->see('deny_token');

            $I->amOnPage('/admin-dev/index.php?controller=AdminEndpoint&ajax=1&action=CountryZones&token='.$token);
            $I->seeResponseCodeIs(200);
            $I->see('hasError');
            $I->withoutErrors();
        } finally {
            $this->removeEndpointTestEvents($fingerprint, ['ajax:countryzones']);
        }
    }

    /** @return void */
    public function testRoutedDownloadsRejectUnresolvedObjectsBeforeFileAccess(FunctionalTester $I)
    {
        $fingerprint = AdminOperationPolicyRegistry::getFingerprint();
        $token = $I->getAdminToken('AdminEndpoint');
        try {
            $I->amLoggedInToBackOffice();

            $I->amOnPage('/admin-dev/index.php?controller=AdminEndpoint&action=DownloadProductFile&id_product_download=2147483647&token='.$token);
            $I->seeResponseCodeIs(403);
            $I->see('deny_scope_unresolved');

            $I->amOnPage('/admin-dev/index.php?controller=AdminEndpoint&action=DownloadCartCustomization&id_cart=2147483647&id_customization=2147483647&customization_index=0&token='.$token);
            $I->seeResponseCodeIs(403);
            $I->see('deny_scope_unresolved');
        } finally {
            $this->removeEndpointTestEvents(
                $fingerprint,
                ['process:downloadproductfile', 'process:downloadcartcustomization']
            );
        }
    }

    /** @return void */
    public function testObserveModeReportsLegacyEndpointAndKeepsCompatibility(FunctionalTester $I)
    {
        $previousMode = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE);
        $previousFingerprint = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT);
        $fingerprint = AdminOperationPolicyRegistry::getFingerprint();

        try {
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_MODE, AdminRequestAuthorizer::MODE_AUDIT);
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT, $fingerprint);

            $I->amLoggedInToBackOffice();
            $I->amOnPage('/admin-dev/ajax.php?getZones=1');
            $I->seeResponseCodeIs(200);
            $I->see('hasError');

            $hits = (int)\Db::readOnly()->getValue(
                'SELECT `hit_count` FROM `'._DB_PREFIX_.'admin_authorization_event` '
                ."WHERE `policy_fingerprint` = '".pSQL($fingerprint)."' "
                ."AND `controller` = 'admin-dev/ajax.php' AND `operation` = 'legacy:zones'"
            );
            $I->assertGreaterThan(0, $hits);
        } finally {
            $this->removeLegacyTestEvents($fingerprint);
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_MODE,
                $previousMode ?: AdminRequestAuthorizer::MODE_AUDIT
            );
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_FINGERPRINT,
                $previousFingerprint ?: $fingerprint
            );
        }
    }

    /** @return void */
    public function testProtectedModeStopsLegacyEndpointBeforeItsSink(FunctionalTester $I)
    {
        $previousMode = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE);
        $previousFingerprint = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT);
        $fingerprint = AdminOperationPolicyRegistry::getFingerprint();

        try {
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_MODE, AdminRequestAuthorizer::MODE_CORE_STRICT);
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT, $fingerprint);

            $I->amLoggedInToBackOffice();
            $I->amOnPage('/admin-dev/ajax.php?getZones=1');
            $I->seeResponseCodeIs(410);
            $I->see('legacy_admin_endpoint_disabled');
        } finally {
            $this->removeLegacyTestEvents($fingerprint);
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_MODE,
                $previousMode ?: AdminRequestAuthorizer::MODE_AUDIT
            );
            \Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_FINGERPRINT,
                $previousFingerprint ?: $fingerprint
            );
        }
    }

    /** @return void */
    private function removeLegacyTestEvents(string $fingerprint)
    {
        \Db::getInstance()->delete(
            'admin_authorization_event',
            "`policy_fingerprint` = '".pSQL($fingerprint)."' "
            ."AND `reason` = 'legacy_direct_endpoint' AND `operation` = 'legacy:zones'"
        );
    }

    /** @return void */
    private function removeEndpointTestEvents(string $fingerprint, array $operations)
    {
        $operations = array_map(static function (string $operation): string {
            return "'".pSQL($operation)."'";
        }, $operations);
        \Db::getInstance()->delete(
            'admin_authorization_event',
            "`policy_fingerprint` = '".pSQL($fingerprint)."' "
            ."AND `controller` = 'AdminEndpointController' "
            .'AND `operation` IN ('.implode(', ', $operations).')'
        );
    }
}
