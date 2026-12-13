<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Tests\Unit;

use Codeception\Test\Unit;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;

class AdminAuthorizationFindingPolicyTest extends Unit
{
    /** @return void */
    public function testProfilePermissionRewriteRequiresEdit()
    {
        $policy = $this->findPolicy('AdminAccessController', 'handler:postprocess.edit');
        $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $policy['permissions']);
        $this->assertContains('submit:submitSaveController', $policy['triggers']);
    }

    /** @return void */
    public function testImportUploadAndExecutionHaveExplicitPolicies()
    {
        $this->assertPolicy('AdminImportController', 'ajax:uploadcsv', AdminOperationPolicy::PERMISSION_ADD);
        $this->assertPolicy('AdminImportController', 'ajax:import', AdminOperationPolicy::PERMISSION_ADD);
        $this->assertPolicy('AdminImportController', 'handler:postprocess.add', AdminOperationPolicy::PERMISSION_ADD);
        $this->assertPolicy('AdminImportController', 'handler:postprocess.delete', AdminOperationPolicy::PERMISSION_DELETE);
    }

    /** @return void */
    public function testMutatingAjaxHandlersNeverUseViewPermission()
    {
        foreach (AdminOperationPolicyRegistry::getDefinitions() as $controller => $definitions) {
            foreach ($definitions as $definition) {
                if (strpos($definition['handler'], 'ajaxProcess') === 0 && $definition['mutates']) {
                    $this->assertNotContains(
                        AdminOperationPolicy::PERMISSION_VIEW,
                        $definition['permissions'],
                        $controller.' '.$definition['handler'].' mutates under view permission'
                    );
                }
            }
        }
    }

    /** @return void */
    public function testHighRiskCustomPostProcessorsHaveMutationPolicies()
    {
        $controllers = [
            'AdminAttachmentsController',
            'AdminCustomerMergeController',
            'AdminSupplyOrdersController',
            'AdminStatusesController',
            'AdminStockConfigurationController',
            'AdminBeesBlogCategoryController',
            'AdminBlockCategoriesController',
        ];
        foreach ($controllers as $controller) {
            $policies = array_filter(
                AdminOperationPolicyRegistry::getDefinitions($controller),
                function ($definition) {
                    return $definition['handler'] === 'postProcess' && $definition['mutates'];
                }
            );
            $this->assertNotEmpty($policies, $controller.' lacks a mutating postProcess policy');
        }
    }

    /** @return void */
    public function testPdfPoliciesUseOrderAuthorityAndDocumentScope()
    {
        foreach (AdminOperationPolicyRegistry::getDefinitions('AdminPdfController') as $definition) {
            if (strpos($definition['handler'], 'processGenerate') === 0) {
                $this->assertSame('AdminOrdersController', $definition['resource']);
                $this->assertSame('related_document_shop', $definition['scope']);
                $this->assertSame([AdminOperationPolicy::PERMISSION_VIEW], $definition['permissions']);
            }
        }
    }

    /** @return void */
    public function testCartPreprocessorRequiresEditAndCartScope()
    {
        $policy = $this->findPolicy('AdminCartsController', 'handler:ajaxpreprocess');
        $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $policy['permissions']);
        $this->assertSame('cart_shop', $policy['scope']);
        $this->assertTrue($policy['tokenRequired']);
    }

    /** @return void */
    public function testPerformanceConnectivityActionsRequireEdit()
    {
        $policies = array_filter(
            AdminOperationPolicyRegistry::getDefinitions('AdminPerformanceController'),
            function ($definition) {
                return $definition['handler'] === 'postProcess' && $definition['mutates'];
            }
        );
        $this->assertNotEmpty($policies);
        foreach ($policies as $policy) {
            $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $policy['permissions']);
        }
    }

    /** @return void */
    public function testProductImagePoliciesIncludePermissionAndShopScope()
    {
        $this->assertPolicy('AdminProductsController', 'ajax:updateproductimageshopasso', AdminOperationPolicy::PERMISSION_EDIT, 'product_shop');
        $this->assertPolicy('AdminProductsController', 'ajax:deleteproductimage', AdminOperationPolicy::PERMISSION_DELETE, 'product_shop');
        $this->assertPolicy('AdminProductsController', 'ajax:addproductimage', AdminOperationPolicy::PERMISSION_ADD, 'product_shop');
    }

    /** @return void */
    public function testCoreUpdaterPoliciesRequireSuperAdmin()
    {
        foreach (AdminOperationPolicyRegistry::getDefinitions('AdminCoreUpdaterController') as $definition) {
            $this->assertSame([AdminOperationPolicy::PERMISSION_SUPER_ADMIN], $definition['permissions']);
            $this->assertTrue($definition['tokenRequired']);
        }
        $this->assertTrue(AdminOperationPolicyRegistry::isBundledController('AdminCoreUpdaterController'));
    }

    /** @return void */
    public function testAuthorizationDashboardUsesOnlyTheNewPolicyGate()
    {
        $definitions = AdminOperationPolicyRegistry::getDefinitions('AdminAuthorizationController');
        $this->assertNotEmpty($definitions);
        foreach ($definitions as $definition) {
            $this->assertSame([AdminOperationPolicy::PERMISSION_SUPER_ADMIN], $definition['permissions']);
        }

        $changeMode = $this->findPolicy('AdminAuthorizationController', 'handler:postprocess.changemode');
        $this->assertSame(['POST'], $changeMode['methods']);
        $this->assertTrue($changeMode['tokenRequired']);

        $source = file_get_contents(_PS_ROOT_DIR_.'/controllers/admin/AdminAuthorizationController.php');
        $executable = '';
        foreach (token_get_all($source) as $token) {
            if (is_array($token) && in_array($token[0], [T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $executable .= is_array($token) ? $token[1] : $token;
        }
        $this->assertStringNotContainsString('$this->tabAccess', $executable);
        $this->assertStringNotContainsString('parent::checkAccess(', $executable);
        $this->assertStringNotContainsString('parent::viewAccess(', $executable);
        $this->assertStringNotContainsString('parent::postProcess(', $executable);
        $this->assertStringContainsString('enforceAdminRequestAuthorization(', $executable);
    }

    /** @return void */
    public function testAuthorizationEventKeysUseObjectModelTableNesting()
    {
        require_once _PS_ROOT_DIR_.'/classes/AdminAuthorizationEvent.php';
        $keys = \AdminAuthorizationEventCore::$definition['keys'];

        $this->assertArrayHasKey('admin_authorization_event', $keys);
        $this->assertArrayHasKey('signature', $keys['admin_authorization_event']);
        $this->assertSame(
            \ObjectModel::UNIQUE_KEY,
            $keys['admin_authorization_event']['signature']['type']
        );
    }

    /** @return void */
    public function testCentralGateRunsBeforeMutableInitializationStages()
    {
        $source = file_get_contents(_PS_ROOT_DIR_.'/classes/controller/AdminController.php');
        $gate = strpos(
            $source,
            '$preDispatchDecision = $this->enforceConfiguredAdminRequestAuthorization();'
        );
        $ajaxPreprocess = strpos($source, "if (\$this->ajax && method_exists(\$this, 'ajaxPreprocess'))");
        $initProcess = strpos($source, '$this->initProcess();');

        $this->assertNotFalse($gate);
        $this->assertNotFalse($ajaxPreprocess);
        $this->assertNotFalse($initProcess);
        $this->assertLessThan($ajaxPreprocess, $gate);
        $this->assertLessThan($initProcess, $gate);
        $this->assertStringContainsString("['AdminLogin', 'AdminNotFound']", $source);
    }

    /** @return void */
    public function testHtmlBlockCrudPoliciesAreOperationSpecific()
    {
        $this->assertPolicy('AdminHTMLBlockController', 'process:add', AdminOperationPolicy::PERMISSION_ADD, 'current_shop');
        $this->assertPolicy('AdminHTMLBlockController', 'process:update', AdminOperationPolicy::PERMISSION_EDIT, 'current_shop');
        $this->assertPolicy('AdminHTMLBlockController', 'process:delete', AdminOperationPolicy::PERMISSION_DELETE, 'current_shop');
        $this->assertTrue(AdminOperationPolicyRegistry::isBundledController('AdminHTMLBlockController'));
    }

    /** @return void */
    public function testLegacyDirectEndpointsRemainExplicitlyDeferredToPackageFour()
    {
        $this->assertSame(
            [
                'admin-dev/ajax.php',
                'admin-dev/displayImage.php',
                'admin-dev/drawer.php',
                'admin-dev/get-file-admin.php',
                'admin-dev/grider.php',
                'admin-dev/pdf.php',
            ],
            AdminOperationPolicyRegistry::getDeferredDirectEndpoints()
        );
    }

    /** @return void */
    public function testRawProfileSubmitResolvesToEditPolicy()
    {
        $context = new AdminRequestContext(
            'AdminAccessController',
            'AdminAccess',
            'admin',
            null,
            AdminRequestContext::ORIGIN_CORE,
            'POST',
            false,
            1,
            2,
            [],
            ['submitSaveController' => 1],
            [
                'table' => 'access',
                'listId' => 'access',
                'identifier' => 'id_access',
                'objectId' => 0,
                'requiredDatabase' => false,
                'bulkActions' => [],
                'hasProcessAction' => false,
                'hasAjaxAction' => false,
                'hasDefaultAjaxAction' => false,
            ]
        );

        $resolution = (new AdminOperationResolver())->resolve(
            $context,
            AdminOperationPolicyRegistry::getPolicies('AdminAccessController')
        );

        $this->assertSame('handler:postprocess.edit', $resolution->getOperationKey());
        $this->assertSame([AdminOperationPolicy::PERMISSION_EDIT], $resolution->getPolicy()->getPermissions());
    }

    /**
     * @param string $controller
     * @param string $key
     * @param string $permission
     * @param string|null $scope
     * @return void
     */
    private function assertPolicy(string $controller, string $key, string $permission, ?string $scope = null): void
    {
        $policy = $this->findPolicy($controller, $key);
        $this->assertSame([$permission], $policy['permissions']);
        $this->assertTrue($policy['tokenRequired']);
        if ($scope !== null) {
            $this->assertSame($scope, $policy['scope']);
        }
    }

    /**
     * @param string $controller
     * @param string $key
     * @return array
     */
    private function findPolicy(string $controller, string $key): array
    {
        foreach (AdminOperationPolicyRegistry::getDefinitions($controller) as $definition) {
            if ($definition['key'] === $key) {
                return $definition;
            }
        }
        $this->fail('Missing policy '.$controller.' '.$key);
    }
}
