<?php
namespace Tests\Authorization;

use PHPUnit\Framework\TestCase;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationAudit;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationEventRepository;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationReadiness;
use Thirtybees\Core\Security\AdminAuthorization\AdminControllerDispatchGuard;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry as Registry;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestEnforcer;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeAuthorizer;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolution;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolver;

class AdminAuthorizationRegressionTest extends TestCase
{
    public function testRealProductRegistryPreservesCrudAndImageScopes(): void
    {
        foreach (['save', 'delete', 'status', 'duplicate', 'bulkdelete'] as $action) {
            $context = $this->context('AdminProducts', 'product', ['action' => $action, 'id_product' => 17]);
            $resolution = $this->resolve($context);
            $this->assertTrue($resolution->isKnown(), $action);
            $this->assertSame('product_shop', $resolution->getPolicy()->getScopeResolver(), $action);
        }
        $image = $this->resolve($this->context('AdminProducts', 'product', ['action' => 'UpdateProductImageShopAsso'], [], true));
        $this->assertSame('product_image_shop', $image->getPolicy()->getScopeResolver());
    }

    public function testMixedShopBulkTargetsAreRejectedInsteadOfIntersected(): void
    {
        $method = new \ReflectionMethod(AdminScopeResolver::class, 'narrowShopsToContext');
        $context = $this->context('AdminOrders', 'order', [], [], false, ['contextType' => \Shop::CONTEXT_SHOP, 'contextShopId' => 1]);
        foreach ([[1, 2], [2, 1], [2]] as $shops) {
            $scope = $method->invoke(new AdminScopeResolver(), $context, $shops);
            $this->assertFalse($scope->isResolved());
        }
        $scope = $method->invoke(new AdminScopeResolver(), $context, [1, 1]);
        $this->assertTrue($scope->isResolved());
        $this->assertSame([1], $scope->getShopIds());
    }

    public function testNativeOrderFormsResolveAsTheirSubmittedMutation(): void
    {
        foreach (['submitState' => 'edit', 'submitMessage' => 'edit', 'submitAddPayment' => 'add'] as $submit => $permission) {
            $context = $this->context('AdminOrders', 'order', ['vieworder' => '', 'id_order' => 17], [$submit => 1]);
            $resolution = $this->resolve($context);
            $this->assertFalse($resolution->isAmbiguous(), $submit);
            $this->assertTrue($resolution->getPolicy()->mutates(), $submit);
            $this->assertSame([$permission], $resolution->getPolicy()->getPermissions());
            $scope = new AdminScopeAuthorizer(static function () { return AdminScopeResolution::shops([1]); });
            $decision = (new AdminRequestEnforcer($scope))->enforce($context, $resolution, new AuthorizationEmployee(true), 'token', 'token');
            $this->assertTrue($decision->isAllowed(), $decision->getReason());
        }
    }

    public function testCustomSubmissionsAreNotHiddenByFormContextOrOtherOperations(): void
    {
        $features = $this->resolve($this->context('AdminProducts', 'product', ['updateproduct' => '', 'id_product' => 17], ['submitFeatures' => 1]));
        $this->assertTrue($features->getPolicy()->mutates());
        $this->assertFalse($features->isAmbiguous());
        $conflict = $this->resolve($this->context('AdminOrders', 'order', ['vieworder' => ''], ['submitState' => 1, 'submitAddPayment' => 1]));
        $this->assertTrue($conflict->isAmbiguous());
        $conflict = $this->resolve($this->context('AdminOrders', 'order', ['deleteorder' => ''], ['submitState' => 1]));
        $this->assertTrue($conflict->isAmbiguous());
    }

    public function testUnknownAjaxForwardedAjaxAndCrudLookingCustomActionsFailClosed(): void
    {
        foreach ([
            $this->context('AdminProducts', 'product', ['action' => 'unknown'], [], true),
            $this->context('AdminModules', 'module', ['action' => 'custom', 'configure' => 'example'], [], true, ['hasAjaxAction' => false, 'hasModuleAjaxAction' => true]),
            $this->context('ExampleModule', 'object', ['action' => 'updateEverything']),
        ] as $context) {
            $resolution = $this->resolve($context);
            $this->assertFalse($resolution->isKnown());
            $decision = (new AdminRequestEnforcer())->enforce($context, $resolution, new AuthorizationEmployee(true), 'token', 'token');
            $this->assertSame('deny_unknown_operation', $decision->getReason());
        }
    }

    public function testDisplayMutationNeedsWritePermissionAndToken(): void
    {
        $context = $this->context('AdminPerformance', 'configuration', ['action' => 'UpdateDynamicHooks'], [], true, [
            'hasAjaxAction' => false, 'hasDisplayAjaxAction' => true,
        ]);
        $resolution = $this->resolve($context);
        $this->assertSame('displayajax:updatedynamichooks', $resolution->getOperationKey());
        $enforcer = new AdminRequestEnforcer();
        $this->assertSame('deny_permission', $enforcer->enforce($context, $resolution, new AuthorizationEmployee(false), 'token', 'token')->getReason());
        $this->assertSame('deny_token', $enforcer->enforce($context, $resolution, new AuthorizationEmployee(true), '', 'token')->getReason());
        $this->assertTrue($enforcer->enforce($context, $resolution, new AuthorizationEmployee(true), 'token', 'token')->isAllowed());
    }

    public function testUndeclaredPostProcessorsCannotHideBehindListOrFilterRequests(): void
    {
        foreach ([['submitSynchronize' => ''], ['synchronize' => 1], ['submitFilterobject' => 1, 'synchronize' => 1]] as $body) {
            $resolution = $this->resolve($this->context('ExampleModule', 'object', ['viewobject' => ''], $body));
            $this->assertFalse($resolution->isKnown());
        }
        $filter = $this->resolve($this->context('ExampleModule', 'object', [], ['submitFilterobject' => 1,
            'objectFilter_id_object' => 17, 'page' => 1, 'selected_pagination' => 20, 'select_submitBulk' => '',
            'local_objectFilter_date_add' => ['', ''], 'sql' => '', 'name' => '']));
        $this->assertSame('view:list', $filter->getOperationKey());
        $preview = $this->resolve($this->context('AdminImport', '', [], ['submitImportFile' => 1, 'filename' => 'fixture.csv']));
        $this->assertSame('view:importpreview', $preview->getOperationKey());
        $invalid = $this->resolve($this->context('ExampleModule', 'object', [], ['action' => ['update']]));
        $this->assertFalse($invalid->isKnown());
        $mixed = $this->resolve($this->context('AdminProducts', 'product', [], ['submitAddproduct' => 1, 'submitUndeclared' => 1]));
        $this->assertTrue($mixed->isAmbiguous());
        $imageButton = $this->resolve($this->context('AdminProducts', 'product', [], ['submitAddproduct_x' => 1]));
        $this->assertTrue($imageButton->isKnown());
        $this->assertFalse($imageButton->isAmbiguous());
    }

    public function testEmptyLegacySubmitFlagsStillSelectTheirMutation(): void
    {
        foreach (['delete_empty_carts', 'deleteoldcarts'] as $flag) {
            $resolution = $this->resolve($this->context('AdminCarts', 'cart', ['viewcart' => '', $flag => '']));
            $this->assertSame(['delete'], $resolution->getPolicy()->getPermissions());
            $this->assertTrue($resolution->getPolicy()->mutates());
        }
    }

    public function testDeclaredCustomTriggersAndForwardedActionsResolve(): void
    {
        $context = $this->context('ExampleModule', 'object', ['action' => 'sync']);
        $policy = new AdminOperationPolicy('custom:synchronize', ['edit'], 'ExampleModuleController', true, ['POST'], true,
            null, [], ['action:sync']);
        $resolution = (new AdminOperationResolver())->resolve($context, [$policy]);
        $this->assertSame($policy, $resolution->getPolicy());
        $other = new AdminOperationPolicy('custom:other', ['edit'], 'ExampleModuleController', true, ['POST'], true,
            null, [], ['action:sync']);
        $this->assertTrue((new AdminOperationResolver())->resolve($context, [$policy, $other])->isAmbiguous());

        $context = $this->context('AdminModules', 'module', ['action' => 'sync'], [], true,
            ['hasAjaxAction' => false, 'hasModuleAjaxAction' => true]);
        $resolution = (new AdminOperationResolver())->resolve($context, []);
        $this->assertSame('moduleajax:sync', $resolution->getOperationKey());
        $policy = new AdminOperationPolicy('moduleajax:sync', ['edit'], 'AdminModulesController', true, ['POST'], true);
        $this->assertSame($policy, (new AdminOperationResolver())->resolve($context, [$policy])->getPolicy());
    }

    public function testProductPreviewUsesAddPermissionForANewProduct(): void
    {
        $resolution = $this->resolve($this->context('AdminProducts', 'product', ['addproduct' => ''],
            ['submitAddProductAndPreview' => 1], false, ['objectId' => 0]));
        $this->assertSame('process:save', $resolution->getOperationKey());
        $this->assertSame(['add'], $resolution->getPolicy()->getPermissions());
        $this->assertFalse($resolution->isAmbiguous());
    }

    public function testBothAjaxDispatchStagesMustBeCovered(): void
    {
        $context = $this->context('AdminModules', 'module', ['action' => 'RefreshModuleList'], [], true, ['hasDisplayAjaxAction' => true]);
        $resolution = $this->resolve($context);
        $this->assertTrue($resolution->isKnown());
        $this->assertFalse($resolution->isAmbiguous());
        $onlyOnePolicy = array_filter(Registry::getPolicies('AdminModulesController'), static function ($policy) {
            return $policy->getKey() !== 'displayajax:refreshmodulelist';
        });
        $resolution = (new AdminOperationResolver())->resolve($context, $onlyOnePolicy);
        $this->assertTrue($resolution->isAmbiguous());
    }

    public function testOverriddenDefaultDisplayHandlerRequiresItsOwnPolicy(): void
    {
        $context = $this->context('ExampleModule', 'object', [], [], true,
            ['hasAjaxAction' => false, 'hasDefaultDisplayAjaxAction' => true]);
        $resolution = $this->resolve($context);
        $this->assertFalse($resolution->isKnown());
        $this->assertSame('displayajax:default', $resolution->getOperationKey());
        $policy = new AdminOperationPolicy('displayajax:default', ['edit'], 'ExampleModuleController', true, ['POST'], true);
        $this->assertSame($policy, (new AdminOperationResolver())->resolve($context, [$policy])->getPolicy());
    }

    public function testBrokenOverrideMetadataPreservesObserveAndFailsClosedUnderProtection(): void
    {
        foreach (['audit', 'core_strict', 'strict'] as $mode) {
            $controller = new UnreadableRunOverrideController($this->context('ExampleModule', 'object'));
            ob_start();
            try { (new AdminControllerDispatchGuard(new RecordingAuthorizationAudit()))->run($controller, $mode); }
            finally { ob_end_clean(); }
            $this->assertSame($mode === 'audit' ? 1 : 0, $controller->sideEffects);
        }
        http_response_code(200);
    }

    public function testEmployeePreferencesDoNotNeedEmployeeAdministrationRights(): void
    {
        foreach (['ToggleMenu', 'FormLanguage', 'DisableCampaign'] as $action) {
            $context = $this->context('AdminEmployees', 'employee', [], ['action' => $action], true);
            $resolution = $this->resolve($context);
            $this->assertSame(['self'], $resolution->getPolicy()->getPermissions());
            $decision = (new AdminRequestEnforcer())->enforce($context, $resolution, new AuthorizationEmployee(false), 'token', 'token');
            $this->assertTrue($decision->isAllowed());
            $get = $this->context('AdminEmployees', 'employee', ['action' => $action], [], true);
            $this->assertSame('deny_method', (new AdminRequestEnforcer())->enforce($get, $this->resolve($get), new AuthorizationEmployee(false), 'token', 'token')->getReason());
        }
    }

    public function testInvalidLocalMutationPoliciesAreRejectedAtDeclaration(): void
    {
        foreach ([[['view'], true], [['edit'], false], [['view'], false]] as [$permissions, $token]) {
            try {
                new AdminOperationPolicy('process:unsafe', $permissions, 'ExampleController', true, ['GET'], $token);
                $this->fail('Unsafe local mutation declaration was accepted');
            } catch (\InvalidArgumentException $expected) {
                $this->assertStringContainsString('Mutating admin policies', $expected->getMessage());
            }
        }
    }

    public function testFrameworkPoliciesCannotBypassSuperadminControllerBoundary(): void
    {
        foreach (['AdminAccess', 'AdminAuthorization', 'AdminCoreUpdater'] as $name) {
            $context = $this->context($name, 'object');
            $decision = (new AdminRequestEnforcer())->enforce($context, $this->resolve($context), new AuthorizationEmployee(true), 'token', 'token');
            $this->assertSame('deny_permission', $decision->getReason());
        }
        $context = $this->context('AdminAuthorization', 'admin_authorization_event', [], ['submitResetadmin_authorization_event' => 1]);
        $decision = (new AdminRequestEnforcer())->enforce($context, $this->resolve($context), new AuthorizationEmployee(true), 'token', 'token');
        $this->assertSame('deny_permission', $decision->getReason());
    }

    public function testDispatcherBlocksAndRecordsRunOverridesBeforeSideEffects(): void
    {
        foreach (['core', 'bundled_module', 'third_party_module'] as $origin) {
            foreach (['audit', 'core_strict', 'strict'] as $mode) {
                $context = $this->context('ExampleModule', 'object', [], [], false, [], $origin);
                $controller = new RunOverrideController($context);
                $audit = new RecordingAuthorizationAudit();
                $blocked = $mode === 'strict' || ($mode === 'core_strict' && $origin !== 'third_party_module');
                ob_start();
                try { (new AdminControllerDispatchGuard($audit))->run($controller, $mode); }
                finally { $output = ob_get_clean(); }
                $this->assertCount(1, $audit->overrides);
                $this->assertSame($blocked ? 0 : 1, $controller->sideEffects);
                if ($blocked) {
                    $this->assertSame(403, http_response_code());
                    $this->assertStringContainsString('controller_run_override', $output);
                }
                http_response_code(200);
            }
        }
    }

    public function testRunOverridesPreventPromotionInTheirRespectiveStages(): void
    {
        foreach (['core', 'thirdParty'] as $origin) {
            $summary = array_fill_keys(['coreUnknown', 'thirdPartyUnknown', 'coreAmbiguous', 'thirdPartyAmbiguous',
                'coreMethodMismatch', 'thirdPartyMethodMismatch', 'coreUnresolvedScope', 'thirdPartyUnresolvedScope',
                'legacyEndpointRows', 'coreRunOverrides', 'thirdPartyRunOverrides'], 0);
            $summary['runOverrides'] = 1;
            $summary['summaryAvailable'] = true;
            $summary[$origin.'RunOverrides'] = 1;
            $repository = $this->createMock(AdminAuthorizationEventRepository::class);
            $repository->method('isAvailable')->willReturn(true);
            $repository->method('getSummary')->willReturn($summary);
            $readiness = (new AdminAuthorizationReadiness($repository))->getSummary();
            $this->assertFalse($readiness['fullEnforcementReady']);
            $this->assertSame($origin !== 'core', $readiness['coreEnforcementReady']);
        }
    }

    private function resolve(AdminRequestContext $context)
    {
        return (new AdminOperationResolver())->resolve($context, Registry::getPolicies($context->getControllerClass()));
    }

    private function context(string $name, string $table, array $query = [], array $body = [], bool $ajax = false,
        array $metadata = [], string $origin = 'core'): AdminRequestContext
    {
        return new AdminRequestContext($name.'Controller', $name, $origin === 'core' ? 'admin' : 'moduleadmin',
            $origin === 'core' ? null : 'example', $origin, $body ? 'POST' : 'GET', $ajax, 7, 2, $query, $body,
            array_merge(['table' => $table, 'listId' => $table, 'identifier' => 'id_'.$table,
                'objectId' => (int)($body['id_'.$table] ?? $query['id_'.$table] ?? 17),
                'hasProcessAction' => true, 'hasAjaxAction' => $ajax, 'bulkActions' => ['delete'],
                'defaultScope' => Registry::getDefaultScope($name.'Controller')], $metadata));
    }
}

class AuthorizationEmployee extends \Employee
{
    private $write;
    public function __construct(bool $write) { $this->id = 7; $this->id_profile = 2; $this->write = $write; }
    public function isSuperAdmin() { return false; }
    public function hasAccess($tab, $permission) { return $permission === 'view' || $this->write; }
    public function hasAuthOnShop($idShop) { return (int)$idShop === 1; }
}

class RunOverrideController extends \AdminController
{
    public $sideEffects = 0;
    private $authorizationContext;
    public function __construct(AdminRequestContext $context) { $this->authorizationContext = $context; }
    protected function createAdminRequestAuthorizationContext(): AdminRequestContext { return $this->authorizationContext; }
    public function run() { ++$this->sideEffects; }
}

class RecordingAuthorizationAudit extends AdminAuthorizationAudit
{
    public $overrides = [];
    public function recordRunOverride(AdminRequestContext $context, string $declaringClass): void {
        $this->overrides[] = [$context->getOrigin(), $declaringClass];
    }
}

class UnreadableRunOverrideController extends RunOverrideController
{
    protected function createAdminRequestAuthorizationContext(): AdminRequestContext { throw new \RuntimeException('Incomplete module metadata'); }
}
