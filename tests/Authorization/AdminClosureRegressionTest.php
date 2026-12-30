<?php
namespace Tests\Authorization;

use PHPUnit\Framework\TestCase;
use Thirtybees\Core\Security\AdminAuthorization\AdminControllerDispatchGuard;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry as Registry;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestEnforcer;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationAudit;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationDecision;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationEventRepository;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationReadiness;
use Thirtybees\Core\Security\AdminAuthorization\AdminModuleScopeResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeAuthorizer;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolution;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolver;

class AdminClosureRegressionTest extends TestCase
{
    public function testDenialPrecedesInitHooksAndCannotBeOverriddenByLegacyAccess(): void
    {
        foreach (['core', 'bundled_module', 'third_party_module'] as $origin) {
            foreach (['audit', 'core_strict', 'strict'] as $mode) {
                $controller = new ClosureLifecycleController($this->context('AdminCustomers', 'customer', [], ['submitGuestToCustomer' => ''], $origin));
                $hooks = 0;
                ob_start();
                try {
                    (new AdminControllerDispatchGuard())->run($controller, $mode, static function () use (&$hooks) { ++$hooks; });
                } finally { ob_end_clean(); }
                $blocked = $mode === 'strict' || ($mode === 'core_strict' && $origin !== 'third_party_module');
                $this->assertSame($blocked ? 0 : 1, $controller->initializations, "$origin $mode");
                $this->assertSame($blocked ? 0 : 1, $controller->writes);
                $this->assertSame($blocked ? 0 : 1, $hooks);
                if ($blocked) { $this->assertSame(403, http_response_code()); }
                http_response_code(200);
            }
        }
    }

    public function testNativeDeleteConfirmationModifiersDoNotSelectAnotherOperation(): void
    {
        foreach (['AdminCustomers' => ['customer', 'real'], 'AdminCategories' => ['category', 'linkanddisable']] as $name => [$table, $mode]) {
            foreach ([['delete'.$table => ''], ['submitBulkdelete'.$table => '']] as $selector) {
                $context = $this->context($name, $table, $selector, ['deleteMode' => $mode]);
                $resolution = $this->resolve($context);
                $this->assertTrue($resolution->isKnown());
                $this->assertFalse($resolution->isAmbiguous());
                $this->assertSame(['delete'], $resolution->getPolicy()->getPermissions());
            }
        }
    }

    public function testDispatcherHooksCannotReplaceTheAuthorizedRequest(): void
    {
        $post = $_POST;
        $controller = new ClosureLifecycleController($this->context('AdminCustomers', 'customer'));
        ob_start();
        try {
            (new AdminControllerDispatchGuard())->run($controller, 'strict', static function () { $_POST['action'] = 'delete'; });
        } finally {
            ob_end_clean();
            $_POST = $post;
        }
        $this->assertSame(0, $controller->initializations);
        $this->assertSame(0, $controller->writes);
        $this->assertSame(403, http_response_code());
        http_response_code(200);
    }

    public function testLegacyMutationSelectorsUseTheirActualWritePermission(): void
    {
        foreach (['submitGuestToCustomer' => 'edit', 'changeNewsletterVal' => 'edit', 'changeOptinVal' => 'edit'] as $selector => $permission) {
            $context = $this->context('AdminCustomers', 'customer', [$selector => '']);
            $resolution = $this->resolve($context);
            $this->assertFalse($resolution->isAmbiguous());
            $this->assertTrue($resolution->getPolicy()->mutates());
            $this->assertTrue($resolution->getPolicy()->isTokenRequired());
            $this->assertSame([$permission], $resolution->getPolicy()->getPermissions());
            $decision = (new AdminRequestEnforcer())->enforce($context, $resolution, new ClosureViewEmployee(), 'token', 'token');
            $this->assertSame('deny_permission', $decision->getReason());
        }
        foreach (['deletetax_rule', 'submitBulkdeletetax_rule'] as $selector) {
            $resolution = $this->resolve($this->context('AdminTaxRulesGroup', 'tax_rules_group', [$selector => '']));
            $this->assertFalse($resolution->isAmbiguous());
            $this->assertTrue($resolution->getPolicy()->mutates());
            $this->assertSame(['delete'], $resolution->getPolicy()->getPermissions());
        }
    }

    public function testWarehouseCrudPoliciesAlwaysDeclarePersistedWarehouseScope(): void
    {
        foreach (['save', 'delete', 'update', 'bulkdelete'] as $action) {
            $resolution = $this->resolve($this->context('AdminWarehouses', 'warehouse', ['action' => $action]));
            $this->assertTrue($resolution->isKnown());
            $this->assertSame('warehouse_shop', $resolution->getPolicy()->getScopeResolver());
        }
        foreach (['addstock' => 'add', 'removestock' => 'delete', 'transferstock' => 'edit'] as $selector => $permission) {
            $resolution = $this->resolve($this->context('AdminStockManagement', 'product', [$selector => ''], ['is_post' => 1]));
            $this->assertSame([$permission], $resolution->getPolicy()->getPermissions());
            $this->assertSame('warehouse_shop', $resolution->getPolicy()->getScopeResolver());
        }
    }

    public function testUnknownActionDataCannotAppearInAuditFindings(): void
    {
        foreach (['customer-private-report.pdf', 'secret-token-012345', 'customer@example.invalid'] as $sensitive) {
            $context = $this->context('AdminCustomers', 'customer', ['action' => $sensitive]);
            $resolution = $this->resolve($context);
            $event = (new AdminAuthorizationAudit())->createDecisionEvent($context, $resolution,
                new AdminAuthorizationDecision(false, true, 'deny_unknown_operation', 'strict', $resolution->getOperationKey()));
            $this->assertSame('request:unknown', $event['operation']);
            $this->assertStringNotContainsString($sensitive, json_encode($event));
        }
    }

    public function testMalformedIdsCannotAuthorizeDifferentLegacyTargets(): void
    {
        $context = $this->context('AdminWarehouses', 'warehouse', ['id_warehouse' => [17]]);
        $this->assertSame('invalid_identifier_shape', (new AdminScopeResolver())->resolve($context, 'warehouse_shop')->getReason());
        foreach ([[[17], 18], ['invalid', 18], [0, 18]] as $ids) {
            $context = $this->context('AdminWarehouses', 'warehouse', [], ['warehouseBox' => $ids]);
            $this->assertSame('invalid_bulk_identifier', (new AdminScopeResolver())->resolve($context, 'warehouse_shop')->getReason());
        }
    }

    public function testSummaryReadFailuresNeverPermitPromotion(): void
    {
        foreach ([false, [], ['eventRows' => 0], new \RuntimeException('Read failed')] as $result) {
            $repository = new ClosureSummaryRepository($result);
            $summary = (new AdminAuthorizationReadiness($repository))->getSummary();
            $this->assertTrue($summary['tableAvailable']);
            $this->assertFalse($summary['summaryAvailable']);
            $this->assertFalse($summary['coreEnforcementReady']);
            $this->assertFalse($summary['fullEnforcementReady']);
        }
    }

    public function testModuleScopesKeepEmployeeAndActiveContextChecksCentral(): void
    {
        $context = new AdminRequestContext('AdminExampleController', 'AdminExample', 'moduleadmin', 'example', 'third_party_module',
            'POST', false, 42, 3, [], [], ['contextType' => \Shop::CONTEXT_SHOP, 'contextShopId' => 1]);
        $resolver = new ClosureModuleResolver(AdminScopeResolution::shops([1]));
        $authorizer = new AdminScopeAuthorizer(null, ['example.record' => $resolver]);
        $this->assertTrue($authorizer->authorize($context, 'example.record', new ClosureShopEmployee())->isAllowed());
        $this->assertFalse($authorizer->authorize($context, 'example.record', new ClosureViewEmployee())->isAllowed());
        foreach ([AdminScopeResolution::shops([2]), AdminScopeResolution::shops([1, 2]), AdminScopeResolution::unresolved('missing_record')] as $scope) {
            $resolver->result = $scope;
            $this->assertFalse($authorizer->authorize($context, 'example.record', new ClosureShopEmployee())->isResolved());
        }
        $resolver->result = new \RuntimeException('Resolver failed');
        $this->assertFalse($authorizer->authorize($context, 'example.record', new ClosureShopEmployee())->isAllowed());
        $this->assertFalse($authorizer->authorize($context, 'other.record', new ClosureShopEmployee())->isAllowed());
        $wrongOwner = new AdminScopeAuthorizer(null, ['other.record' => new ClosureModuleResolver(AdminScopeResolution::shops([1]))]);
        $this->assertFalse($wrongOwner->authorize($context, 'other.record', new ClosureShopEmployee())->isResolved());
    }

    public function testModulesCannotReplaceCoreResolvers(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new AdminScopeAuthorizer(null, ['product_shop' => new ClosureModuleResolver(AdminScopeResolution::shops([1]))]);
    }

    public function testControllerLocalScopeApiIsUsedByTheMandatoryGate(): void
    {
        foreach ([1 => 1, 2 => 0] as $shop => $writes) {
            $context = new AdminRequestContext('AdminExampleController', 'AdminExample', 'moduleadmin', 'example', 'third_party_module',
                'POST', false, 42, 3, [], ['action' => 'synchronize', 'token' => 'token', 'id_record' => $shop],
                ['contextType' => \Shop::CONTEXT_SHOP, 'contextShopId' => 1]);
            $controller = new ClosureModuleController($context);
            ob_start();
            try { (new AdminControllerDispatchGuard())->run($controller, 'strict'); }
            finally { ob_end_clean(); }
            $this->assertSame($writes, $controller->writes);
            http_response_code(200);
        }
    }

    private function resolve(AdminRequestContext $context)
    {
        return (new AdminOperationResolver())->resolve($context, Registry::getPolicies($context->getControllerClass()));
    }

    private function context(string $name, string $table, array $query = [], array $body = [], string $origin = 'core'): AdminRequestContext
    {
        return new AdminRequestContext($name.'Controller', $name, 'admin', null, $origin, $body ? 'POST' : 'GET', false, 42, 3,
            $query, $body, ['table' => $table, 'listId' => $table, 'objectId' => 17, 'bulkActions' => ['delete'],
                'defaultScope' => Registry::getDefaultScope($name.'Controller')]);
    }
}

class ClosureViewEmployee extends \Employee
{
    public function __construct() { $this->id = 42; $this->id_profile = 3; }
    public function isSuperAdmin() { return false; }
    public function hasAccess($tab, $permission) { return $permission === 'view'; }
    public function hasAuthOnShop($shop) { return false; }
}

class ClosureShopEmployee extends ClosureViewEmployee
{
    public function hasAuthOnShop($shop) { return (int)$shop === 1; }
}

class ClosureModuleEmployee extends ClosureShopEmployee
{
    public function hasAccess($tab, $permission) { return true; }
}

class ClosureModuleResolver implements AdminModuleScopeResolver
{
    public $result;
    public function __construct($result) { $this->result = $result; }
    public function resolve(AdminRequestContext $context): AdminScopeResolution {
        if ($this->result instanceof \Throwable) { throw $this->result; }
        return $this->result;
    }
}

class ClosureSummaryRepository extends AdminAuthorizationEventRepository
{
    private $result;
    public function __construct($result) { $this->result = $result; }
    public function isAvailable(): bool { return true; }
    protected function readSummary(string $sql) {
        if ($this->result instanceof \Throwable) { throw $this->result; }
        return $this->result;
    }
}

class ClosureLifecycleController extends \AdminController
{
    public $initializations = 0;
    public $writes = 0;
    private $request;
    public function __construct(AdminRequestContext $request)
    {
        $this->request = $request;
        $this->context = (object)['employee' => new ClosureViewEmployee()];
        $this->token = 'token';
        $this->content_only = true;
        $this->className = '';
        $this->display_header = $this->display_footer = false;
        (new \ReflectionProperty(\AdminControllerCore::class, 'adminEmployeeSessionInitialized'))->setValue($this, true);
    }
    protected function createAdminRequestAuthorizationContext(): AdminRequestContext { return $this->request; }
    public function init() { ++$this->initializations; }
    public function checkAccess() { return true; }
    public function postProcess() { ++$this->writes; }
    public function viewAccess($disable = false) { return true; }
    public function initContent() {}
    public function display() {}
}

class ClosureModuleController extends ClosureLifecycleController
{
    private $scope;
    public function __construct(AdminRequestContext $context) {
        parent::__construct($context);
        $this->context->employee = new ClosureModuleEmployee();
        $this->scope = new ClosureModuleResolver(AdminScopeResolution::shops([(int)$context->getRequestValue('id_record')]));
    }
    protected function getAdminRequestAuthorizationPolicies(): array {
        return [new AdminOperationPolicy('process:synchronize', ['edit'], 'AdminExampleController', true, ['POST'], true, 'example.record')];
    }
    protected function getAdminRequestAuthorizationScopeResolvers(): array { return ['example.record' => $this->scope]; }
}
