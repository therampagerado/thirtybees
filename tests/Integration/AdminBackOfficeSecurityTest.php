<?php
namespace Tests\Integration;

use Codeception\Test\Unit;
use Tests\Support\Tools\AdminSecurityFixtures;
use Tests\Support\Tools\CustomerModuleScopeResolver;
use Tests\Support\UnitTester;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationMode;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestContext;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeAuthorizer;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminScopeResolution;
use Thirtybees\Core\Security\AdminAuthorization\AdminModuleScopeResolver;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationEventRepository;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationReadiness;

class AdminBackOfficeSecurityTest extends Unit
{
    protected UnitTester $tester;
    private $fixture;
    private $globals;
    private $transaction = false;
    private $mode;
    private $fingerprint;

    protected function _before()
    {
        $this->globals = [$_GET, $_POST, $_FILES, $_SERVER];
        $this->mode = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE);
        $this->fingerprint = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT);
        $_GET = $_POST = $_FILES = [];
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
        $this->assertSame(\Db::getInstance(), \Db::readOnly());
        $this->transaction = \Db::getInstance()->getLink()->beginTransaction();
        $this->assertTrue($this->transaction);
        $this->fixture = new AdminSecurityFixtures();
        $this->setMode('core_strict');
    }

    protected function _after()
    {
        try {
            if ($this->transaction) {
                \Db::getInstance()->getLink()->rollBack();
                $this->transaction = false;
            }
        } finally {
            if ($this->fixture) { $this->fixture->cleanup(true); }
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_MODE, $this->mode ?: 'audit');
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT, $this->fingerprint ?: '');
            [$_GET, $_POST, $_FILES, $_SERVER] = $this->globals;
            http_response_code(200);
        }
    }

    public function testMixedShopBulkScopeRejectsEveryTargetBeforeDispatch()
    {
        $carts = [];
        foreach ([$this->fixture->shopA => $this->fixture->customerA, $this->fixture->shopB => $this->fixture->customerB] as $shop => $customer) {
            $cart = new \Cart();
            $cart->id_shop = $shop;
            $cart->id_shop_group = \Shop::getGroupFromShop($shop);
            $cart->id_customer = $customer;
            $cart->id_lang = (int)\Configuration::get('PS_LANG_DEFAULT');
            $cart->id_currency = (int)\Configuration::get('PS_CURRENCY_DEFAULT');
            $this->assertTrue($cart->add());
            $carts[] = (int)$cart->id;
        }
        $context = new AdminRequestContext('AdminCartsController', 'AdminCarts', 'admin', null,
            AdminRequestContext::ORIGIN_CORE, 'POST', false, (int)$this->fixture->employee->id,
            (int)$this->fixture->profile->id, [], ['cartBox' => $carts], [
                'table' => 'cart', 'selectedObjectIds' => $carts,
                'contextType' => \Shop::CONTEXT_SHOP, 'contextShopId' => $this->fixture->shopA,
            ]);
        $scope = (new AdminScopeAuthorizer())->authorize($context, 'cart_shop', $this->fixture->employee);
        $this->assertFalse($scope->isResolved());
        $this->assertFalse($scope->isAllowed());
        foreach ($carts as $cartId) { $this->assertTrue(\Validate::isLoadedObject(new \Cart($cartId))); }
    }

    public function testWarehouseScopeChecksEveryExistingAndProposedShop()
    {
        $own = $this->fixture->warehouse([$this->fixture->shopA]);
        $foreign = $this->fixture->warehouse([$this->fixture->shopB]);
        $shared = $this->fixture->warehouse([$this->fixture->shopA, $this->fixture->shopB]);
        foreach ([['id_warehouse' => $foreign], ['id_warehouse' => $shared],
            ['id_warehouse' => $own, 'checkBoxShopAsso_warehouse' => [$this->fixture->shopB => 1]],
            ['id_warehouse' => $own, 'id_warehouse_to' => $foreign]] as $body) {
            $context = $this->warehouseContext($body);
            $this->assertFalse((new AdminScopeAuthorizer())->authorize($context, 'warehouse_shop', $this->fixture->employee)->isAllowed());
        }
        $this->assertTrue((new AdminScopeAuthorizer())->authorize($this->warehouseContext(['id_warehouse' => $own]),
            'warehouse_shop', $this->fixture->employee)->isAllowed());
        $this->assertTrue((new AdminScopeAuthorizer())->authorize($this->warehouseContext([
            'submitAddwarehouse' => 1, 'id_warehouse' => 0, 'checkBoxShopAsso_warehouse' => [$this->fixture->shopA => 1]]),
            'warehouse_shop', $this->fixture->employee)->isAllowed());
        $this->assertFalse((new AdminScopeAuthorizer())->authorize($this->warehouseContext([], [$own, $foreign]),
            'warehouse_shop', $this->fixture->employee)->isAllowed());
        $this->assertFalse((new AdminScopeResolver())->resolve($this->warehouseContext(['id_warehouse' => 999999999]), 'warehouse_shop')->isResolved());
        $this->assertFalse((new AdminScopeResolver())->resolve($this->warehouseContext(['id_warehouse' => 'invalid']), 'warehouse_shop')->isResolved());
    }

    public function testModuleResolverLoadsPersistedTargetsWithoutCoreRegistration()
    {
        $resolver = new CustomerModuleScopeResolver();
        $authorizer = new AdminScopeAuthorizer(null, ['example.customer' => $resolver]);
        foreach ([$this->fixture->customerA => true, $this->fixture->customerB => false, 999999999 => false] as $id => $allowed) {
            $context = new AdminRequestContext('AdminExampleController', 'AdminExample', 'moduleadmin', 'example', 'third_party_module',
                'POST', false, (int)$this->fixture->employee->id, (int)$this->fixture->profile->id, [], ['id_record' => $id],
                ['contextType' => \Shop::CONTEXT_SHOP, 'contextShopId' => $this->fixture->shopA]);
            $this->assertSame($allowed, $authorizer->authorize($context, 'example.customer', $this->fixture->employee)->isAllowed());
        }
    }

    public function testPolicyRevisionsRetainFindingsUntilExplicitObservationReset()
    {
        $repository = new AdminAuthorizationEventRepository();
        $this->assertTrue($repository->record(['event' => 'would_deny', 'reason' => 'deny_unknown_operation',
            'controller' => $this->fixture->tag, 'operation' => 'request:unknown', 'origin' => 'third_party_module',
            'module' => 'example', 'method' => 'POST', 'profile' => (int)$this->fixture->profile->id], (int)$this->fixture->employee->id));
        \Db::getInstance()->update('admin_authorization_event', ['policy_fingerprint' => str_repeat('0', 64)],
            'id_employee='.(int)$this->fixture->employee->id);
        $events = $repository->getUnresolvedOperations();
        $this->assertContains($this->fixture->tag, array_column($events, 'controller'));
        $summary = (new AdminAuthorizationReadiness($repository))->getSummary();
        $this->assertTrue($summary['summaryAvailable']);
        $this->assertFalse($summary['fullEnforcementReady']);
        $this->assertTrue($repository->clearCurrentFingerprint());
        $this->assertSame([], $repository->getUnresolvedOperations());
        $this->assertTrue((new AdminAuthorizationReadiness($repository))->getSummary()['fullEnforcementReady']);
    }

    private function warehouseContext(array $body, array $bulk = []): AdminRequestContext
    {
        return new AdminRequestContext('AdminWarehousesController', 'AdminWarehouses', 'admin', null, 'core', 'POST', false,
            (int)$this->fixture->employee->id, (int)$this->fixture->profile->id, [], $body,
            ['table' => 'warehouse', 'selectedObjectIds' => $bulk, 'contextType' => \Shop::CONTEXT_ALL]);
    }

    public function testObserveReceiptCannotSkipFullPreflightAfterProtectionIsEnabled()
    {
        $this->setMode('audit');
        $controller = $this->customerImport([
            $this->customerRow($this->fixture->customerA, $this->fixture->shopA),
            $this->customerRow($this->fixture->customerA, $this->fixture->shopA),
            $this->customerRow($this->fixture->customerB, $this->fixture->shopB),
        ]);
        $this->assertTrue($this->tester->invokeMethod($controller, 'preflightImport', ['customers']));
        $property = new \ReflectionProperty($controller, 'importAuthorizationReceipt');
        $property->setAccessible(true);
        $receipt = $property->getValue($controller);
        $this->assertIsString($receipt);
        $_POST['crossStepsVars'] = json_encode(['adminAuthorizationReceipt' => $receipt]);
        $this->setMode('core_strict');
        $before = $this->fixture->snapshot();
        // The current batch contains only an allowed row. Switching mode
        // must invalidate the receipt and discover the later foreign target.
        $this->assertFalse($this->tester->invokeMethod($controller, 'preflightImport', ['customers', 1, 1]));
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testAccessoryContinuationCannotIntroduceUnscopedTargets()
    {
        $controller = new \AdminImportController();
        $before = $this->fixture->snapshot();
        $this->assertFalse($this->tester->invokeMethod($controller, 'authorizeImportAccessoryBatch', [
            ['accessories' => [$this->fixture->product->id => [$this->fixture->product->id]]], 0, 10,
        ]));
        $this->assertSame(403, http_response_code());
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testImportGrantDoesNotReplaceCustomerWritePermission()
    {
        $this->fixture->permissions('AdminCustomers', ['view' => 1]);
        $controller = $this->customerImport([$this->customerRow($this->fixture->customerA, $this->fixture->shopA)]);
        $before = $this->fixture->snapshot();
        $this->assertFalse($this->tester->invokeMethod($controller, 'preflightImport', ['customers']));
        $this->assertSame(403, http_response_code());
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testEntireImportIsCheckedBeforeFirstRowIsWritten()
    {
        $controller = $this->customerImport([
            $this->customerRow($this->fixture->customerA, $this->fixture->shopA),
            $this->customerRow($this->fixture->customerB, $this->fixture->shopB),
        ]);
        $before = $this->fixture->snapshot();
        $this->assertFalse($this->tester->invokeMethod($controller, 'preflightImport', ['customers']));
        $this->assertSame(403, http_response_code());
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testCustomerCannotBeImportedIntoAnotherShop()
    {
        $controller = $this->customerImport([$this->customerRow($this->fixture->customerA, $this->fixture->shopB)]);
        $before = $this->fixture->snapshot();
        $this->assertFalse($this->tester->invokeMethod($controller, 'preflightImport', ['customers']));
        $this->assertSame(403, http_response_code());
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testAuthorizedCustomerImportStillWorks()
    {
        $controller = $this->customerImport([$this->customerRow($this->fixture->customerA, $this->fixture->shopA)]);
        $this->assertTrue($this->tester->invokeMethod($controller, 'preflightImport', ['customers']));
        $controller->customerImport();
        $this->assertSame([], $controller->errors);
        $customer = new \Customer($this->fixture->customerA);
        $this->assertSame('Imported', $customer->firstname);
        $this->assertSame($this->fixture->shopA, (int)$customer->id_shop);
        $this->assertTrue((bool)\Customer::checkPassword($this->fixture->customerA, 'Imported-password-123'));
    }

    public function testLocalVirtualFileSourcesPreserveExistingDownloads()
    {
        $this->fixture->employeeShops([$this->fixture->shopA, $this->fixture->shopB]);
        \Shop::setContext(\Shop::CONTEXT_ALL);
        $localPath = codecept_output_dir($this->fixture->tag.'-local.txt');
        $this->fixture->writeFile($localPath, 'server-only fixture bytes');
        foreach ([$localPath, 'file:///'.$localPath, 'php://filter/resource='.$localPath] as $source) {
            $_POST = [
                'entity' => 'products', 'filename' => $this->fixture->importFile([[$this->fixture->product->id, $source]]),
                'importer' => 'buildin-csv', 'separator' => ',', 'multiple_value_separator' => ';',
                'type_value' => ['id', 'file_url'], 'forceIDs' => 1,
            ];
            $controller = new \AdminImportController();
            $_POST['token'] = $controller->token;
            $before = $this->fixture->snapshot();
            $this->assertFalse($this->tester->invokeMethod($controller, 'preflightImport', ['products']));
            $this->assertSame(403, http_response_code());
            $this->assertSame($before, $this->fixture->snapshot());
            $this->assertNotEmpty($controller->errors);
        }
    }

    public function testSharedProductTargetShopIsAuthorizedSeparately()
    {
        \Shop::setContext(\Shop::CONTEXT_ALL);
        $context = $this->imageContext($this->fixture->shopB);
        $before = $this->fixture->snapshot();
        $result = (new AdminScopeAuthorizer())->authorize($context, 'product_image_shop', $this->fixture->employee);
        $this->assertTrue($result->isResolved());
        $this->assertFalse($result->isAllowed());
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testAuthorizedImageShopRemainsAllowed()
    {
        $result = (new AdminScopeAuthorizer())->authorize(
            $this->imageContext($this->fixture->shopA), 'product_image_shop', $this->fixture->employee
        );
        $this->assertTrue($result->isResolved());
        $this->assertTrue($result->isAllowed());
    }

    public function testInconsistentProductImageRelationshipIsDenied()
    {
        $context = $this->imageContext($this->fixture->shopA, (int)$this->fixture->product->id + 1000000);
        $result = (new AdminScopeAuthorizer())->authorize($context, 'product_image_shop', $this->fixture->employee);
        $this->assertFalse($result->isAllowed());
    }

    public function testInitializationCannotDeleteDownloadsOrPackContents()
    {
        $otherProduct = (int)\Db::getInstance()->getValue('SELECT id_product FROM `'._DB_PREFIX_.'product` WHERE id_product != '.(int)$this->fixture->product->id);
        $pack = new \Pack((int)$this->fixture->product->id, \Pack::PRODUCT_LEVEL_PACK);
        $pack->addOrUpdateItem($otherProduct, 0, 1);
        $this->assertTrue($pack->save());
        $_GET = ['id_product' => $this->fixture->product->id, 'submitAddproduct' => 1, 'type_product' => 0, 'token' => 'invalid'];
        $_POST = [];
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $controller = new \AdminProductsController();
        $before = $this->fixture->snapshot();
        $beforePack = $pack->getPackItems();
        $controller->initProcess();
        $this->assertSame($before, $this->fixture->snapshot());
        $this->assertEquals($beforePack, \Pack::getPack((int)$this->fixture->product->id, 0)->getPackItems());
    }

    public function testSubmittedDownloadCannotTargetAnotherProduct()
    {
        $this->setMode('audit');
        $_POST = ['virtual_product_id' => $this->fixture->download->id, 'type_product' => 0];
        $controller = new \AdminProductsController();
        $before = $this->fixture->snapshot();
        $this->assertFalse($controller->updateDownloadProduct(new \Product()));
        $this->assertSame(403, http_response_code());
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testObserveRecordsEntityAndShopDenialsWithoutBlockingPreflight()
    {
        $this->setMode('audit');
        $this->fixture->permissions('AdminCustomers', ['view' => 1]);
        $controller = $this->customerImport([
            $this->customerRow($this->fixture->customerA, $this->fixture->shopA),
            $this->customerRow($this->fixture->customerB, $this->fixture->shopB),
        ]);
        $before = $this->fixture->snapshot();
        $this->assertTrue($this->tester->invokeMethod($controller, 'preflightImport', ['customers']));
        $this->assertSame([], $controller->errors);
        $this->assertSame($before, $this->fixture->snapshot());
        $reasons = array_column(\Db::getInstance()->executeS(
            'SELECT reason FROM `'._DB_PREFIX_.'admin_authorization_event` WHERE id_employee='.(int)$this->fixture->employee->id." AND mode='audit'"
        ), 'reason');
        $this->assertContains('deny_permission', $reasons);
        $this->assertContains('deny_scope', $reasons);
    }

    public function testObserveAuthorizationDenialDoesNotSkipUnsafeSourceValidation()
    {
        $this->setMode('audit');
        $this->fixture->permissions('AdminProducts', ['view' => 1]);
        $localPath = codecept_output_dir($this->fixture->tag.'-local.txt');
        $this->fixture->writeFile($localPath, 'server-only fixture bytes');
        $_POST = [
            'entity' => 'products', 'filename' => $this->fixture->importFile([[$this->fixture->product->id, $localPath]]),
            'importer' => 'buildin-csv', 'separator' => ',', 'multiple_value_separator' => ';',
            'type_value' => ['id', 'file_url'],
        ];
        $controller = new \AdminImportController();
        $before = $this->fixture->snapshot();
        $this->assertFalse($this->tester->invokeMethod($controller, 'preflightImport', ['products']));
        $this->assertSame(403, http_response_code());
        $this->assertStringContainsString('public HTTP', implode(' ', $controller->errors));
        $this->assertSame($before, $this->fixture->snapshot());
    }

    public function testProtectEverythingRejectsTheEntireForeignShopBatch()
    {
        $this->setMode('strict');
        $controller = $this->customerImport([
            $this->customerRow($this->fixture->customerA, $this->fixture->shopA),
            $this->customerRow($this->fixture->customerB, $this->fixture->shopB),
        ]);
        $before = $this->fixture->snapshot();
        $this->assertFalse($this->tester->invokeMethod($controller, 'preflightImport', ['customers']));
        $this->assertSame($before, $this->fixture->snapshot());
    }

    private function setMode(string $mode): void
    {
        \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_MODE, $mode);
        \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT, AdminOperationPolicyRegistry::getFingerprint());
    }

    private function customerImport(array $rows)
    {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        http_response_code(200);
        $_GET = [];
        $_POST = [
            'entity' => 'customers', 'import' => '1', 'filename' => $this->fixture->importFile($rows),
            'iso_lang' => \Context::getContext()->language->iso_code,
            'importer' => 'buildin-csv', 'separator' => ',', 'multiple_value_separator' => ';',
            'type_value' => ['id', 'firstname', 'lastname', 'email', 'passwd', 'id_shop', 'birthday', 'date_add', 'id_default_group'],
        ];
        $controller = new \AdminImportController();
        $_POST['token'] = $controller->token;
        return $controller;
    }

    private function customerRow(int $id, int $shop): array
    {
        $customer = new \Customer($id);
        return [$id, 'Imported', 'Security', $customer->email, 'Imported-password-123', $shop, '', date('Y-m-d H:i:s'), 1];
    }

    private function imageContext(int $shop, ?int $product = null): AdminRequestContext
    {
        return new AdminRequestContext(
            'AdminProductsController', 'AdminProducts', 'admin', null, AdminRequestContext::ORIGIN_CORE,
            'POST', true, (int)$this->fixture->employee->id, (int)$this->fixture->profile->id,
            [], ['id_shop' => $shop, 'id_image' => $this->fixture->image->id, 'id_product' => $product ?: $this->fixture->product->id],
            ['contextType' => \Shop::getContext(), 'contextShopId' => $this->fixture->shopA]
        );
    }
}
