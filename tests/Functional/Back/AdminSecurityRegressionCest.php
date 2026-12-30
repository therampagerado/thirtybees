<?php
namespace Tests\Functional\Back;

use Tests\Support\FunctionalTester;
use Tests\Support\Tools\AdminSecurityFixtures;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationMode;
use Thirtybees\Core\Security\AdminAuthorization\AdminFileManagerAuthorization;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry;

class AdminSecurityRegressionCest
{
    private $fixture;
    private $mode;
    private $fingerprint;
    private $directories = [];

    public function _before(FunctionalTester $I)
    {
        $this->mode = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE);
        $this->fingerprint = \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT);
        $this->fixture = new AdminSecurityFixtures();
        $this->setMode('audit');
    }

    public function _after(FunctionalTester $I)
    {
        try {
            if ($this->fixture) { $this->fixture->cleanup(); }
        } finally {
            foreach (array_reverse($this->directories) as $directory) {
                if (is_dir($directory)) { rmdir($directory); }
            }
            $this->directories = [];
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_MODE, $this->mode ?: 'audit');
            \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT, $this->fingerprint ?: '');
        }
    }

    public function testNativeOrderNoteFormStillWorks(FunctionalTester $I)
    {
        $this->fixture->permissions('AdminOrders', ['view' => 1, 'edit' => 1]);
        $orderId = (int)\Db::getInstance()->getValue('SELECT id_order FROM `'._DB_PREFIX_.'orders` WHERE id_shop='.(int)$this->fixture->shopA.' ORDER BY id_order');
        $I->assertGreaterThan(0, $orderId, 'The fixture installation must contain an order');
        $invoice = new \OrderInvoice();
        $invoice->id_order = $orderId;
        $invoice->number = 999999;
        $invoice->delivery_number = 0;
        $invoice->shipping_tax_computation_method = 0;
        $invoice->note = '';
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminOrders', $this->fixture->employee->id);
        try {
            $I->assertTrue($invoice->add());
            foreach (['core_strict', 'strict'] as $mode) {
                $this->setMode($mode);
                $note = $this->fixture->tag.'-'.$mode;
                $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminOrders&vieworder&id_order='.$orderId.'&token='.$token,
                    ['submitEditNote' => 1, 'note' => $note, 'id_order_invoice' => $invoice->id]);
                $I->seeResponseCodeIs(200);
                $I->assertSame($note, \Db::getInstance()->getValue('SELECT note FROM `'._DB_PREFIX_.'order_invoice` WHERE id_order_invoice='.(int)$invoice->id, false));
            }
        } finally {
            if ($invoice->id) { $invoice->delete(); }
        }
    }

    public function testWarehouseDenialsLeaveRowsAssociationsAndFilesUnchanged(FunctionalTester $I)
    {
        $own = $this->fixture->warehouse([$this->fixture->shopA]);
        $foreign = $this->fixture->warehouse([$this->fixture->shopB]);
        $this->fixture->permissions('AdminWarehouses', ['view' => 1, 'edit' => 1, 'delete' => 1]);
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminWarehouses', $this->fixture->employee->id);
        $snapshot = static function () use ($own, $foreign) {
            return [\Db::getInstance()->executeS('SELECT * FROM `'._DB_PREFIX_.'warehouse` WHERE id_warehouse IN ('.$own.','.$foreign.') ORDER BY id_warehouse', true, false),
                \Db::getInstance()->executeS('SELECT * FROM `'._DB_PREFIX_.'warehouse_shop` WHERE id_warehouse IN ('.$own.','.$foreign.') ORDER BY id_warehouse,id_shop', true, false)];
        };
        $before = $snapshot();
        $file = hash_file('sha256', $this->fixture->downloadPath);
        foreach (['core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $I->amOnPage('/admin-dev/index.php?controller=AdminWarehouses&deletewarehouse&id_warehouse='.$foreign.'&token='.$token);
            $I->seeResponseCodeIs(403);
            $I->seeInSource('deny_scope');
            $I->assertSame($before, $snapshot());
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminWarehouses&token='.$token,
                ['submitBulkdeletewarehouse' => 1, 'warehouseBox' => [$own, $foreign]]);
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $snapshot());
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminWarehouses&token='.$token,
                ['submitAddwarehouse' => 1, 'id_warehouse' => $own, 'checkBoxShopAsso_warehouse' => [$this->fixture->shopB => 1]]);
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $snapshot());
            $I->assertSame($file, hash_file('sha256', $this->fixture->downloadPath));
        }
    }

    public function testNativeCustomerDeleteConfirmationWorksInProtectiveModes(FunctionalTester $I)
    {
        $this->fixture->permissions('AdminCustomers', ['view' => 1, 'delete' => 1]);
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminCustomers', $this->fixture->employee->id);
        foreach (['core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminCustomers&deletecustomer&id_customer='.$this->fixture->customerA.'&token='.$token,
                ['deleteMode' => 'deleted']);
            $I->assertSame('1', (string)\Db::getInstance()->getValue('SELECT deleted FROM `'._DB_PREFIX_.'customer` WHERE id_customer='.(int)$this->fixture->customerA, false));
            \Db::getInstance()->update('customer', ['deleted' => 0], 'id_customer='.(int)$this->fixture->customerA);
        }
    }

    public function testDisplayMutationCannotRunWithViewPermission(FunctionalTester $I)
    {
        $this->fixture->permissions('AdminPerformance', ['view' => 1]);
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminPerformance', $this->fixture->employee->id);
        $query = 'SELECT id_configuration, value FROM `'._DB_PREFIX_."configuration` WHERE name='TB_PAGE_CACHE_HOOKS' ORDER BY id_configuration";
        $before = \Db::getInstance()->executeS($query, true, false);
        foreach (['core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminPerformance&token='.$token, [
                'ajax' => 1, 'action' => 'UpdateDynamicHooks', 'idModule' => 1,
                'hookName' => 'displayHeader', 'status' => 'true',
            ]);
            $I->seeResponseCodeIs(403);
            $I->seeInSource('deny_permission');
            $I->assertSame($before, \Db::getInstance()->executeS($query, true, false));
        }
    }

    public function testEmployeePreferencesWorkWithoutEmployeeAdministration(FunctionalTester $I)
    {
        $this->fixture->permissions('AdminEmployees', []);
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminEmployees', $this->fixture->employee->id);
        foreach (['core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminEmployees&token='.$token, [
                'ajax' => 1, 'action' => 'FormLanguage', 'form_language_id' => \Context::getContext()->language->id,
            ]);
            $I->seeResponseCodeIs(200);
            $I->seeInSource('Form language updated.');
        }
    }

    public function testImportPermissionChecksObserveAndProtectModes(FunctionalTester $I)
    {
        $this->fixture->permissions('AdminImport', ['view' => 1]);
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminImport', $this->fixture->employee->id);
        $customer = new \Customer($this->fixture->customerA);
        $filename = $this->fixture->importFile([[
            $customer->id, 'Imported', 'Security', $customer->email, 'Imported-password-123',
            $this->fixture->shopA, '', date('Y-m-d H:i:s'), 1,
        ]]);
        $before = $this->fixture->snapshot();
        foreach (['core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            foreach (['', '0', '1'] as $value) {
                $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, [
                    'import' => $value, 'filename' => $filename, 'entity' => 'customers',
                    'importer' => 'buildin-csv', 'separator' => ',',
                    'iso_lang' => \Context::getContext()->language->iso_code,
                    'type_value' => ['id', 'firstname', 'lastname', 'email', 'passwd', 'id_shop', 'birthday', 'date_add', 'id_default_group'],
                ]);
                $I->seeResponseCodeIs(403);
                $I->assertSame($before, $this->fixture->snapshot());
            }
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, [
                'ajax' => 1, 'action' => 'uploadCsv',
            ]);
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $this->fixture->snapshot());
        }
        $this->setMode('audit');
        foreach (['', '0', '1'] as $value) {
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, [
                'import' => $value, 'filename' => $filename, 'entity' => 'customers',
                'importer' => 'buildin-csv', 'separator' => ',',
                'iso_lang' => \Context::getContext()->language->iso_code,
                'type_value' => ['id', 'firstname', 'lastname', 'email', 'passwd', 'id_shop', 'birthday', 'date_add', 'id_default_group'],
            ]);
            $I->seeResponseCodeIs(200);
            $I->assertSame('Imported', (new \Customer($this->fixture->customerA))->firstname);
        }
        $this->assertPolicyEvent($I, 'AdminImportController', 'deny_permission', 'audit');
        $this->fixture->permissions('AdminImport', ['view' => 1, 'add' => 1]);
        $this->fixture->permissions('AdminCustomers', ['view' => 1]);
        \Db::getInstance()->delete('admin_authorization_event', 'id_employee='.(int)$this->fixture->employee->id
            ." AND controller='AdminImportController' AND mode='audit'");
        $filename = $this->fixture->importFile([[
            $customer->id, 'EntityObserved', 'Security', $customer->email, 'Imported-password-123',
            $this->fixture->shopA, '', date('Y-m-d H:i:s'), 1,
        ]]);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, [
            'import' => '1', 'filename' => $filename, 'entity' => 'customers',
            'importer' => 'buildin-csv', 'separator' => ',',
            'iso_lang' => \Context::getContext()->language->iso_code,
            'type_value' => ['id', 'firstname', 'lastname', 'email', 'passwd', 'id_shop', 'birthday', 'date_add', 'id_default_group'],
        ]);
        $I->seeResponseCodeIs(200);
        $I->assertSame('EntityObserved', (new \Customer($this->fixture->customerA))->firstname);
        $this->assertPolicyEvent($I, 'AdminImportController', 'deny_permission', 'audit');
    }

    public function testUploadPermissionRolloutUsesRealMultipartRequests(FunctionalTester $I)
    {
        $this->fixture->permissions('AdminImport', ['view' => 1]);
        $name = $this->fixture->tag.'.csv';
        if (!is_dir(codecept_data_dir())) {
            mkdir(codecept_data_dir());
            $this->directories[] = rtrim(codecept_data_dir(), '/\\');
        }
        $this->fixture->writeFile(codecept_data_dir($name), "id,firstname\n1,fixture\n");
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminImport', $this->fixture->employee->id);
        foreach (['core_strict', 'strict', 'audit'] as $mode) {
            $this->setMode($mode);
            $I->amOnPage('/admin-dev/index.php?controller=AdminImport&token='.$token);
            $I->attachFile('#file', $name);
            $I->submitForm('#preview_import', ['ajax' => 1, 'action' => 'uploadCsv']);
            if ($mode !== 'audit') {
                $I->seeResponseCodeIs(403);
                continue;
            }
            $I->seeResponseCodeIs(200);
            $response = json_decode($I->grabPageSource(), true);
            $uploaded = $response['file']['filename'] ?? null;
            if (is_string($uploaded) && basename($uploaded) === $uploaded) {
                $this->fixture->trackFile(\AdminImportController::getPath($uploaded));
            }
            $I->assertIsString($uploaded);
            $I->assertFileExists(\AdminImportController::getPath($uploaded));
            $this->assertPolicyEvent($I, 'AdminImportController', 'deny_permission', 'audit');
        }
    }

    public function testCustomerImportPreflightsBatchAndAllowsAuthorizedRows(FunctionalTester $I)
    {
        $this->setMode('core_strict');
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminImport', $this->fixture->employee->id);
        $request = [
            'import' => '1', 'entity' => 'customers', 'importer' => 'buildin-csv',
            'iso_lang' => \Context::getContext()->language->iso_code,
            'separator' => ',', 'multiple_value_separator' => ';',
            'type_value' => ['id', 'firstname', 'lastname', 'email', 'passwd', 'id_shop', 'birthday', 'date_add', 'id_default_group'],
        ];
        $rows = [];
        foreach ([$this->fixture->customerA => $this->fixture->shopA, $this->fixture->customerB => $this->fixture->shopB] as $id => $shop) {
            $customer = new \Customer($id);
            $rows[] = [$id, 'Imported', 'Security', $customer->email, 'Imported-password-123', $shop, '', date('Y-m-d H:i:s'), 1];
        }
        $request['filename'] = $this->fixture->importFile($rows);
        $before = $this->fixture->snapshot();
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, $request);
        $I->seeResponseCodeIs(403);
        $I->assertSame($before, $this->fixture->snapshot());
        $request['filename'] = $this->fixture->importFile([$rows[0]]);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token=invalid', $request);
        $I->assertSame($before, $this->fixture->snapshot());
        $this->fixture->permissions('AdminCustomers', ['view' => 1]);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, $request);
        $I->seeResponseCodeIs(403);
        $I->assertSame($before, $this->fixture->snapshot());
        $this->fixture->permissions('AdminCustomers', ['view' => 1, 'add' => 1, 'edit' => 1]);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, $request);
        $I->seeResponseCodeIs(200);
        $I->assertSame('Imported', (new \Customer($this->fixture->customerA))->firstname);
    }

    public function testLocalVirtualFileImportIsRejectedBeforeProductChanges(FunctionalTester $I)
    {
        // Keep this product in the employee's shop so denial must come from
        // the source policy, rather than a cross-shop restriction.
        \Db::getInstance()->delete('product_shop', 'id_product='.(int)$this->fixture->product->id.' AND id_shop='.(int)$this->fixture->shopB);
        $localPath = codecept_output_dir($this->fixture->tag.'-local.txt');
        $this->fixture->writeFile($localPath, 'server-only fixture bytes');
        $filename = $this->fixture->importFile([[$this->fixture->product->id, $localPath]]);
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminImport', $this->fixture->employee->id);
        $before = $this->fixture->snapshot();
        foreach (['audit', 'core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminImport&token='.$token, [
                'import' => '1', 'entity' => 'products', 'filename' => $filename, 'importer' => 'buildin-csv',
                'iso_lang' => \Context::getContext()->language->iso_code, 'separator' => ',',
                'type_value' => ['id', 'file_url'], 'forceIDs' => 1,
            ]);
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $this->fixture->snapshot());
        }
    }

    public function testImagePermissionAndTargetShopFollowMode(FunctionalTester $I)
    {
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminProducts', $this->fixture->employee->id);
        $request = [
            'ajax' => 1, 'action' => 'UpdateProductImageShopAsso',
            'id_product' => $this->fixture->product->id, 'id_image' => $this->fixture->image->id,
            'id_shop' => $this->fixture->shopB, 'active' => 'false',
        ];
        $before = $this->fixture->snapshot();
        foreach (['core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $request['id_shop'] = $this->fixture->shopB;
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $this->fixture->snapshot());
            $request['id_shop'] = $this->fixture->shopA;
            $this->fixture->permissions('AdminProducts', ['view' => 1]);
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $this->fixture->snapshot());
            $this->fixture->permissions('AdminProducts', ['view' => 1, 'edit' => 1]);
        }
        $this->setMode('audit');
        $request['id_shop'] = $this->fixture->shopB;
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
        $I->seeResponseCodeIs(200);
        $I->assertSame(0, $this->imageAssociationCount($this->fixture->shopB));
        $this->assertPolicyEvent($I, 'AdminProductsController', 'deny_scope_unresolved', 'audit');
        $request['active'] = 'true';
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
        $I->seeResponseCodeIs(200);
        $request['id_shop'] = $this->fixture->shopA;
        $request['active'] = 'false';
        $this->fixture->permissions('AdminProducts', ['view' => 1]);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token=invalid', $request);
        $I->assertSame($before, $this->fixture->snapshot());
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
        $I->seeResponseCodeIs(200);
        $I->assertSame(0, $this->imageAssociationCount($this->fixture->shopA));
        $I->assertSame(1, $this->imageAssociationCount($this->fixture->shopB));
        $this->assertPolicyEvent($I, 'AdminProductsController', 'deny_permission', 'audit');
        $this->fixture->permissions('AdminProducts', ['view' => 1, 'edit' => 1]);
        $request['active'] = 'true';
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
        $I->seeResponseCodeIs(200);
        $I->assertSame(1, $this->imageAssociationCount($this->fixture->shopA));
    }

    public function testForgedProductSaveDoesNotDeletePaidDownloadInObserve(FunctionalTester $I)
    {
        $this->fixture->permissions('AdminProducts', ['view' => 1]);
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $before = $this->fixture->snapshot();
        foreach (['audit', 'core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            foreach (['', 'invalid', $I->getAdminTokenForEmployee('AdminProducts', $this->fixture->employee->id)] as $token) {
                $I->amOnPage('/admin-dev/index.php?controller=AdminProducts&submitAddproduct=1&type_product=0'
                    .'&id_product='.(int)$this->fixture->product->id.'&token='.$token);
                $I->assertSame($before, $this->fixture->snapshot());
            }
        }
    }

    public function testTypeChangeRequiresEverySharingShopAndAuthorizedSaveStillWorks(FunctionalTester $I)
    {
        $this->setMode('core_strict');
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminProducts', $this->fixture->employee->id);
        $request = $this->productSaveRequest();
        $before = $this->fixture->snapshot();
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
        $I->seeResponseCodeIs(403);
        $I->assertSame($before, $this->fixture->snapshot());
        $this->fixture->employeeShops([$this->fixture->shopA, $this->fixture->shopB]);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $request);
        $I->seeResponseCodeIs(200);
        $I->assertFileDoesNotExist($this->fixture->downloadPath);
        $I->assertSame(0, (int)\ProductDownload::getIdFromIdProduct((int)$this->fixture->product->id));
        $I->assertSame(\Product::PTYPE_SIMPLE, (new \Product((int)$this->fixture->product->id))->getType());
    }

    public function testObserveAllowsSharedProductSaveAndRecordsShopDenial(FunctionalTester $I)
    {
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminProducts', $this->fixture->employee->id);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $this->productSaveRequest());
        $I->seeResponseCodeIs(200);
        $I->assertFileDoesNotExist($this->fixture->downloadPath);
        $I->assertSame(\Product::PTYPE_SIMPLE, (new \Product((int)$this->fixture->product->id))->getType());
        $this->assertPolicyEvent($I, 'AdminProductsController', 'deny_scope', 'audit');
    }

    public function testStaleProtectionFingerprintUsesObserveForAddedShopChecks(FunctionalTester $I)
    {
        $this->setMode('core_strict');
        \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT, 'outdated');
        $I->assertSame('audit', (new AdminAuthorizationMode())->getEffectiveMode());
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminProducts', $this->fixture->employee->id);
        $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, [
            'ajax' => 1, 'action' => 'UpdateProductImageShopAsso', 'active' => 'false',
            'id_product' => $this->fixture->product->id, 'id_image' => $this->fixture->image->id, 'id_shop' => $this->fixture->shopB,
        ]);
        $I->seeResponseCodeIs(200);
        $I->assertSame(0, $this->imageAssociationCount($this->fixture->shopB));
        $this->assertPolicyEvent($I, 'AdminProductsController', 'deny_scope_unresolved', 'audit');
    }

    public function testMutationIntegrityRemainsMandatoryInEveryMode(FunctionalTester $I)
    {
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $token = $I->getAdminTokenForEmployee('AdminProducts', $this->fixture->employee->id);
        $request = [
            'ajax' => 1, 'action' => 'UpdateProductImageShopAsso', 'active' => 'false',
            'id_product' => $this->fixture->product->id, 'id_image' => $this->fixture->image->id, 'id_shop' => $this->fixture->shopA,
        ];
        $before = $this->fixture->snapshot();
        foreach (['audit', 'core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $I->amOnPage('/admin-dev/index.php?controller=AdminProducts&token='.$token.'&'.http_build_query($request));
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $this->fixture->snapshot());
            $invalidParent = $request;
            $invalidParent['id_product'] = (int)$this->fixture->product->id + 1000000;
            $I->sendAjaxPostRequest('/admin-dev/index.php?controller=AdminProducts&token='.$token, $invalidParent);
            $I->seeResponseCodeIs(403);
            $I->assertSame($before, $this->fixture->snapshot());
        }
    }

    public function testFilemanagerRejectsGetAndWrongTokensBeforeMutatingFiles(FunctionalTester $I)
    {
        $folder = $this->mediaFolder();
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $before = $this->fixture->snapshot();
        $request = ['action' => 'delete_folder', 'path' => $folder, 'path_thumb' => $folder];
        foreach (['audit', 'core_strict', 'strict'] as $mode) {
            $this->setMode($mode);
            $I->amOnPage('/admin-dev/filemanager/execute.php?'.http_build_query($request));
            $I->seeResponseCodeIs(403);
            $I->assertFileExists(_PS_IMG_DIR_.'cms/'.$folder.'/fixture.png');
            foreach (['', 'invalid', \Tools::getAdminToken('AdminFileManager1')] as $token) {
                $I->sendAjaxPostRequest('/admin-dev/filemanager/execute.php', $request + ['token' => $token]);
                $I->seeResponseCodeIs(403);
                $I->assertFileExists(_PS_IMG_DIR_.'cms/'.$folder.'/fixture.png');
            }
        }
        foreach (['delete_file', 'rename_file', 'duplicate_file', 'create_folder'] as $action) {
            $I->sendAjaxPostRequest('/admin-dev/filemanager/execute.php', [
                'action' => $action, 'path' => $folder.'/fixture.png', 'path_thumb' => $folder.'/fixture.png', 'name' => 'denied',
            ]);
            $I->seeResponseCodeIs(403);
            $I->assertFileExists(_PS_IMG_DIR_.'cms/'.$folder.'/fixture.png');
        }
        $I->sendAjaxPostRequest('/admin-dev/filemanager/upload.php', ['path' => $folder, 'path_thumb' => $folder]);
        $I->seeResponseCodeIs(403);
        $I->assertSame($before, $this->fixture->snapshot());
    }

    public function testValidFilemanagerTokenAllowsNormalDeletion(FunctionalTester $I)
    {
        $folder = $this->mediaFolder();
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $I->amOnPage('/admin-dev/filemanager/dialog.php');
        $I->seeResponseCodeIs(200);
        $token = $I->grabValueFrom('input[name="token"]');
        $I->assertSame(AdminFileManagerAuthorization::getToken(), $token);
        $I->sendAjaxPostRequest('/admin-dev/filemanager/execute.php', [
            'action' => 'delete_folder', 'path' => $folder, 'path_thumb' => $folder, 'token' => $token,
        ]);
        $I->seeResponseCodeIs(200);
        $I->assertDirectoryDoesNotExist(_PS_IMG_DIR_.'cms/'.$folder);
    }

    public function testArchiveExtractionUsesTheSameTokenBoundary(FunctionalTester $I)
    {
        $folder = $this->mediaFolder();
        $archivePath = _PS_IMG_DIR_.'cms/'.$folder.'/fixture.zip';
        $this->fixture->trackFile($archivePath);
        $this->fixture->trackFile(_PS_IMG_DIR_.'cms/'.$folder.'/extracted.png');
        $zip = new \ZipArchive();
        $I->assertTrue($zip->open($archivePath, \ZipArchive::CREATE));
        $zip->addFromString('extracted.png', 'extraction regression bytes');
        $zip->close();
        $this->fixture->writeFile($archivePath, file_get_contents($archivePath));
        $I->amLoggedInToBackOfficeAs($this->fixture->employee->email, $this->fixture->password);
        $request = ['action' => 'extract', 'path' => $folder.'/fixture.zip'];
        $I->amOnPage('/admin-dev/filemanager/ajax_calls.php?'.http_build_query($request));
        $I->seeResponseCodeIs(403);
        $I->sendAjaxPostRequest('/admin-dev/filemanager/ajax_calls.php', $request);
        $I->seeResponseCodeIs(403);
        $I->assertFileDoesNotExist(_PS_IMG_DIR_.'cms/'.$folder.'/extracted.png');
        $I->sendAjaxPostRequest('/admin-dev/filemanager/ajax_calls.php', $request + ['token' => AdminFileManagerAuthorization::getToken()]);
        $I->seeResponseCodeIs(200);
        $path = _PS_IMG_DIR_.'cms/'.$folder.'/extracted.png';
        $I->assertSame('extraction regression bytes', file_get_contents($path));
        $this->fixture->writeFile($path, file_get_contents($path));
        $zip = new \ZipArchive();
        $I->assertTrue($zip->open($archivePath, \ZipArchive::OVERWRITE));
        $zip->addFromString('safe.png', 'must not be extracted');
        $escaped = $this->fixture->tag.'-escape.png';
        $zip->addFromString('../'.$escaped, 'must not escape the folder');
        $zip->close();
        $this->fixture->trackFile(_PS_IMG_DIR_.'cms/'.$escaped);
        $this->fixture->trackFile(_PS_IMG_DIR_.'cms/'.$folder.'/safe.png');
        $I->sendAjaxPostRequest('/admin-dev/filemanager/ajax_calls.php', $request + ['token' => AdminFileManagerAuthorization::getToken()]);
        $I->seeResponseCodeIs(403);
        $I->assertFileDoesNotExist(_PS_IMG_DIR_.'cms/'.$escaped);
        $I->assertFileDoesNotExist(_PS_IMG_DIR_.'cms/'.$folder.'/safe.png');
    }

    private function productSaveRequest(): array
    {
        $request = [
            'id_product' => $this->fixture->product->id, 'submitAddproduct' => 1, 'type_product' => 0, 'is_virtual' => 0,
            'id_category_default' => $this->fixture->product->id_category_default,
            'categoryBox' => [(int)$this->fixture->product->id_category_default],
            'price' => '10', 'reference' => $this->fixture->tag,
        ];
        foreach (\Language::getIDs(false) as $language) {
            $request['name_'.$language] = $this->fixture->tag;
            $request['link_rewrite_'.$language] = $this->fixture->tag;
        }
        return $request;
    }

    private function assertPolicyEvent(FunctionalTester $I, string $controller, string $reason, string $mode): void
    {
        $events = \Db::getInstance()->executeS('SELECT event FROM `'._DB_PREFIX_.'admin_authorization_event` WHERE id_employee='.(int)$this->fixture->employee->id
            ." AND controller='".pSQL($controller)."' AND reason='".pSQL($reason)."' AND mode='".pSQL($mode)."'");
        $I->assertNotEmpty($events);
        if ($mode === 'audit') {
            $I->assertContains('legacy_fallback', array_column($events, 'event'));
        }
    }

    private function setMode(string $mode): void
    {
        \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_MODE, $mode);
        \Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT, AdminOperationPolicyRegistry::getFingerprint());
    }

    private function mediaFolder(): string
    {
        $folder = $this->fixture->tag;
        foreach (['cms/', 'tmp/cms/'] as $base) {
            $parent = _PS_IMG_DIR_.$base;
            if (!is_dir($parent)) { mkdir($parent, 0777, true); }
            $directory = $parent.$folder;
            mkdir($directory);
            $this->directories[] = $directory;
            $image = imagecreatetruecolor(1, 1);
            ob_start();
            imagepng($image);
            $contents = ob_get_clean();
            imagedestroy($image);
            $this->fixture->writeFile($directory.'/fixture.png', $contents);
        }
        return $folder;
    }

    private function imageAssociationCount(int $shop): int
    {
        return (int)\Db::getInstance()->getValue('SELECT COUNT(*) FROM `'._DB_PREFIX_.'image_shop` WHERE id_image='.(int)$this->fixture->image->id.' AND id_shop='.$shop);
    }
}
