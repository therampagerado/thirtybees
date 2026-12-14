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

/**
 * Runtime proof for the staged authorization boundary.
 *
 * Every fixture is created in the configured test database and removed in a
 * finally block. Run this suite only against a disposable test installation.
 */
class AdminAuthorizationRuntimeCest
{
    /** @return void */
    public function testRestrictedProfileSeparatesPermissionsAndLeavesNoSideEffects(FunctionalTester $I)
    {
        $mode = $this->enableCoreProtection();
        $shopId = (int)\Configuration::get('PS_SHOP_DEFAULT');
        $fixture = $this->createEmployeeFixture(
            $shopId,
            [
                'AdminDashboard' => ['view' => 1],
                'AdminCountries' => ['view' => 1],
                'AdminCustomers' => ['view' => 1],
            ]
        );
        $customer = $this->createCustomerFixture($shopId);
        $addEmail = 'authz-add-'.bin2hex(random_bytes(6)).'@example.invalid';
        $originalMode = AdminRequestAuthorizer::MODE_CORE_STRICT;

        try {
            $I->amLoggedInToBackOfficeAs($fixture['email'], $fixture['password']);

            $endpointToken = $I->getAdminTokenForEmployee('AdminEndpoint', $fixture['employeeId']);
            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminEndpoint&ajax=1&action=CountryZones&token='.$endpointToken
            );
            $I->seeResponseCodeIs(200);
            $I->see('hasError');

            $customerToken = $I->getAdminTokenForEmployee('AdminCustomers', $fixture['employeeId']);
            $note = 'authorization-denied-'.bin2hex(random_bytes(4));

            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminCustomers&ajax=1&action=updateCustomerNote'
                .'&id_customer='.(int)$customer['id'].'&note='.rawurlencode($note).'&token=invalid'
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame('', (string)$this->customerValue($customer['id'], 'note'));

            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminCustomers&ajax=1&action=updateCustomerNote'
                .'&id_customer='.(int)$customer['id'].'&note='.rawurlencode($note).'&token='.$customerToken
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame('', (string)$this->customerValue($customer['id'], 'note'));

            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminCustomers&action=save&firstname=Denied&lastname=Create'
                .'&email='.rawurlencode($addEmail).'&passwd=DeniedPass123&id_default_group=1&token='.$customerToken
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame(0, $this->customerCountByEmail($addEmail));

            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminCustomers&action=delete&id_customer='.(int)$customer['id']
                .'&token='.$customerToken
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame('0', (string)$this->customerValue($customer['id'], 'deleted'));

            $authorizationToken = $I->getAdminTokenForEmployee(
                'AdminAuthorization',
                $fixture['employeeId']
            );
            $I->sendAjaxPostRequest(
                '/admin-dev/index.php?controller=AdminAuthorization&token='.$authorizationToken,
                [
                    'submitAdminAuthorizationMode' => '1',
                    'authorizationMode' => AdminRequestAuthorizer::MODE_AUDIT,
                    'confirmAuthorizationMode' => '1',
                ]
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame(
                $originalMode,
                (string)\Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE)
            );

            $this->assertAuthorizationEvent(
                $I,
                $fixture['employeeId'],
                'AdminCustomersController',
                'ajax:updatecustomernote',
                'deny_token'
            );
            $this->assertAuthorizationEvent(
                $I,
                $fixture['employeeId'],
                'AdminCustomersController',
                'ajax:updatecustomernote',
                'deny_permission'
            );
        } finally {
            $this->deleteCustomerFixture($customer['id']);
            \Db::getInstance()->delete('customer', "`email` = '".pSQL($addEmail)."'");
            $this->deleteEmployeeFixture($fixture);
            $this->restoreMode($mode);
        }
    }

    /** @return void */
    public function testAuthorizedEditorRetainsExpectedBehavior(FunctionalTester $I)
    {
        $mode = $this->enableCoreProtection();
        $shopId = (int)\Configuration::get('PS_SHOP_DEFAULT');
        $fixture = $this->createEmployeeFixture(
            $shopId,
            [
                'AdminDashboard' => ['view' => 1],
                'AdminCustomers' => ['view' => 1, 'edit' => 1],
            ]
        );
        $customer = $this->createCustomerFixture($shopId);

        try {
            $I->amLoggedInToBackOfficeAs($fixture['email'], $fixture['password']);
            $token = $I->getAdminTokenForEmployee('AdminCustomers', $fixture['employeeId']);
            $note = 'authorization-editor-'.bin2hex(random_bytes(4));

            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminCustomers&ajax=1&action=updateCustomerNote'
                .'&id_customer='.(int)$customer['id'].'&note='.rawurlencode($note).'&token='.$token
            );

            $I->seeResponseCodeIs(200);
            $I->see('ok');
            $I->assertSame($note, (string)$this->customerValue($customer['id'], 'note'));
        } finally {
            $this->deleteCustomerFixture($customer['id']);
            $this->deleteEmployeeFixture($fixture);
            $this->restoreMode($mode);
        }
    }

    /** @return void */
    public function testNormalProductSaveFormContextIsNotAmbiguous(FunctionalTester $I)
    {
        $mode = $this->enableCoreProtection();
        $shopId = (int)\Configuration::get('PS_SHOP_DEFAULT');
        $fixture = $this->createEmployeeFixture(
            $shopId,
            [
                'AdminDashboard' => ['view' => 1],
                'AdminProducts' => ['view' => 1],
            ]
        );
        $productId = $this->findProductImageFixture($shopId)['productId'];
        $before = \Db::readOnly()->getRow(
            'SELECT * FROM `'._DB_PREFIX_.'product` WHERE `id_product` = '.(int)$productId
        );

        try {
            $I->amLoggedInToBackOfficeAs($fixture['email'], $fixture['password']);
            $token = $I->getAdminTokenForEmployee('AdminProducts', $fixture['employeeId']);
            $I->sendAjaxPostRequest(
                '/admin-dev/index.php?controller=AdminProducts&updateproduct=1'
                .'&id_product='.(int)$productId.'&token='.$token,
                ['submitAddproduct' => '1']
            );

            $I->seeResponseCodeIs(403);
            $I->see('deny_permission');
            $I->assertSame(
                $before,
                \Db::readOnly()->getRow(
                    'SELECT * FROM `'._DB_PREFIX_.'product` WHERE `id_product` = '.(int)$productId
                )
            );
            $this->assertAuthorizationEvent(
                $I,
                $fixture['employeeId'],
                'AdminProductsController',
                'process:save',
                'deny_permission'
            );
            $ambiguous = (int)\Db::readOnly()->getValue(
                'SELECT COUNT(*) FROM `'._DB_PREFIX_.'admin_authorization_event` '
                .'WHERE `id_employee` = '.(int)$fixture['employeeId'].' '
                ."AND `controller` = 'AdminProductsController' "
                ."AND `operation` = 'process:save' "
                ."AND `reason` = 'deny_ambiguous_request'"
            );
            $I->assertSame(0, $ambiguous);
        } finally {
            $this->deleteEmployeeFixture($fixture);
            $this->restoreMode($mode);
        }
    }

    /** @return void */
    public function testCrossShopObjectsAndFilesAreDeniedBeforeSideEffects(FunctionalTester $I)
    {
        $mode = $this->enableCoreProtection();
        $baseShopId = (int)\Configuration::get('PS_SHOP_DEFAULT');
        $isolatedShopId = $this->createIsolatedShop($baseShopId);
        $fixture = $this->createEmployeeFixture(
            $isolatedShopId,
            [
                'AdminDashboard' => ['view' => 1],
                'AdminProducts' => ['view' => 1, 'add' => 1, 'edit' => 1, 'delete' => 1],
                'AdminOrders' => ['view' => 1],
                'AdminCarts' => ['view' => 1],
            ]
        );
        $productImage = $this->findProductImageFixture($baseShopId);
        $orderId = (int)\Db::readOnly()->getValue(
            'SELECT MIN(`id_order`) FROM `'._DB_PREFIX_.'orders` WHERE `id_shop` = '.(int)$baseShopId
        );
        if ($orderId <= 0) {
            throw new \RuntimeException('The authorization runtime suite requires one fixture order');
        }
        $download = $this->createProductDownloadFixture($productImage['productId']);
        $customization = $this->createCustomizationFixture($baseShopId, $productImage['productId']);
        $imageHash = is_file($productImage['path']) ? hash_file('sha256', $productImage['path']) : null;
        $downloadHash = hash_file('sha256', $download['path']);
        $customizationHash = hash_file('sha256', $customization['path']);

        try {
            $I->assertNotSame($baseShopId, $isolatedShopId);
            $I->assertSame(
                [$isolatedShopId],
                array_map(
                    'intval',
                    array_column(
                        \Db::readOnly()->getArray(
                            'SELECT `id_shop` FROM `'._DB_PREFIX_.'employee_shop` '
                            .'WHERE `id_employee` = '.(int)$fixture['employeeId'].' ORDER BY `id_shop`'
                        ),
                        'id_shop'
                    )
                )
            );
            $I->assertSame(
                0,
                (int)\Db::readOnly()->getValue(
                    'SELECT COUNT(*) FROM `'._DB_PREFIX_.'product_shop` '
                    .'WHERE `id_product` = '.(int)$productImage['productId'].' '
                    .'AND `id_shop` = '.(int)$isolatedShopId
                )
            );

            $I->amLoggedInToBackOfficeAs($fixture['email'], $fixture['password']);
            $dashboardToken = $I->getAdminTokenForEmployee('AdminDashboard', $fixture['employeeId']);
            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminDashboard&setShopContext=all&token='.$dashboardToken
            );

            $productsToken = $I->getAdminTokenForEmployee('AdminProducts', $fixture['employeeId']);
            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminProducts&ajax=1&action=checkProductName'
                .'&id_product='.(int)$productImage['productId'].'&token='.$productsToken
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame(
                1,
                (int)\Db::readOnly()->getValue(
                    'SELECT COUNT(*) FROM `'._DB_PREFIX_.'product` WHERE `id_product` = '
                    .(int)$productImage['productId']
                )
            );

            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminProducts&ajax=1&action=deleteProductImage'
                .'&id_product='.(int)$productImage['productId'].'&id_image='.(int)$productImage['imageId']
                .'&token='.$productsToken
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame(
                1,
                (int)\Db::readOnly()->getValue(
                    'SELECT COUNT(*) FROM `'._DB_PREFIX_.'image` WHERE `id_image` = '
                    .(int)$productImage['imageId']
                )
            );
            if ($imageHash !== null) {
                $I->assertSame($imageHash, hash_file('sha256', $productImage['path']));
            }

            $pdfToken = $I->getAdminTokenForEmployee('AdminPdf', $fixture['employeeId']);
            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminPdf&submitAction=generateInvoicePDF&id_order='.(int)$orderId
                .'&token='.$pdfToken
            );
            $I->seeResponseCodeIs(403);
            $I->assertSame(
                1,
                (int)\Db::readOnly()->getValue(
                    'SELECT COUNT(*) FROM `'._DB_PREFIX_.'orders` WHERE `id_order` = '.(int)$orderId
                )
            );

            $endpointToken = $I->getAdminTokenForEmployee('AdminEndpoint', $fixture['employeeId']);
            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminEndpoint&action=DownloadProductFile'
                .'&id_product_download='.(int)$download['id'].'&token='.$endpointToken
            );
            $I->seeResponseCodeIs(403);
            $I->see('deny_scope');
            $I->assertSame($downloadHash, hash_file('sha256', $download['path']));

            $I->amOnPage(
                '/admin-dev/index.php?controller=AdminEndpoint&action=DownloadCartCustomization'
                .'&id_cart='.(int)$customization['cartId']
                .'&id_customization='.(int)$customization['customizationId']
                .'&customization_index=0&token='.$endpointToken
            );
            $I->seeResponseCodeIs(403);
            $I->see('deny_scope');
            $I->assertSame($customizationHash, hash_file('sha256', $customization['path']));
        } finally {
            $this->deleteCustomizationFixture($customization);
            $this->deleteProductDownloadFixture($download);
            $this->deleteEmployeeFixture($fixture);
            $this->deleteIsolatedShop($isolatedShopId);
            $this->restoreMode($mode);
        }
    }

    private function enableCoreProtection(): array
    {
        $state = [
            'mode' => \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_MODE),
            'fingerprint' => \Configuration::getGlobalValue(AdminAuthorizationMode::CONFIG_FINGERPRINT),
        ];
        \Configuration::updateGlobalValue(
            AdminAuthorizationMode::CONFIG_MODE,
            AdminRequestAuthorizer::MODE_CORE_STRICT
        );
        \Configuration::updateGlobalValue(
            AdminAuthorizationMode::CONFIG_FINGERPRINT,
            AdminOperationPolicyRegistry::getFingerprint()
        );
        return $state;
    }

    /** @return void */
    private function restoreMode(array $state)
    {
        \Configuration::updateGlobalValue(
            AdminAuthorizationMode::CONFIG_MODE,
            $state['mode'] ?: AdminRequestAuthorizer::MODE_AUDIT
        );
        \Configuration::updateGlobalValue(
            AdminAuthorizationMode::CONFIG_FINGERPRINT,
            $state['fingerprint'] ?: AdminOperationPolicyRegistry::getFingerprint()
        );
    }

    private function createEmployeeFixture(int $shopId, array $permissions): array
    {
        $suffix = bin2hex(random_bytes(6));
        $profile = new \Profile();
        $profile->name = [];
        foreach (\Language::getIDs(false) as $languageId) {
            $profile->name[(int)$languageId] = 'Authorization runtime '.$suffix;
        }
        if (!$profile->add()) {
            throw new \RuntimeException('Failed to create authorization test profile');
        }

        foreach ($permissions as $controller => $levels) {
            $tabId = (int)\Tab::getIdFromClassName($controller);
            if ($tabId <= 0) {
                throw new \RuntimeException('Missing tab for '.$controller);
            }
            $values = array_merge(['view' => 0, 'add' => 0, 'edit' => 0, 'delete' => 0], $levels);
            \Db::getInstance()->update(
                'access',
                [
                    'view' => (int)$values['view'],
                    'add' => (int)$values['add'],
                    'edit' => (int)$values['edit'],
                    'delete' => (int)$values['delete'],
                ],
                '`id_profile` = '.(int)$profile->id.' AND `id_tab` = '.(int)$tabId
            );
        }
        \Profile::invalidateCache((int)$profile->id);

        $password = 'Authz-'.bin2hex(random_bytes(8));
        $employee = new \Employee();
        $employee->id_profile = (int)$profile->id;
        $employee->id_lang = (int)\Configuration::get('PS_LANG_DEFAULT');
        $employee->lastname = 'Runtime';
        $employee->firstname = 'Authorization';
        $employee->email = 'authz-'.$suffix.'@example.invalid';
        $employee->passwd = \Tools::hash($password);
        $employee->default_tab = (int)\Tab::getIdFromClassName('AdminDashboard');
        $employee->bo_theme = 'default';
        $employee->bo_menu = 1;
        $employee->active = 1;
        $employee->optin = 0;
        if (!$employee->add()) {
            throw new \RuntimeException('Failed to create authorization test employee');
        }
        // ObjectModel::add() associates a multishop object with the current
        // shop. Replace that implicit row so this fixture has exactly the shop
        // authority requested by the test.
        \Db::getInstance()->delete('employee_shop', '`id_employee` = '.(int)$employee->id);
        if (!$employee->associateTo([$shopId])) {
            throw new \RuntimeException('Failed to scope authorization test employee');
        }

        return [
            'employeeId' => (int)$employee->id,
            'profileId' => (int)$profile->id,
            'email' => (string)$employee->email,
            'password' => $password,
        ];
    }

    /** @return void */
    private function deleteEmployeeFixture(array $fixture)
    {
        if (!empty($fixture['employeeId'])) {
            \Db::getInstance()->delete(
                'admin_authorization_event',
                '`id_employee` = '.(int)$fixture['employeeId']
            );
            $employee = new \Employee((int)$fixture['employeeId']);
            if (\Validate::isLoadedObject($employee)) {
                $employee->delete();
            }
            \Db::getInstance()->delete('employee_shop', '`id_employee` = '.(int)$fixture['employeeId']);
        }
        if (!empty($fixture['profileId'])) {
            $profile = new \Profile((int)$fixture['profileId']);
            if (\Validate::isLoadedObject($profile)) {
                $profile->delete();
            }
            \Profile::invalidateCache((int)$fixture['profileId']);
        }
    }

    private function createCustomerFixture(int $shopId): array
    {
        $shop = new \Shop($shopId);
        $customer = new \Customer();
        $customer->id_shop = $shopId;
        $customer->id_shop_group = (int)$shop->id_shop_group;
        $customer->id_lang = (int)\Configuration::get('PS_LANG_DEFAULT');
        $customer->id_default_group = (int)\Configuration::get('PS_CUSTOMER_GROUP');
        $customer->firstname = 'Authorization';
        $customer->lastname = 'Runtime';
        $customer->email = 'authz-customer-'.bin2hex(random_bytes(6)).'@example.invalid';
        $customer->passwd = \Tools::hash('Customer-'.bin2hex(random_bytes(6)));
        $customer->active = 1;
        $customer->newsletter = 0;
        $customer->optin = 0;
        $customer->note = '';
        if (!$customer->add()) {
            throw new \RuntimeException('Failed to create authorization test customer');
        }
        return ['id' => (int)$customer->id];
    }

    /** @return void */
    private function deleteCustomerFixture(int $customerId)
    {
        \Db::getInstance()->delete('customer_group', '`id_customer` = '.(int)$customerId);
        \Db::getInstance()->delete('customer', '`id_customer` = '.(int)$customerId);
    }

    private function customerValue(int $customerId, string $field)
    {
        if (!in_array($field, ['note', 'deleted'], true)) {
            throw new \InvalidArgumentException('Unsupported customer fixture field');
        }
        return \Db::readOnly()->getValue(
            'SELECT `'.bqSQL($field).'` FROM `'._DB_PREFIX_.'customer` WHERE `id_customer` = '.(int)$customerId
        );
    }

    private function customerCountByEmail(string $email): int
    {
        return (int)\Db::readOnly()->getValue(
            'SELECT COUNT(*) FROM `'._DB_PREFIX_.'customer` WHERE `email` = \''.pSQL($email).'\''
        );
    }

    private function createIsolatedShop(int $baseShopId): int
    {
        $base = \Db::readOnly()->getRow(
            'SELECT `id_shop_group`, `id_category`, `id_theme` FROM `'._DB_PREFIX_.'shop` '
            .'WHERE `id_shop` = '.(int)$baseShopId
        );
        if (!$base || !\Db::getInstance()->insert(
            'shop',
            [
                'id_shop_group' => (int)$base['id_shop_group'],
                'name' => 'Authorization isolated '.bin2hex(random_bytes(4)),
                'id_category' => (int)$base['id_category'],
                'id_theme' => (int)$base['id_theme'],
                'active' => 1,
                'deleted' => 0,
            ]
        )) {
            throw new \RuntimeException('Failed to create isolated authorization shop');
        }
        $shopId = (int)\Db::getInstance()->Insert_ID();
        \Shop::cacheShops(true);
        return $shopId;
    }

    /** @return void */
    private function deleteIsolatedShop(int $shopId)
    {
        \Db::getInstance()->delete('shop', '`id_shop` = '.(int)$shopId);
        \Shop::cacheShops(true);
    }

    private function findProductImageFixture(int $shopId): array
    {
        $rows = \Db::readOnly()->getArray(
            'SELECT i.`id_image`, i.`id_product` FROM `'._DB_PREFIX_.'image` i '
            .'INNER JOIN `'._DB_PREFIX_.'product_shop` ps ON ps.`id_product` = i.`id_product` '
            .'LEFT JOIN `'._DB_PREFIX_.'product_download` pd ON pd.`id_product` = i.`id_product` '
            .'WHERE ps.`id_shop` = '.(int)$shopId.' AND pd.`id_product_download` IS NULL '
            .'ORDER BY i.`id_image` ASC LIMIT 100'
        );
        if (!$rows) {
            throw new \RuntimeException('The authorization runtime suite requires one product image fixture');
        }

        foreach ($rows as $row) {
            $image = new \Image((int)$row['id_image']);
            $path = _PS_PROD_IMG_DIR_.$image->getExistingImgPath().'.jpg';
            if (is_file($path)) {
                return [
                    'imageId' => (int)$row['id_image'],
                    'productId' => (int)$row['id_product'],
                    'path' => $path,
                ];
            }
        }
        $first = reset($rows);
        return [
            'imageId' => (int)$first['id_image'],
            'productId' => (int)$first['id_product'],
            'path' => '',
        ];
    }

    private function createProductDownloadFixture(int $productId): array
    {
        $filename = sha1('authorization-download-'.bin2hex(random_bytes(8)));
        $path = _PS_DOWNLOAD_DIR_.$filename;
        if (file_put_contents($path, 'authorization download fixture') === false) {
            throw new \RuntimeException('Failed to create product download fixture file');
        }
        $download = new \ProductDownload();
        $download->id_product = $productId;
        $download->display_filename = 'authorization-fixture.bin';
        $download->filename = $filename;
        $download->date_add = date('Y-m-d H:i:s');
        $download->date_expiration = '0000-00-00 00:00:00';
        $download->nb_days_accessible = 0;
        $download->nb_downloadable = 1;
        $download->active = 1;
        if (!$download->add()) {
            @unlink($path);
            throw new \RuntimeException('Failed to create product download fixture');
        }
        return ['id' => (int)$download->id, 'path' => $path];
    }

    /** @return void */
    private function deleteProductDownloadFixture(array $fixture)
    {
        if (!empty($fixture['id'])) {
            \Db::getInstance()->delete(
                'product_download',
                '`id_product_download` = '.(int)$fixture['id']
            );
        }
        if (!empty($fixture['path']) && is_file($fixture['path'])) {
            unlink($fixture['path']);
        }
    }

    private function createCustomizationFixture(int $shopId, int $productId): array
    {
        $shop = new \Shop($shopId);
        $cart = new \Cart();
        $cart->id_shop = $shopId;
        $cart->id_shop_group = (int)$shop->id_shop_group;
        $cart->id_lang = (int)\Configuration::get('PS_LANG_DEFAULT');
        $cart->id_currency = (int)\Configuration::get('PS_CURRENCY_DEFAULT');
        $cart->id_customer = 0;
        $cart->secure_key = md5('authorization-cart-'.bin2hex(random_bytes(6)));
        if (!$cart->add()) {
            throw new \RuntimeException('Failed to create customization cart fixture');
        }

        $customization = new \Customization();
        $customization->id_cart = (int)$cart->id;
        $customization->id_product = $productId;
        $customization->id_product_attribute = 0;
        $customization->id_address_delivery = 0;
        $customization->quantity = 1;
        $customization->quantity_refunded = 0;
        $customization->quantity_returned = 0;
        $customization->in_cart = 1;
        if (!$customization->add()) {
            $cart->delete();
            throw new \RuntimeException('Failed to create customization fixture');
        }

        $value = md5('authorization-customization-'.bin2hex(random_bytes(8)));
        $path = _PS_UPLOAD_DIR_.$value;
        if (file_put_contents($path, 'authorization customization fixture') === false
            || !\Db::getInstance()->insert(
                'customized_data',
                [
                    'id_customization' => (int)$customization->id,
                    'type' => (int)\Product::CUSTOMIZE_FILE,
                    'index' => 0,
                    'value' => $value,
                ]
            )
        ) {
            @unlink($path);
            $customization->delete();
            $cart->delete();
            throw new \RuntimeException('Failed to create customization data fixture');
        }

        return [
            'cartId' => (int)$cart->id,
            'customizationId' => (int)$customization->id,
            'path' => $path,
        ];
    }

    /** @return void */
    private function deleteCustomizationFixture(array $fixture)
    {
        if (!empty($fixture['customizationId'])) {
            \Db::getInstance()->delete(
                'customized_data',
                '`id_customization` = '.(int)$fixture['customizationId']
            );
            \Db::getInstance()->delete(
                'customization',
                '`id_customization` = '.(int)$fixture['customizationId']
            );
        }
        if (!empty($fixture['cartId'])) {
            \Db::getInstance()->delete('cart', '`id_cart` = '.(int)$fixture['cartId']);
        }
        if (!empty($fixture['path']) && is_file($fixture['path'])) {
            unlink($fixture['path']);
        }
    }

    /** @return void */
    private function assertAuthorizationEvent(
        FunctionalTester $I,
        int $employeeId,
        string $controller,
        string $operation,
        string $reason
    ) {
        $count = (int)\Db::readOnly()->getValue(
            'SELECT COUNT(*) FROM `'._DB_PREFIX_.'admin_authorization_event` '
            .'WHERE `policy_fingerprint` = \''.pSQL(AdminOperationPolicyRegistry::getFingerprint()).'\' '
            .'AND `id_employee` = '.(int)$employeeId.' '
            .'AND `controller` = \''.pSQL($controller).'\' '
            .'AND `operation` = \''.pSQL($operation).'\' '
            .'AND `reason` = \''.pSQL($reason).'\''
        );
        $I->assertGreaterThan(0, $count);
    }
}
