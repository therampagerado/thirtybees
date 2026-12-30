<?php
namespace Tests\Support\Tools;

/** Real shop/model fixtures shared by the Integration and Functional suites. */
class AdminSecurityFixtures
{
    public $tag;
    public $shopA;
    public $shopB;
    public $employee;
    public $password;
    public $profile;
    public $product;
    public $image;
    public $customerA;
    public $customerB;
    public $download;
    public $downloadPath;
    private $groupId;
    private $savedContext;
    private $savedStatics = [];
    private $templateDirectories;
    private $files = [];
    private $warehouseIds = [];

    public function __construct()
    {
        if (!defined('_PS_ADMIN_DIR_')) { define('_PS_ADMIN_DIR_', _PS_ROOT_DIR_.'/admin-dev'); }
        if (!defined('_PS_BO_ALL_THEMES_DIR_')) { define('_PS_BO_ALL_THEMES_DIR_', _PS_ADMIN_DIR_.'/themes/'); }
        $context = \Context::getContext();
        $this->savedContext = [$context->shop, $context->employee, $context->controller];
        $this->templateDirectories = $context->smarty->getTemplateDir();
        foreach ([
            [\Shop::class, 'shops'], [\Shop::class, 'context'],
            [\Shop::class, 'context_id_shop'], [\Shop::class, 'context_id_shop_group'],
            [\ObjectModel::class, 'cache_objects'],
        ] as [$class, $name]) {
            $property = (new \ReflectionClass($class))->getProperty($name);
            $property->setAccessible(true);
            $this->savedStatics[] = [$property, $property->getValue()];
            if ($name === 'cache_objects') { $property->setValue(null, false); }
        }
        $this->tag = 'bo-sec-'.bin2hex(random_bytes(6));
        try {
            $this->shopA = (int)\Configuration::get('PS_SHOP_DEFAULT');
            \Shop::setContext(\Shop::CONTEXT_SHOP, $this->shopA);
            $context->shop = new \Shop($this->shopA);
            $context->employee = null;
            $context->controller = null;
            $db = \Db::getInstance();
            $db->insert('shop_group', [
                'name' => $this->tag, 'share_customer' => 0, 'share_order' => 0, 'share_stock' => 0,
                'active' => 1, 'deleted' => 0,
            ]);
            $this->groupId = (int)$db->Insert_ID();
            $db->insert('shop', [
                'name' => $this->tag, 'id_shop_group' => $this->groupId,
                'id_theme' => $context->shop->id_theme, 'id_category' => $context->shop->id_category,
                'active' => 1, 'deleted' => 0,
            ]);
            $this->shopB = (int)$db->Insert_ID();
            $db->insert('shop_url', [
                'id_shop' => $this->shopB, 'domain' => 'localhost', 'domain_ssl' => 'localhost',
                'physical_uri' => '/', 'virtual_uri' => $this->tag.'/', 'main' => 1, 'active' => 1,
            ]);
            foreach (\Language::getIDs(false) as $language) {
                $db->insert('lang_shop', ['id_lang' => $language, 'id_shop' => $this->shopB]);
            }
            \Shop::cacheShops(true);
            $this->profile = new \Profile();
            $this->profile->name = array_fill_keys(\Language::getIDs(false), $this->tag);
            $this->must($this->profile->add());
            foreach (['AdminDashboard', 'AdminImport', 'AdminProducts', 'AdminCustomers', 'AdminCmsContent'] as $controller) {
                $this->permissions($controller, ['view' => 1, 'add' => 1, 'edit' => 1, 'delete' => 1]);
            }
            $this->password = 'BoSecurity-'.bin2hex(random_bytes(8));
            $this->employee = new \Employee();
            $this->employee->id_profile = (int)$this->profile->id;
            $this->employee->id_lang = (int)\Configuration::get('PS_LANG_DEFAULT');
            $this->employee->lastname = 'Security';
            $this->employee->firstname = 'Regression';
            $this->employee->email = $this->tag.'@example.invalid';
            $this->employee->passwd = \Tools::hash($this->password);
            $this->employee->default_tab = (int)\Tab::getIdFromClassName('AdminDashboard');
            $this->employee->bo_theme = 'default';
            $this->employee->active = 1;
            $this->must($this->employee->add());
            $this->employeeShops([$this->shopA]);
            $context->employee = $this->employee;
            $this->customerA = $this->customer($this->shopA, 'Alice');
            $this->customerB = $this->customer($this->shopB, 'Bob');
            $this->product = new \Product();
            $this->product->id_shop_default = $this->shopA;
            $this->product->id_shop_list = [$this->shopA, $this->shopB];
            $this->product->name = array_fill_keys(\Language::getIDs(false), $this->tag);
            $this->product->link_rewrite = array_fill_keys(\Language::getIDs(false), $this->tag);
            $this->product->price = 10;
            $this->product->id_category_default = (int)$context->shop->id_category;
            $this->product->is_virtual = 1;
            $this->product->active = 0;
            $this->must($this->product->add());
            $this->must($this->product->associateTo([$this->shopA, $this->shopB]));
            $this->image = new \Image();
            $this->image->id_product = (int)$this->product->id;
            $this->image->id_shop_list = [$this->shopA, $this->shopB];
            $this->image->position = 1;
            $this->image->cover = 1;
            $this->must($this->image->add());
            $this->download = new \ProductDownload();
            $this->download->id_product = (int)$this->product->id;
            $this->download->filename = \ProductDownload::getNewFilename();
            $this->download->display_filename = 'regression.bin';
            $this->download->date_add = date('Y-m-d H:i:s');
            $this->download->date_expiration = '0000-00-00 00:00:00';
            $this->download->active = 1;
            $this->must($this->download->add());
            $this->downloadPath = _PS_DOWNLOAD_DIR_.$this->download->filename;
            $this->writeFile($this->downloadPath, 'paid download regression bytes');
        } catch (\Throwable $error) {
            $this->cleanup();
            throw $error;
        }
    }

    public function permissions(string $controller, array $permissions): void
    {
        $tab = (int)\Tab::getIdFromClassName($controller);
        $this->must($tab > 0);
        $permissions = array_merge(['view' => 0, 'add' => 0, 'edit' => 0, 'delete' => 0], $permissions);
        $this->must(\Db::getInstance()->update('access', $permissions,
            'id_profile='.(int)$this->profile->id.' AND id_tab='.$tab));
        \Profile::invalidateCache((int)$this->profile->id);
    }

    public function employeeShops(array $shops): void
    {
        \Db::getInstance()->delete('employee_shop', 'id_employee='.(int)$this->employee->id);
        $this->must($this->employee->associateTo($shops));
        $this->employee = new \Employee((int)$this->employee->id);
        \Context::getContext()->employee = $this->employee;
    }

    public function importFile(array $rows): string
    {
        $filename = $this->tag.'-'.count($this->files).'.csv';
        $path = \AdminImportController::getPath($filename);
        $this->files[] = $path;
        $handle = fopen($path, 'w');
        foreach ($rows as $row) { fputcsv($handle, $row, ',', '"', '\\'); }
        fclose($handle);
        return $filename;
    }

    public function warehouse(array $shops): int
    {
        $db = \Db::getInstance();
        $this->must($db->insert('warehouse', ['id_address' => 0, 'id_employee' => (int)$this->employee->id,
            'id_currency' => (int)\Configuration::get('PS_CURRENCY_DEFAULT'), 'reference' => $this->tag,
            'name' => $this->tag, 'management_type' => 'WA', 'deleted' => 0]));
        $id = (int)$db->Insert_ID();
        $this->warehouseIds[] = $id;
        foreach ($shops as $shop) {
            $this->must($db->insert('warehouse_shop', ['id_warehouse' => $id, 'id_shop' => $shop]));
        }
        return $id;
    }

    public function writeFile(string $path, string $contents): void
    {
        $this->files[] = $path;
        $this->must(file_put_contents($path, $contents) !== false);
    }

    public function trackFile(string $path): void
    {
        $this->files[] = $path;
    }

    public function snapshot(): array
    {
        clearstatcache();
        $db = \Db::getInstance();
        return [
            'customers' => $db->executeS('SELECT * FROM `'._DB_PREFIX_.'customer` WHERE id_customer IN ('.(int)$this->customerA.','.(int)$this->customerB.') ORDER BY id_customer', true, false),
            'downloads' => $db->executeS('SELECT * FROM `'._DB_PREFIX_.'product_download` WHERE id_product='.(int)$this->product->id, true, false),
            'images' => $db->executeS('SELECT * FROM `'._DB_PREFIX_.'image_shop` WHERE id_image='.(int)$this->image->id.' ORDER BY id_shop', true, false),
            'product' => $db->getRow('SELECT * FROM `'._DB_PREFIX_.'product` WHERE id_product='.(int)$this->product->id),
            'bytes' => is_file($this->downloadPath) ? file_get_contents($this->downloadPath) : null,
        ];
    }

    public function cleanup(bool $databaseWasRolledBack = false): void
    {
        try {
            if (!$databaseWasRolledBack) {
                foreach ($this->warehouseIds as $warehouse) {
                    \Db::getInstance()->delete('warehouse_shop', 'id_warehouse='.(int)$warehouse);
                    \Db::getInstance()->delete('warehouse', 'id_warehouse='.(int)$warehouse);
                }
                // The original importer can clone a customer into another
                // shop. Clean all rows owned by these exact fixture emails.
                $customers = \Db::getInstance()->executeS(
                    'SELECT id_customer FROM `'._DB_PREFIX_.'customer` WHERE email IN (\''
                    .pSQL($this->tag.'-Alice@example.invalid').'\', \''
                    .pSQL($this->tag.'-Bob@example.invalid').'\')', true, false
                );
                foreach (array_unique(array_merge([$this->customerA, $this->customerB], array_column($customers, 'id_customer'))) as $id) {
                    if ($id) { (new \Customer((int)$id))->delete(); }
                }
                if ($this->product && $this->product->id) { $this->product->delete(); }
                if ($this->employee && $this->employee->id) {
                    \Db::getInstance()->delete('admin_authorization_event', 'id_employee='.(int)$this->employee->id);
                    $this->employee->delete();
                }
                if ($this->profile && $this->profile->id) { $this->profile->delete(); }
                foreach (['lang_shop', 'shop_url', 'shop'] as $table) {
                    if ($this->shopB) { \Db::getInstance()->delete($table, 'id_shop='.(int)$this->shopB); }
                }
                if ($this->groupId) { \Db::getInstance()->delete('shop_group', 'id_shop_group='.$this->groupId); }
            }
        } finally {
            clearstatcache();
            foreach ($this->files as $file) { if (is_file($file)) { unlink($file); } }
            if ($this->profile && $this->profile->id) { \Profile::invalidateCache((int)$this->profile->id); }
            [$shop, $employee, $controller] = $this->savedContext;
            $context = \Context::getContext();
            $context->shop = $shop;
            $context->employee = $employee;
            $context->controller = $controller;
            $context->smarty->setTemplateDir($this->templateDirectories);
            foreach (array_reverse($this->savedStatics) as [$property, $value]) { $property->setValue(null, $value); }
            \Cache::clean('objectmodel_*');
        }
    }

    private function customer(int $shop, string $name): int
    {
        $customer = new \Customer();
        $customer->id_shop = $shop;
        $customer->id_shop_group = (int)\Shop::getGroupFromShop($shop);
        $customer->firstname = $name;
        $customer->lastname = 'Security';
        $customer->email = $this->tag.'-'.$name.'@example.invalid';
        $customer->passwd = \Tools::hash('Regression-password-123');
        $customer->active = 1;
        $this->must($customer->add());
        return (int)$customer->id;
    }

    private function must($value): void
    {
        if (!$value) { throw new \RuntimeException('Unable to create BO security regression fixture'); }
    }
}
