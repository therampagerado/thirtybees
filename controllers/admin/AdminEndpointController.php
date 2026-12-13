<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationDecision;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationResolver;

/**
 * Central routed replacement for historical admin-dev/*.php utilities.
 *
 * This controller has no legacy tabAccess fallback. Every operation must be
 * declared in AdminOperationPolicyRegistry and pass the new authorization
 * gate before this class dispatches it.
 */
class AdminEndpointControllerCore extends AdminController
{
    /** @var AdminAuthorizationDecision|null */
    private $authorizationDecision;

    /** @throws PrestaShopException */
    public function __construct()
    {
        $this->bootstrap = false;
        $this->display_header = false;
        $this->display_footer = false;
        parent::__construct();
    }

    /** @return bool */
    public function checkAccess()
    {
        return $this->getAuthorizationDecision()->isAllowed();
    }

    /** @return bool */
    public function viewAccess($disable = false)
    {
        return $this->getAuthorizationDecision()->isAllowed();
    }

    /** @return void */
    public function initProcess()
    {
        // Intentionally skip legacy CRUD/action inference. postProcess() below
        // dispatches only the explicit allowlist in this controller.
    }

    /** @return void */
    public function initCursedPage()
    {
        http_response_code(403);
        if (!headers_sent()) {
            header('Cache-Control: no-store');
            header('Content-Type: application/json; charset=utf-8');
            header('X-Content-Type-Options: nosniff');
        }
        echo json_encode([
            'success' => false,
            'error' => $this->getAuthorizationDecision()->getReason(),
        ]);
        exit;
    }

    /**
     * Whitelisted dispatcher; parent::postProcess() is deliberately not used.
     *
     * @return void
     * @throws PrestaShopException
     */
    public function postProcess()
    {
        $action = AdminOperationResolver::normalizeAction(Tools::getValue('action', ''));
        $methods = [
            'referrerproduct' => 'ajaxProcessReferrerProduct',
            'referrerproducts' => 'ajaxProcessReferrerProducts',
            'importfields' => 'ajaxProcessImportFields',
            'productpackitems' => 'ajaxProcessProductPackItems',
            'categorychildren' => 'ajaxProcessCategoryChildren',
            'notifications' => 'ajaxProcessNotifications',
            'marknotificationsread' => 'ajaxProcessMarkNotificationsRead',
            'categorysearch' => 'ajaxProcessCategorySearch',
            'categoryparents' => 'ajaxProcessCategoryParents',
            'countryzones' => 'ajaxProcessCountryZones',
            'statezones' => 'ajaxProcessStateZones',
            'emailhtml' => 'ajaxProcessEmailHtml',
            'renderstatsgraph' => 'ajaxProcessRenderStatsGraph',
            'renderstatsgrid' => 'ajaxProcessRenderStatsGrid',
            'downloadproductfile' => 'processDownloadProductFile',
            'downloadordercustomization' => 'processDownloadOrderCustomization',
            'downloadcartcustomization' => 'processDownloadCartCustomization',
            'downloadreturncustomization' => 'processDownloadReturnCustomization',
        ];
        if (!isset($methods[$action])) {
            $this->sendError(404, 'unknown_admin_endpoint_action');
        }
        $method = $methods[$action];
        $this->{$method}();
    }

    /** @return void */
    public function ajaxProcessReferrerProduct()
    {
        Referrer::getAjaxProduct(
            Tools::getIntValue('id_referrer'),
            Tools::getIntValue('id_product'),
            $this->context->employee
        );
    }

    /** @return void */
    public function ajaxProcessReferrerProducts()
    {
        $filter = (string)Tools::getValue('filter', '');
        $query = (new DbQuery())
            ->select('DISTINCT p.`id_product`, pl.`name`')
            ->from('product', 'p')
            ->join(Shop::addSqlAssociation('product', 'p'))
            ->leftJoin(
                'product_lang',
                'pl',
                'p.`id_product` = pl.`id_product` AND pl.`id_lang` = '.(int)$this->context->language->id
                .Shop::addSqlRestrictionOnLang('pl')
            )
            ->orderBy('pl.`name` ASC');
        if ($filter !== '' && $filter !== 'undefined') {
            $query->where("pl.`name` LIKE '%".pSQL($filter)."%'");
        }
        $products = [];
        foreach (Db::readOnly()->getArray($query) as $row) {
            $products[] = [
                'id_product' => (int)$row['id_product'],
                'name' => (string)$row['name'],
            ];
        }
        $this->sendJson($products);
    }

    /** @return void */
    public function ajaxProcessImportFields()
    {
        $import = new AdminImportController();
        $fields = [];
        foreach ($import->getAvailableFields(true) as $field) {
            $fields[] = ['field' => (string)$field];
        }
        $this->sendJson($fields);
    }

    /** @return void */
    public function ajaxProcessProductPackItems()
    {
        $query = (new DbQuery())
            ->select('DISTINCT p.`id_product`, pl.`name`')
            ->from('product', 'p')
            ->join(Shop::addSqlAssociation('product', 'p'))
            ->leftJoin(
                'product_lang',
                'pl',
                'p.`id_product` = pl.`id_product` AND pl.`id_lang` = '.(int)$this->context->language->id
                .Shop::addSqlRestrictionOnLang('pl')
            )
            ->where('p.`id_product` != '.Tools::getIntValue('id_product'))
            ->where('NOT EXISTS (SELECT 1 FROM `'._DB_PREFIX_.'pack` pk WHERE pk.`id_product_pack` = p.`id_product`)')
            ->orderBy('pl.`name` ASC');
        $items = [];
        foreach (Db::readOnly()->getArray($query) as $row) {
            $label = (int)$row['id_product'].' - '.(string)$row['name'];
            $items[] = ['value' => $label, 'text' => $label];
        }
        $this->sendJson($items);
    }

    /** @return void */
    public function ajaxProcessCategoryChildren()
    {
        $children = Category::getChildrenWithNbSelectedSubCat(
            Tools::getIntValue('id_category_parent'),
            Tools::getValue('selectedCat'),
            (int)$this->context->language->id,
            null,
            Tools::getValue('use_shop_context')
        );
        $this->sendJson($children);
    }

    /** @return void */
    public function ajaxProcessNotifications()
    {
        ShopMaintenance::run();
        $this->sendJson($this->context->employee->getNotification()->getNotifications());
    }

    /** @return void */
    public function ajaxProcessMarkNotificationsRead()
    {
        $success = $this->context->employee->getNotification()->markAsRead(
            (string)Tools::getValue('type', ''),
            Tools::getIntValue('lastId')
        );
        $this->sendJson(['success' => (bool)$success]);
    }

    /** @return void */
    public function ajaxProcessCategorySearch()
    {
        $queryText = (string)Tools::getValue('q', '');
        $limit = max(1, min(100, Tools::getIntValue('limit', 20)));
        $rows = Db::readOnly()->getArray(
            (new DbQuery())
                ->select('c.`id_category`, cl.`name`')
                ->from('category', 'c')
                ->leftJoin('category_lang', 'cl', 'c.`id_category` = cl.`id_category`'.Shop::addSqlRestrictionOnLang('cl'))
                ->where('cl.`id_lang` = '.(int)$this->context->language->id)
                ->where('c.`level_depth` <> 0')
                ->where("cl.`name` LIKE '%".pSQL($queryText)."%'")
                ->groupBy('c.`id_category`')
                ->orderBy('c.`position`')
                ->limit($limit)
        );
        $output = '';
        foreach ($rows as $row) {
            $output .= trim((string)$row['name']).'|'.(int)$row['id_category']."\n";
        }
        $this->sendText($output, 'text/plain');
    }

    /** @return void */
    public function ajaxProcessCategoryParents()
    {
        $category = new Category(Tools::getIntValue('id_category'));
        if (!Validate::isLoadedObject($category)) {
            $this->sendError(404, 'category_not_found');
        }
        $rows = Db::readOnly()->getArray(
            (new DbQuery())
                ->select('`id_category`')
                ->from('category')
                ->where('`nleft` < '.(int)$category->nleft)
                ->where('`nright` > '.(int)$category->nright)
        );
        $this->sendJson($rows);
    }

    /** @return void */
    public function ajaxProcessCountryZones()
    {
        $this->sendZones();
    }

    /** @return void */
    public function ajaxProcessStateZones()
    {
        $this->sendZones();
    }

    /** @return void */
    public function ajaxProcessEmailHtml()
    {
        $this->sendText(
            AdminTranslationsController::getEmailHTML((string)Tools::getValue('email', '')),
            'text/html'
        );
    }

    /** @return void */
    public function ajaxProcessRenderStatsGraph()
    {
        $graph = $this->getStatsModule();
        $graph->setEmployee((int)$this->context->employee->id);
        $graph->setLang((int)$this->context->language->id);
        $option = Tools::getValue('option');
        $layers = Tools::getValue('layers');
        if ($option) {
            $graph->setOption($option, $layers);
        }
        $graph->createGraph(
            null,
            Tools::getValue('type'),
            Tools::getValue('width'),
            Tools::getValue('height'),
            $layers
        );
        $graph->draw();
        exit;
    }

    /** @return void */
    public function ajaxProcessRenderStatsGrid()
    {
        $grid = $this->getStatsModule();
        $grid->setEmployee((int)$this->context->employee->id);
        $grid->setLang((int)$this->context->language->id);
        if ($option = Tools::getValue('option')) {
            $grid->setOption($option);
        }
        $grid->createGrid(
            null,
            Tools::getValue('type'),
            Tools::getIntValue('width', 600),
            Tools::getIntValue('height', 920),
            Tools::getIntValue('start', 0),
            Tools::getIntValue('limit', 40),
            Tools::getValue('sort', 0),
            Tools::getValue('dir', 0)
        );
        $grid->render();
        exit;
    }

    /** @return void */
    public function processDownloadProductFile()
    {
        $download = new ProductDownload(Tools::getIntValue('id_product_download'));
        if (!Validate::isLoadedObject($download) || !Validate::isSha1($download->filename)) {
            $this->sendError(404, 'product_download_not_found');
        }
        $this->streamFile(
            _PS_DOWNLOAD_DIR_.$download->filename,
            (string)$download->display_filename,
            'application/octet-stream'
        );
    }

    /** @return void */
    public function processDownloadOrderCustomization()
    {
        $this->streamCustomizationFile();
    }

    /** @return void */
    public function processDownloadCartCustomization()
    {
        $this->streamCustomizationFile();
    }

    /** @return void */
    public function processDownloadReturnCustomization()
    {
        $this->streamCustomizationFile();
    }

    /** @return AdminAuthorizationDecision */
    private function getAuthorizationDecision(): AdminAuthorizationDecision
    {
        if (!$this->authorizationDecision) {
            $this->authorizationDecision = $this->enforceAdminRequestAuthorization();
        }
        return $this->authorizationDecision;
    }

    /** @return void */
    private function sendZones()
    {
        $html = '<select id="zone_to_affect" name="zone_to_affect">';
        foreach (Zone::getZones() as $zone) {
            $html .= '<option value="'.(int)$zone['id_zone'].'">'
                .Tools::safeOutput((string)$zone['name']).'</option>';
        }
        $html .= '</select>';
        $this->sendJson(['hasError' => false, 'errors' => '', 'data' => $html]);
    }

    /** @return StatsModule */
    private function getStatsModule()
    {
        $module = (string)Tools::getValue('module', '');
        if (!Validate::isModuleName($module)) {
            $this->sendError(404, 'stats_module_not_found');
        }

        $statsModule = Module::getInstanceByName('statsmodule');
        $isRegisteredInternalModule = is_object($statsModule)
            && $statsModule->active
            && in_array($module, (array)$statsModule->modules, true);
        if ($isRegisteredInternalModule) {
            $path = _PS_ROOT_DIR_.'/modules/statsmodule/stats/'.$module.'.php';
        } else {
            if (!Module::isInstalled($module)) {
                $this->sendError(404, 'stats_module_not_found');
            }
            $path = _PS_ROOT_DIR_.'/modules/'.$module.'/'.$module.'.php';
        }
        if (!is_file($path)) {
            $this->sendError(404, 'stats_module_not_found');
        }
        require_once $path;
        if (!class_exists($module, false)) {
            $this->sendError(404, 'stats_module_class_not_found');
        }
        $instance = new $module();
        if (!$instance instanceof StatsModule) {
            $this->sendError(403, 'invalid_stats_module');
        }
        return $instance;
    }

    /** @return void */
    private function streamCustomizationFile()
    {
        $idCustomization = Tools::getIntValue('id_customization');
        $index = Tools::getIntValue('customization_index', -1);
        if ($idCustomization <= 0 || $index < 0) {
            $this->sendError(404, 'customization_file_not_found');
        }
        $value = Db::readOnly()->getValue(
            (new DbQuery())
                ->select('`value`')
                ->from('customized_data')
                ->where('`id_customization` = '.(int)$idCustomization)
                ->where('`type` = '.(int)Product::CUSTOMIZE_FILE)
                ->where('`index` = '.(int)$index)
        );
        if (!is_string($value) || !Validate::isMd5($value)) {
            $this->sendError(404, 'customization_file_not_found');
        }
        $this->streamFile(
            _PS_UPLOAD_DIR_.$value,
            'customization-'.$idCustomization.'-'.$index.'.jpg',
            'image/jpeg'
        );
    }

    /** @return void */
    private function streamFile(string $file, string $downloadName, string $contentType)
    {
        $realFile = realpath($file);
        $base = realpath(dirname($file));
        if ($realFile === false || $base === false || !is_file($realFile)
            || strpos($realFile, $base.DIRECTORY_SEPARATOR) !== 0
        ) {
            $this->sendError(404, 'file_not_found');
        }
        $downloadName = trim((string)preg_replace('/[^A-Za-z0-9._ -]/', '_', $downloadName));
        if ($downloadName === '') {
            $downloadName = 'download';
        }
        if (!headers_sent()) {
            header('Content-Type: '.$contentType);
            header('Content-Length: '.(string)filesize($realFile));
            header('Content-Disposition: attachment; filename="'.str_replace('"', '', $downloadName).'"');
            header('Cache-Control: no-store');
            header('X-Content-Type-Options: nosniff');
        }
        readfile($realFile);
        exit;
    }

    /** @return void */
    private function sendJson($value)
    {
        if (!headers_sent()) {
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store');
            header('X-Content-Type-Options: nosniff');
        }
        echo json_encode($value);
        exit;
    }

    /** @return void */
    private function sendText(string $value, string $contentType)
    {
        if (!headers_sent()) {
            header('Content-Type: '.$contentType.'; charset=utf-8');
            header('Cache-Control: no-store');
            header('X-Content-Type-Options: nosniff');
        }
        echo $value;
        exit;
    }

    /** @return void */
    private function sendError(int $status, string $error)
    {
        http_response_code($status);
        $this->sendJson(['success' => false, 'error' => $error]);
    }
}
