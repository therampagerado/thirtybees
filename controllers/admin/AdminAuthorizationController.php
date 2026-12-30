<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

use Thirtybees\Core\InitializationCallback;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationAudit;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationDecision;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationEventRepository;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationMode;
use Thirtybees\Core\Security\AdminAuthorization\AdminAuthorizationReadiness;
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicyRegistry;
use Thirtybees\Core\Security\AdminAuthorization\AdminRequestAuthorizer;

/**
 * Superadmin-only staged authorization rollout dashboard.
 *
 * Security for this controller is enforced exclusively through the new
 * operation-policy gate. Legacy tabAccess values are used only by the menu to
 * hide the tab from other profiles; they are not an authorization fallback.
 */
class AdminAuthorizationControllerCore extends AdminController implements InitializationCallback
{
    /** @var AdminAuthorizationDecision|null */
    private $authorizationDecision;

    /** @var string */
    protected $_defaultOrderBy = 'last_seen';

    /** @var string */
    protected $_defaultOrderWay = 'DESC';

    /**
     * @throws PrestaShopException
     */
    public function __construct()
    {
        $this->bootstrap = true;
        $this->table = 'admin_authorization_event';
        $this->className = 'AdminAuthorizationEvent';
        $this->identifier = 'id_admin_authorization_event';
        $this->lang = false;
        $this->list_no_link = true;
        $this->noLink = true;
        $this->_use_found_rows = false;
        // Policy revisions suspend enforcement, but observations remain until
        // the superadmin explicitly begins a fresh observation period.

        $this->fields_list = [
            'event' => [
                'title' => $this->l('Event'),
                'callback' => 'displayEvent',
                'callback_object' => $this,
                'class' => 'fixed-width-md',
            ],
            'origin' => [
                'title' => $this->l('Origin'),
                'callback' => 'displayOrigin',
                'callback_object' => $this,
                'class' => 'fixed-width-md',
            ],
            'module' => ['title' => $this->l('Module'), 'class' => 'fixed-width-md'],
            'controller' => ['title' => $this->l('Controller')],
            'operation' => ['title' => $this->l('Operation')],
            'reason' => [
                'title' => $this->l('Reason'),
                'callback' => 'displayReason',
                'callback_object' => $this,
            ],
            'method' => ['title' => $this->l('Method'), 'class' => 'fixed-width-xs'],
            'id_profile' => ['title' => $this->l('Profile'), 'class' => 'fixed-width-xs', 'align' => 'text-center'],
            'hit_count' => ['title' => $this->l('Hits'), 'class' => 'fixed-width-xs', 'align' => 'text-center'],
            'first_seen' => ['title' => $this->l('First seen'), 'type' => 'datetime', 'class' => 'fixed-width-lg'],
            'last_seen' => ['title' => $this->l('Last seen'), 'type' => 'datetime', 'class' => 'fixed-width-lg'],
        ];

        parent::__construct();
    }

    /**
     * New policy gate only; intentionally does not call parent::checkAccess().
     *
     * @return bool
     */
    public function checkAccess()
    {
        return $this->getAuthorizationDecision()->isAllowed();
    }

    /**
     * New policy gate only; intentionally does not inspect tabAccess.
     *
     * @param bool $disable
     * @return bool
     */
    public function viewAccess($disable = false)
    {
        return $this->getAuthorizationDecision()->isAllowed();
    }

    /** @return void */
    public function initCursedPage()
    {
        http_response_code(403);
        $this->context->smarty->assign([
            'authorization_reason' => $this->getAuthorizationDecision()->getReason(),
        ]);
        $this->layout = 'controllers/authorization/access_denied.tpl';
    }

    /**
     * Handles only the explicitly declared mode-change operation. Generic
     * AdminController mutation processing is deliberately not invoked.
     *
     * @return void
     */
    public function postProcess()
    {
        if (Tools::isSubmit('submitResetAdminAuthorizationObservations')) {
            if (!Tools::getBoolValue('confirmResetAdminAuthorizationObservations')) {
                $this->errors[] = $this->l('Confirm that you reviewed the current observations before clearing them.');
                return;
            }
            if ((new AdminAuthorizationEventRepository())->clearCurrentFingerprint()) {
                $this->confirmations[] = $this->l('Current authorization observations were cleared. Active callers will appear again automatically.');
                $this->redirect_after = $this->context->link->getAdminLink('AdminAuthorization').'&conf=4';
            } else {
                $this->errors[] = $this->l('The current authorization observations could not be cleared.');
            }
            return;
        }

        if (!Tools::isSubmit('submitAdminAuthorizationMode')) {
            return;
        }

        if (!Tools::getBoolValue('confirmAuthorizationMode')) {
            $this->errors[] = $this->l('Confirm that you understand the effect of this mode change.');
            return;
        }

        try {
            $modeManager = new AdminAuthorizationMode();
            $readiness = (new AdminAuthorizationReadiness())->getSummary();
            $before = $modeManager->getState();
            $after = $modeManager->setRequestedMode(
                (string)Tools::getValue('authorizationMode'),
                $this->context->employee,
                $readiness
            );
            (new AdminAuthorizationAudit())->recordModeChange(
                $before['requestedMode'],
                $after['requestedMode'],
                (int)$this->context->employee->id,
                (int)$this->context->employee->id_profile
            );
            $this->confirmations[] = $this->l('Back-office authorization mode updated.');
            $this->redirect_after = $this->context->link->getAdminLink('AdminAuthorization').'&conf=4';
        } catch (Throwable $e) {
            $this->errors[] = Tools::safeOutput($e->getMessage());
        }
    }

    /**
     * @return void
     * @throws PrestaShopException
     * @throws SmartyException
     */
    public function initContent()
    {
        $this->show_toolbar = false;
        $this->display = 'view';
        parent::initContent();
    }

    /**
     * This controller is a top-level dashboard, not an object-detail view.
     * Prevent the native view toolbar from leaking a self-referencing
     * "Back to list" button into the embedded findings list footer.
     *
     * @return void
     * @throws PrestaShopException
     */
    public function initToolbar()
    {
        parent::initToolbar();
        unset($this->toolbar_btn['back']);
    }

    /**
     * @return string
     * @throws PrestaShopException
     * @throws SmartyException
     */
    public function renderView()
    {
        $mode = new AdminAuthorizationMode();
        $modeState = $mode->getState();
        $readiness = (new AdminAuthorizationReadiness())->getSummary();
        $ranks = [
            AdminRequestAuthorizer::MODE_AUDIT => 0,
            AdminRequestAuthorizer::MODE_CORE_STRICT => 1,
            AdminRequestAuthorizer::MODE_STRICT => 2,
        ];
        $effectiveRank = $ranks[$modeState['effectiveMode']];

        $this->tpl_view_vars = [
            'authorization_mode' => $modeState,
            'authorization_readiness' => $readiness,
            'authorization_modes' => [
                AdminRequestAuthorizer::MODE_AUDIT => [
                    'label' => $this->l('Observe'),
                    'description' => $this->l('Record authorization gaps without applying the global enforcement gate.'),
                    'selectable' => true,
                ],
                AdminRequestAuthorizer::MODE_CORE_STRICT => [
                    'label' => $this->l('Protect core'),
                    'description' => $this->l('Enforce explicit permissions, request integrity, and shop scope for core and bundled controllers. Third-party modules remain in compatibility mode.'),
                    'selectable' => $effectiveRank >= 1 || $readiness['coreEnforcementReady'],
                ],
                AdminRequestAuthorizer::MODE_STRICT => [
                    'label' => $this->l('Protect everything'),
                    'description' => $this->l('Require explicit authorization policies for core, bundled, and third-party controllers.'),
                    'selectable' => $effectiveRank >= 2 || $readiness['fullEnforcementReady'],
                ],
            ],
            'authorization_event_list' => $readiness['tableAvailable'] && $readiness['summaryAvailable'] ? $this->renderList() : '',
            'authorization_form_action' => $this->context->link->getAdminLink('AdminAuthorization'),
            'authorization_token' => $this->token,
        ];

        return parent::renderView();
    }

    /** @return AdminAuthorizationDecision */
    private function getAuthorizationDecision(): AdminAuthorizationDecision
    {
        if (!$this->authorizationDecision) {
            $this->authorizationDecision = $this->enforceAdminRequestAuthorization();
        }
        return $this->authorizationDecision;
    }

    /** @param string $value @return string */
    public function displayEvent($value): string
    {
        return '<span class="badge">'.Tools::safeOutput((string)$value).'</span>';
    }

    /** @param string $value @return string */
    public function displayOrigin($value): string
    {
        $class = $value === 'third_party_module' ? 'badge-warning' : 'badge-info';
        return '<span class="badge '.$class.'">'.Tools::safeOutput((string)$value).'</span>';
    }

    /** @param string $value @return string */
    public function displayReason($value): string
    {
        return '<code>'.Tools::safeOutput((string)$value).'</code>';
    }

    /**
     * Creates the native menu tab and keeps legacy menu visibility limited to
     * superadmins. Controller authorization remains exclusively policy-based.
     *
     * @param Db $conn
     * @return void
     * @throws PrestaShopException
     */
    public static function initializationCallback(Db $conn)
    {
        // XML installation can populate tabs after the in-process Tab cache
        // was built. Query persisted state before deciding to create a tab.
        $findTab = static function () use ($conn): int {
            return (int)$conn->getValue('SELECT id_tab FROM `'._DB_PREFIX_."tab` WHERE class_name='AdminAuthorization' ORDER BY id_tab");
        };
        $idTab = $findTab();
        if (!$idTab) {
            $tab = new Tab();
            $tab->class_name = 'AdminAuthorization';
            $tab->id_parent = (int)Tab::getIdFromClassName('AdminTools');
            $tab->name = [];
            foreach (Language::getIDs() as $languageId) {
                $tab->name[$languageId] = 'Back-office authorization';
            }
            if ($tab->add()) {
                $idTab = (int)$tab->id;
            } else {
                // Tab::add() can report a secondary access-row failure after
                // the tab itself was committed. Recover that idempotent partial
                // result and let the explicit access repair below finish it.
                $idTab = $findTab();
                if (!$idTab) {
                    throw new PrestaShopException('Failed to create the back-office authorization tab');
                }
            }
        }

        foreach ($conn->getArray('SELECT id_tab FROM `'._DB_PREFIX_."tab` WHERE class_name='AdminAuthorization' AND id_tab != ".$idTab) as $duplicate) {
            $duplicateId = (int)$duplicate['id_tab'];
            $conn->update('tab', ['id_parent' => $idTab], 'id_parent='.$duplicateId);
            if (!(new Tab($duplicateId))->delete()) {
                throw new PrestaShopException('Failed to repair duplicate back-office authorization tab');
            }
        }
        if ((int)Tab::getIdFromClassName('AdminAuthorization') !== $idTab) {
            // Tab::save() invalidates the class-name cache before updating.
            if (!(new Tab($idTab))->save()) {
                throw new PrestaShopException('Failed to refresh the back-office authorization tab');
            }
        }

        $conn->execute(
            'UPDATE `'._DB_PREFIX_.'access` SET `view` = 0, `add` = 0, `edit` = 0, `delete` = 0 '
            .'WHERE `id_tab` = '.(int)$idTab.' AND `id_profile` != '._PS_ADMIN_PROFILE_
        );
        $conn->execute(
            'REPLACE INTO `'._DB_PREFIX_.'access` (`id_profile`, `id_tab`, `view`, `add`, `edit`, `delete`) VALUES ('
            ._PS_ADMIN_PROFILE_.', '.(int)$idTab.', 1, 1, 1, 1)'
        );

        if (!Configuration::hasKey(AdminAuthorizationMode::CONFIG_MODE, null, 0, 0)) {
            Configuration::updateGlobalValue(AdminAuthorizationMode::CONFIG_MODE, AdminRequestAuthorizer::MODE_AUDIT);
        }
        if (!Configuration::hasKey(AdminAuthorizationMode::CONFIG_FINGERPRINT, null, 0, 0)) {
            Configuration::updateGlobalValue(
                AdminAuthorizationMode::CONFIG_FINGERPRINT,
                AdminOperationPolicyRegistry::getFingerprint()
            );
        }
    }
}
