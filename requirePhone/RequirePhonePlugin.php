<?php

/**
 * Require Phone/WhatsApp number plugin for OJS 3.4.x
 *
 * Shows a blocking modal to logged-in users whose profile has no phone number.
 */

namespace APP\plugins\generic\requirePhone;

use APP\core\Application;
use PKP\plugins\GenericPlugin;
use PKP\plugins\Hook;
use PKP\template\PKPTemplateManager;

class RequirePhonePlugin extends GenericPlugin
{
    /** Halaman yang tidak boleh menampilkan modal */
    private const SKIP_PAGES = ['login', 'requirephone'];

    public function register($category, $path, $mainContextId = null)
    {
        $success = parent::register($category, $path, $mainContextId);
        if ($success && $this->getEnabled($mainContextId)) {
            Hook::add('TemplateManager::display', [$this, 'injectPrompt']);
            Hook::add('LoadHandler', [$this, 'setupHandler']);
        }
        return $success;
    }

    public function getDisplayName()
    {
        return __('plugins.generic.requirePhone.displayName');
    }

    public function getDescription()
    {
        return __('plugins.generic.requirePhone.description');
    }

    /**
     * Daftarkan handler halaman /requirephone/save
     */
    public function setupHandler($hookName, $args)
    {
        if ($args[0] === 'requirephone') {
            define('HANDLER_CLASS', RequirePhoneHandler::class);
            return true;
        }
        return false;
    }

    /**
     * Sisipkan CSS, JS dan konfigurasi bila user login & phone kosong.
     */
    public function injectPrompt($hookName, $args)
    {
        $templateMgr = $args[0];
        $request = Application::get()->getRequest();

        $user = $request->getUser();
        if (!$user || trim((string) $user->getPhone()) !== '') {
            return false;
        }
        if (in_array($request->getRequestedPage(), self::SKIP_PAGES, true)) {
            return false;
        }
        // Jangan ganggu admin yang sedang "login as" user lain atau sesi tidak tersedia
        $session = $request->getSession();
        if (!$session || $session->getSessionVar('signedInAs')) {
            return false;
        }

        $dispatcher = $request->getDispatcher();
        $config = [
            'saveUrl' => $dispatcher->url($request, Application::ROUTE_PAGE, null, 'requirephone', 'save'),
            'logoutUrl' => $dispatcher->url($request, Application::ROUTE_PAGE, null, 'login', 'signOut'),
            'csrfToken' => $session->getCSRFToken(),
            'strings' => [
                'title' => __('plugins.generic.requirePhone.modal.title'),
                'body' => __('plugins.generic.requirePhone.modal.body'),
                'label' => __('plugins.generic.requirePhone.modal.label'),
                'placeholder' => __('plugins.generic.requirePhone.modal.placeholder'),
                'hint' => __('plugins.generic.requirePhone.modal.hint'),
                'save' => __('plugins.generic.requirePhone.modal.save'),
                'saving' => __('plugins.generic.requirePhone.modal.saving'),
                'saved' => __('plugins.generic.requirePhone.modal.saved'),
                'logout' => __('plugins.generic.requirePhone.modal.logout'),
                'invalid' => __('plugins.generic.requirePhone.error.invalid'),
                'generic' => __('plugins.generic.requirePhone.error.generic'),
            ],
        ];

        $contexts = ['frontend', 'backend'];
        $baseUrl = $request->getBaseUrl() . '/' . $this->getPluginPath();

        $templateMgr->addStyleSheet('requirePhone', $baseUrl . '/css/requirePhone.css', [
            'contexts' => $contexts,
        ]);
        $templateMgr->addJavaScript(
            'requirePhoneConfig',
            'window.requirePhoneConfig = ' . json_encode(
                $config,
                JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
            ) . ';',
            ['inline' => true, 'contexts' => $contexts, 'priority' => PKPTemplateManager::STYLE_SEQUENCE_CORE]
        );
        $templateMgr->addJavaScript('requirePhone', $baseUrl . '/js/requirePhone.js', [
            'contexts' => $contexts,
            'priority' => PKPTemplateManager::STYLE_SEQUENCE_LATE,
        ]);

        return false;
    }
}
