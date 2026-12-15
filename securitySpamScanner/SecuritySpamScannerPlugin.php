<?php

/**
 * Security & Spam Scanner plugin for OJS 3.4.x
 *
 * Provides a Site Admin-only dashboard to scan & clean spam/bot accounts,
 * detect dangerous script files inside files_dir, and audit admin accounts & plugins.
 */

namespace APP\plugins\generic\securitySpamScanner;

use APP\core\Application;
use PKP\linkAction\LinkAction;
use PKP\linkAction\request\RedirectAction;
use PKP\plugins\GenericPlugin;
use PKP\plugins\Hook;
use PKP\security\Validation;

class SecuritySpamScannerPlugin extends GenericPlugin
{
    public function register($category, $path, $mainContextId = null)
    {
        $success = parent::register($category, $path, $mainContextId);
        if ($success && $this->getEnabled()) {
            Hook::add('LoadHandler', [$this, 'setupHandler']);
            Hook::add('TemplateManager::display', [$this, 'addSidebarMenu']);
        }
        return $success;
    }

    public function getDisplayName()
    {
        return __('plugins.generic.securitySpamScanner.displayName');
    }

    public function getDescription()
    {
        return __('plugins.generic.securitySpamScanner.description');
    }

    public function isSitePlugin()
    {
        return true;
    }

    public function getActions($request, $verb)
    {
        $actions = parent::getActions($request, $verb);
        if (!$this->getEnabled() || !Validation::isSiteAdmin()) {
            return $actions;
        }

        $dispatcher = $request->getDispatcher();
        $url = $dispatcher->url($request, Application::ROUTE_PAGE, null, 'securityscanner', 'index');

        array_unshift($actions, new LinkAction(
            'openScanner',
            new RedirectAction($url),
            __('plugins.generic.securitySpamScanner.openScanner')
        ));

        return $actions;
    }

    public function setupHandler($hookName, $args)
    {
        if (($args[0] ?? '') === 'securityscanner') {
            define('HANDLER_CLASS', SecuritySpamScannerHandler::class);
            return true;
        }
        return false;
    }

    /**
     * Tambahkan menu Security & Spam Scanner di sidebar kiri backend (khusus Site Admin).
     */
    public function addSidebarMenu($hookName, $args)
    {
        if (!Validation::isSiteAdmin()) {
            return false;
        }

        $templateMgr = $args[0];
        $menu = $templateMgr->getState('menu');
        if (!is_array($menu) || empty($menu)) {
            return false;
        }

        $request = Application::get()->getRequest();
        $dispatcher = $request->getDispatcher();
        $menu['securityscanner'] = [
            'name' => __('plugins.generic.securitySpamScanner.menuLabel'),
            'url' => $dispatcher->url($request, Application::ROUTE_PAGE, null, 'securityscanner', 'index'),
            'isCurrent' => $request->getRequestedPage() === 'securityscanner',
        ];
        $templateMgr->setState(['menu' => $menu]);

        return false;
    }
}
