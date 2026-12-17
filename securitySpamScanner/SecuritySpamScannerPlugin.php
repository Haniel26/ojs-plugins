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
    private const ALERT_CACHE_TTL = 900;
    private bool $alertInjected = false;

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
        $isScannerPage = $request->getRequestedPage() === 'securityscanner';

        $alert = $this->getAlertSummary();
        $filesCount = (int) ($alert['files_count'] ?? 0);
        $spamCount = (int) ($alert['spam_count'] ?? 0);
        $spamHasMore = !empty($alert['spam_has_more']);
        $hasAlert = $filesCount > 0 || $spamCount > 0;

        $menuLabel = __('plugins.generic.securitySpamScanner.menuLabel');
        if ($hasAlert) {
            $menuLabel .= ' (!)';
        }

        $menu['securityscanner'] = [
            'name' => $menuLabel,
            'url' => $dispatcher->url($request, Application::ROUTE_PAGE, null, 'securityscanner', 'index'),
            'isCurrent' => $isScannerPage,
        ];
        $templateMgr->setState(['menu' => $menu]);

        if ($hasAlert && !$isScannerPage && !$this->alertInjected) {
            $this->alertInjected = true;
            $this->injectAdminAlert($templateMgr, $request, $dispatcher, $filesCount, $spamCount, $spamHasMore);
        }

        return false;
    }

    private function getAlertSummary(): array
    {
        $raw = $this->getSetting(0, 'alertCache');
        $cached = is_string($raw) && $raw !== '' ? json_decode($raw, true) : (is_array($raw) ? $raw : null);
        if (is_array($cached) && (time() - (int) ($cached['updated_at'] ?? 0)) <= self::ALERT_CACHE_TTL) {
            return $cached;
        }

        $fresh = SecuritySpamScannerHandler::getQuickAlertSummary(50);
        $this->updateSetting(0, 'alertCache', json_encode($fresh));
        return $fresh;
    }

    private function injectAdminAlert($templateMgr, $request, $dispatcher, int $filesCount, int $spamCount, bool $spamHasMore): void
    {
        $parts = [];
        if ($filesCount > 0) {
            $parts[] = $filesCount . ' file skrip berbahaya di files_dir';
        }
        if ($spamCount > 0) {
            $parts[] = $spamCount . ($spamHasMore ? '+' : '') . ' akun terindikasi spam/bot';
        }

        $targetParams = $filesCount > 0
            ? ['tab' => 'files']
            : ['tab' => 'spam', 'filter' => 'suspect'];

        $config = [
            'sig' => $filesCount . ':' . $spamCount . ':' . ($spamHasMore ? '1' : '0'),
            'isCritical' => $filesCount > 0,
            'title' => __('plugins.generic.securitySpamScanner.alert.title'),
            'message' => 'Ditemukan ' . implode(' dan ', $parts) . '.',
            'cta' => __('plugins.generic.securitySpamScanner.alert.cta'),
            'dismissLabel' => __('plugins.generic.securitySpamScanner.alert.dismiss'),
            'url' => $dispatcher->url($request, Application::ROUTE_PAGE, null, 'securityscanner', 'index', null, $targetParams),
        ];

        $cfgJson = json_encode($config, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $js = <<<JS
(function(){
  var cfg = {$cfgJson};
  try { if (sessionStorage.getItem('sss_alert_dismissed') === cfg.sig) return; } catch(e) {}
  var tries = 0;
  function mount(){
    if (document.getElementById('sss-admin-alert')) return;
    var host = document.querySelector('.app__main') || document.querySelector('.pkp_structure_main');
    if (!host) {
      if (++tries < 15) setTimeout(mount, 100);
      return;
    }
    var box = document.createElement('div');
    box.id = 'sss-admin-alert';
    box.setAttribute('role', 'alert');
    box.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 16px;margin:0 0 16px 0;border-radius:6px;font-size:14px;line-height:1.4;box-shadow:0 1px 2px rgba(0,0,0,0.05);'
      + (cfg.isCritical
        ? 'background:#fef2f2;border:1px solid #fca5a5;color:#991b1b;'
        : 'background:#fffbeb;border:1px solid #fcd34d;color:#92400e;');

    var left = document.createElement('div');
    left.style.cssText = 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;';
    var strong = document.createElement('strong');
    strong.textContent = cfg.title;
    var span = document.createElement('span');
    span.textContent = cfg.message;
    left.appendChild(strong);
    left.appendChild(span);

    var right = document.createElement('div');
    right.style.cssText = 'display:flex;align-items:center;gap:10px;';
    var link = document.createElement('a');
    link.href = cfg.url;
    link.textContent = cfg.cta + ' \u2192';
    link.style.cssText = 'display:inline-block;padding:6px 12px;border-radius:4px;font-weight:600;text-decoration:none;font-size:13px;'
      + (cfg.isCritical
        ? 'background:#dc2626;color:#fff;'
        : 'background:#d97706;color:#fff;');

    var closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.textContent = '\u00d7';
    closeBtn.setAttribute('aria-label', cfg.dismissLabel);
    closeBtn.style.cssText = 'background:transparent;border:none;font-size:20px;line-height:1;cursor:pointer;color:inherit;padding:2px 6px;opacity:0.75;';
    closeBtn.addEventListener('click', function(){
      try { sessionStorage.setItem('sss_alert_dismissed', cfg.sig); } catch(e) {}
      box.remove();
    });

    right.appendChild(link);
    right.appendChild(closeBtn);
    box.appendChild(left);
    box.appendChild(right);
    host.insertBefore(box, host.firstChild);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mount);
  } else {
    mount();
  }
})();
JS;

        $templateMgr->addJavaScript('sssAdminAlert', $js, [
            'inline' => true,
            'contexts' => ['backend'],
        ]);
    }
}
