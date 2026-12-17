<?php

/**
 * Site Admin handler for Security & Spam Scanner plugin (OJS 3.4.x).
 */

namespace APP\plugins\generic\securitySpamScanner;

use APP\core\Application;
use APP\facades\Repo;
use APP\handler\Handler;
use Illuminate\Support\Facades\DB;
use PKP\config\Config;
use PKP\plugins\PluginRegistry;
use PKP\security\authorization\RoleBasedHandlerOperationPolicy;
use PKP\security\authorization\UserRequiredPolicy;
use PKP\security\Role;
use PKP\security\Validation;

class SecuritySpamScannerHandler extends Handler
{
    private const DANGEROUS_EXTENSIONS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8',
        'phtml', 'phar', 'sh', 'cgi', 'pl', 'py', 'htaccess',
    ];

    private const CORE_GENERIC_PLUGINS = [
        'acron', 'announcementFeed', 'backup', 'browseBySection', 'citationStyleLanguage',
        'crossref', 'customBlockManager', 'customHeader', 'datacite',
        'driver', 'dublinCoreMeta', 'funding', 'googleAnalytics', 'googleScholar',
        'htmlArticleGalley', 'hypothesis', 'lensGalley', 'medra', 'openAIRE', 'orcidProfile',
        'paperbuzz', 'pdfJsViewer', 'piwik', 'plumAnalytics', 'quickSubmit',
        'recommendByAuthor', 'recommendBySimilarity', 'requirePhone',
        'securitySpamScanner', 'shariff', 'staticPages', 'sword',
        'texture', 'tinymce', 'usageEvent', 'webFeed',
    ];

    private const RISKY_EMAIL_DOMAINS = [
        'hotmail.it', 'mail.ru', 'yandex.ru', 'bk.ru', 'list.ru', 'inbox.ru',
        'tempmail.com', '10minutemail.com', 'guerrillamail.com', 'mailinator.com',
        'yopmail.com', 'trashmail.com', 'sharklasers.com', 'dispostable.com',
    ];

    public function __construct()
    {
        parent::__construct();
        $this->addRoleAssignment(
            [Role::ROLE_ID_SITE_ADMIN],
            ['index', 'action']
        );
    }

    public function authorize($request, &$args, $roleAssignments)
    {
        $this->addPolicy(new UserRequiredPolicy($request));
        $this->addPolicy(new RoleBasedHandlerOperationPolicy($request, Role::ROLE_ID_SITE_ADMIN, ['index', 'action']));
        return parent::authorize($request, $args, $roleAssignments);
    }

    public function index($args, $request)
    {
        if (!Validation::isSiteAdmin()) {
            http_response_code(403);
            exit('403 Forbidden - Site Administrator access required.');
        }

        $tab = (string) $request->getUserVar('tab');
        if (!in_array($tab, ['spam', 'files', 'audit'], true)) {
            $tab = 'spam';
        }

        $search = trim((string) $request->getUserVar('q'));
        $filter = (string) $request->getUserVar('filter');
        if (!in_array($filter, ['suspect', 'all_inactive', 'disabled'], true)) {
            $filter = 'suspect';
        }
        $page = max(1, (int) $request->getUserVar('page'));
        $perPage = (int) $request->getUserVar('per_page');
        if (!in_array($perPage, [50, 100, 200, 300], true)) {
            $perPage = 50;
        }

        $session = $request->getSession();
        $flash = $session ? $session->getSessionVar('sss_flash') : null;
        if ($session && $flash !== null) {
            $session->unsetSessionVar('sss_flash');
        }

        $spamScan = $tab === 'spam'
            ? $this->scanSpamUsers($filter, $search, $page, $perPage)
            : ['items' => [], 'total' => 0, 'has_more' => false];
        $suspectSummaryScan = ($tab === 'spam' && $filter === 'suspect' && $search === '' && $page === 1 && $perPage >= 300)
            ? $spamScan
            : $this->scanSpamUsers('suspect', '', 1, 300);
        $dangerousFiles = $this->scanFilesDir();
        $auditData = $this->auditAdminsAndPlugins();
        $summary = $this->buildSecuritySummary($suspectSummaryScan, $dangerousFiles, $auditData);
        $this->saveAlertCache($summary['spam_count'], !empty($summary['spam_has_more']), $summary['files_count']);

        $this->renderPage($request, $tab, $filter, $search, $page, $perPage, $flash, $spamScan, $dangerousFiles, $auditData, $summary);
    }

    public function action($args, $request)
    {
        if (!Validation::isSiteAdmin() || !$request->isPost() || !$request->checkCSRF()) {
            http_response_code(403);
            exit('403 Forbidden - Invalid CSRF token or insufficient privileges.');
        }

        $op = (string) $request->getUserVar('op');
        $tab = (string) $request->getUserVar('tab') ?: 'spam';
        $currentUser = $request->getUser();
        $currentUserId = $currentUser ? (int) $currentUser->getId() : 0;

        $message = '';
        $type = 'ok';

        switch ($op) {
            case 'disable_user':
                $uid = (int) $request->getUserVar('user_id');
                [$ok, $msg] = $this->setUserDisabled($uid, true, $currentUserId);
                $type = $ok ? 'ok' : 'err';
                $message = $msg;
                break;

            case 'enable_user':
                $uid = (int) $request->getUserVar('user_id');
                [$ok, $msg] = $this->setUserDisabled($uid, false, $currentUserId);
                $type = $ok ? 'ok' : 'err';
                $message = $msg;
                break;

            case 'delete_user':
                $uid = (int) $request->getUserVar('user_id');
                [$ok, $msg] = $this->deleteSpamUser($uid, $currentUserId);
                $type = $ok ? 'ok' : 'err';
                $message = $msg;
                break;

            case 'bulk_disable':
            case 'bulk_delete':
                $ids = (array) $request->getUserVar('user_ids');
                $count = 0;
                $skipped = 0;
                foreach ($ids as $rawId) {
                    $uid = (int) $rawId;
                    if ($uid <= 0) {
                        continue;
                    }
                    [$ok, ] = $op === 'bulk_disable'
                        ? $this->setUserDisabled($uid, true, $currentUserId)
                        : $this->deleteSpamUser($uid, $currentUserId);
                    if ($ok) {
                        $count++;
                    } else {
                        $skipped++;
                    }
                }
                $verb = $op === 'bulk_disable' ? 'dinonaktifkan' : 'dihapus';
                $message = "{$count} akun berhasil {$verb}" . ($skipped > 0 ? " ({$skipped} dilewati karena dilindungi/aktif)." : '.');
                break;

            case 'delete_file':
                $relPath = (string) $request->getUserVar('rel_path');
                [$ok, $msg] = $this->deleteDangerousFile($relPath);
                $type = $ok ? 'ok' : 'err';
                $message = $msg;
                $tab = 'files';
                break;

            case 'batch_disable_suspects':
                $search = trim((string) $request->getUserVar('q'));
                $batchSize = max(10, min(100, (int) ($request->getUserVar('batch_size') ?: 50)));
                $scan = $this->scanSpamUsers('suspect', $search, 1, $batchSize);
                $processed = 0;
                $skipped = 0;
                foreach ($scan['items'] as $u) {
                    [$ok, ] = $this->setUserDisabled((int) $u->user_id, true, $currentUserId);
                    if ($ok) {
                        $processed++;
                    } else {
                        $skipped++;
                    }
                }
                $hasMore = $processed > 0 && !empty($scan['has_more']);
                if ($processed > 0) {
                    $this->clearAlertCache();
                }
                header('Content-Type: application/json; charset=utf-8');
                echo json_encode([
                    'ok' => true,
                    'processed' => $processed,
                    'skipped' => $skipped,
                    'has_more' => $hasMore,
                ], JSON_UNESCAPED_UNICODE);
                exit;

            default:
                $type = 'err';
                $message = 'Aksi tidak dikenal.';
        }

        if ($type === 'ok') {
            $this->clearAlertCache();
        }

        $session = $request->getSession();
        if ($session) {
            $session->setSessionVar('sss_flash', ['type' => $type, 'message' => $message]);
        }
        $dispatcher = $request->getDispatcher();
        $redirectParams = ['tab' => $tab];
        if ($tab === 'spam') {
            $filter = (string) $request->getUserVar('filter');
            if (in_array($filter, ['suspect', 'all_inactive', 'disabled'], true)) {
                $redirectParams['filter'] = $filter;
            }
            $q = trim((string) $request->getUserVar('q'));
            if ($q !== '') {
                $redirectParams['q'] = $q;
            }
            $page = max(1, (int) $request->getUserVar('page'));
            if ($page > 1) {
                $redirectParams['page'] = $page;
            }
            $perPage = (int) $request->getUserVar('per_page');
            if (in_array($perPage, [50, 100, 200, 300], true) && $perPage !== 50) {
                $redirectParams['per_page'] = $perPage;
            }
        }
        $redirectUrl = $dispatcher->url($request, Application::ROUTE_PAGE, null, 'securityscanner', 'index', null, $redirectParams);
        $request->redirectUrl($redirectUrl);
    }

    private function scanSpamUsers(string $filter, string $search, int $page = 1, int $perPage = 50): array
    {
        $query = DB::table('users as u')
            ->select('u.user_id', 'u.username', 'u.email', 'u.country', 'u.date_registered', 'u.date_last_login', 'u.disabled')
            ->whereNotExists(function ($q) {
                $q->select(DB::raw(1))
                    ->from('user_user_groups as uug')
                    ->join('user_groups as ug', 'uug.user_group_id', '=', 'ug.user_group_id')
                    ->whereColumn('uug.user_id', 'u.user_id')
                    ->whereIn('ug.role_id', [Role::ROLE_ID_SITE_ADMIN, Role::ROLE_ID_MANAGER]);
            });

        if ($filter !== 'disabled') {
            $query->whereNotExists(function ($q) {
                $q->select(DB::raw(1))
                    ->from('stage_assignments as sa')
                    ->whereColumn('sa.user_id', 'u.user_id');
            })->whereNotExists(function ($q) {
                $q->select(DB::raw(1))
                    ->from('review_assignments as ra')
                    ->whereColumn('ra.reviewer_id', 'u.user_id');
            });
        }

        if ($filter === 'disabled') {
            $query->where('u.disabled', 1);
        } else {
            $query->where('u.disabled', 0);
        }

        if ($search !== '') {
            $like = '%' . $search . '%';
            $query->where(function ($q) use ($like) {
                $q->where('u.username', 'like', $like)
                    ->orWhere('u.email', 'like', $like);
            });
        }

        $results = [];
        $total = null;
        $hasMore = false;

        if ($filter !== 'suspect') {
            $total = (clone $query)->count();
            $offset = ($page - 1) * $perPage;
            $rows = (clone $query)
                ->orderByDesc('u.date_registered')
                ->offset($offset)
                ->limit($perPage)
                ->get();
            $results = $this->hydrateSpamUserRows($rows, $filter);
            $hasMore = ($offset + count($results)) < $total;
            return ['items' => $results, 'total' => $total, 'has_more' => $hasMore];
        }

        $targetEnd = $page * $perPage;
        $needCount = $targetEnd + 1;
        $batchSize = 300;
        $offset = 0;

        while (count($results) < $needCount) {
            $rows = (clone $query)
                ->orderByDesc('u.date_registered')
                ->offset($offset)
                ->limit($batchSize)
                ->get();

            if ($rows->isEmpty()) {
                break;
            }
            $offset += $rows->count();

            foreach ($this->hydrateSpamUserRows($rows, $filter) as $row) {
                if (!$row->strong_bot) {
                    continue;
                }
                $results[] = $row;
                if (count($results) >= $needCount) {
                    break;
                }
            }

            if ($rows->count() < $batchSize) {
                break;
            }
        }

        $hasMore = count($results) > $targetEnd;
        if (!$hasMore) {
            $total = count($results);
        }
        $items = array_slice($results, ($page - 1) * $perPage, $perPage);

        return ['items' => $items, 'total' => $total, 'has_more' => $hasMore];
    }

    private function hydrateSpamUserRows($rows, string $filter): array
    {
        $userIds = $rows->pluck('user_id')->all();
        $profiles = [];
        $submissionCounts = [];
        $reviewCounts = [];

        if (!empty($userIds)) {
            $settingsRows = DB::table('user_settings')
                ->select('user_id', 'setting_name', 'setting_value')
                ->whereIn('user_id', $userIds)
                ->whereIn('setting_name', ['givenName', 'familyName', 'affiliation'])
                ->get();
            foreach ($settingsRows as $s) {
                $uid = (int) $s->user_id;
                if (!isset($profiles[$uid][$s->setting_name]) && trim((string) $s->setting_value) !== '') {
                    $profiles[$uid][$s->setting_name] = trim((string) $s->setting_value);
                }
            }

            if ($filter === 'disabled') {
                $submissionCounts = DB::table('stage_assignments')
                    ->select('user_id', DB::raw('COUNT(DISTINCT submission_id) as cnt'))
                    ->whereIn('user_id', $userIds)
                    ->groupBy('user_id')
                    ->pluck('cnt', 'user_id')
                    ->all();
                $reviewCounts = DB::table('review_assignments')
                    ->select('reviewer_id', DB::raw('COUNT(*) as cnt'))
                    ->whereIn('reviewer_id', $userIds)
                    ->groupBy('reviewer_id')
                    ->pluck('cnt', 'reviewer_id')
                    ->all();
            }
        }

        $hydrated = [];
        foreach ($rows as $row) {
            $uid = (int) $row->user_id;
            $row->given_name = $profiles[$uid]['givenName'] ?? '';
            $row->family_name = $profiles[$uid]['familyName'] ?? '';
            $row->affiliation = $profiles[$uid]['affiliation'] ?? '';
            $row->submission_count = (int) ($submissionCounts[$uid] ?? 0);
            $row->review_count = (int) ($reviewCounts[$uid] ?? 0);

            [$reasons, $strongBot, $severity] = $this->evaluateSpamReasons($row);
            $row->reasons = $reasons;
            $row->strong_bot = $strongBot;
            $row->severity = $severity;
            $hydrated[] = $row;
        }

        return $hydrated;
    }

    private function evaluateSpamReasons(object $user): array
    {
        $reasons = [];
        $strongBot = false;
        $score = 0;
        $username = (string) $user->username;
        $email = strtolower((string) $user->email);
        $domain = substr(strrchr($email, '@') ?: '', 1);
        $givenName = trim((string) ($user->given_name ?? ''));
        $affiliation = trim((string) ($user->affiliation ?? ''));

        if ($givenName !== '' && strcasecmp($givenName, $username) === 0) {
            $reasons[] = 'Given Name = Username';
            $strongBot = true;
            $score += 2;
        }
        if ($affiliation !== '' && mb_strlen($affiliation) <= 3) {
            $reasons[] = "Afiliasi tidak wajar ({$affiliation})";
            $strongBot = true;
            $score += 2;
        }
        if (preg_match('/[a-z]{6,}\d{2,}$/i', $username) || preg_match('/^[a-z0-9]{12,}$/i', $username)) {
            $reasons[] = 'Username pola acak/berangka';
            $strongBot = true;
            $score += 2;
        }
        if ($domain !== '' && in_array($domain, self::RISKY_EMAIL_DOMAINS, true)) {
            $reasons[] = "Domain email berisiko ({$domain})";
            $strongBot = true;
            $score += 2;
        }
        if ($domain !== '' && str_ends_with($domain, '.ru')) {
            $reasons[] = 'Email TLD .ru';
            $strongBot = true;
            $score += 2;
        }

        $regTs = $user->date_registered ? strtotime((string) $user->date_registered) : 0;
        $loginTs = $user->date_last_login ? strtotime((string) $user->date_last_login) : 0;

        if ($loginTs === 0 || ($regTs > 0 && abs($loginTs - $regTs) <= 120)) {
            $reasons[] = 'Tidak ada aktivitas pasca daftar';
            $score += 1;
        }

        if ($regTs > 0 && (time() - $regTs) <= 14 * 86400) {
            $reasons[] = 'Terdaftar <= 14 hari tanpa naskah/review';
            $score += 1;
        }

        $severity = $score >= 4 ? 'high' : ($strongBot ? 'medium' : 'low');
        return [$reasons, $strongBot, $severity];
    }

    private function setUserDisabled(int $userId, bool $disabled, int $currentUserId): array
    {
        if ($userId <= 0 || $userId === $currentUserId) {
            return [false, 'Tidak dapat mengubah status akun Anda sendiri.'];
        }
        if ($this->isProtectedRole($userId)) {
            return [false, "Akun #{$userId} memiliki role Site Admin/Journal Manager dan dilindungi."];
        }

        $user = Repo::user()->get($userId);
        if (!$user) {
            return [false, "Akun #{$userId} tidak ditemukan."];
        }

        Repo::user()->edit($user, ['disabled' => $disabled]);
        $label = $disabled ? 'dinonaktifkan' : 'diaktifkan kembali';
        return [true, "Akun {$user->getUsername()} (#{$userId}) berhasil {$label}."];
    }

    private function deleteSpamUser(int $userId, int $currentUserId): array
    {
        if ($userId <= 0 || $userId === $currentUserId) {
            return [false, 'Tidak dapat menghapus akun Anda sendiri.'];
        }
        if ($this->isProtectedRole($userId)) {
            return [false, "Akun #{$userId} memiliki role Site Admin/Journal Manager dan tidak boleh dihapus."];
        }
        if ($this->hasAcademicActivity($userId)) {
            return [false, "Akun #{$userId} memiliki riwayat naskah/review/catatan dan tidak boleh dihapus."];
        }

        $user = Repo::user()->get($userId);
        if (!$user) {
            return [false, "Akun #{$userId} tidak ditemukan."];
        }

        $username = $user->getUsername();
        Repo::user()->delete($user);
        return [true, "Akun {$username} (#{$userId}) berhasil dihapus permanen."];
    }

    private function isProtectedRole(int $userId): bool
    {
        return DB::table('user_user_groups as uug')
            ->join('user_groups as ug', 'uug.user_group_id', '=', 'ug.user_group_id')
            ->where('uug.user_id', $userId)
            ->whereIn('ug.role_id', [Role::ROLE_ID_SITE_ADMIN, Role::ROLE_ID_MANAGER])
            ->exists();
    }

    private function hasAcademicActivity(int $userId): bool
    {
        if (DB::table('stage_assignments')->where('user_id', $userId)->exists()) {
            return true;
        }
        if (DB::table('review_assignments')->where('reviewer_id', $userId)->exists()) {
            return true;
        }
        if (DB::table('edit_decisions')->where('editor_id', $userId)->exists()) {
            return true;
        }
        if (DB::table('notes')->where('user_id', $userId)->exists()) {
            return true;
        }
        return false;
    }

    private function scanFilesDir(): array
    {
        $rawDir = (string) Config::getVar('files', 'files_dir');
        $filesDir = realpath($rawDir);
        if ($filesDir === false || !is_dir($filesDir)) {
            return [];
        }

        $found = [];
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($filesDir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST,
            \RecursiveIteratorIterator::CATCH_GET_CHILD
        );

        foreach ($it as $fileInfo) {
            if (!$fileInfo->isFile()) {
                continue;
            }
            $ext = strtolower($fileInfo->getExtension());
            $name = strtolower($fileInfo->getFilename());
            if (in_array($ext, self::DANGEROUS_EXTENSIONS, true) || $name === '.htaccess') {
                $fullPath = $fileInfo->getPathname();
                $relPath = str_replace(DIRECTORY_SEPARATOR, '/', ltrim(substr($fullPath, strlen($filesDir)), DIRECTORY_SEPARATOR));
                $severity = str_starts_with($relPath, 'temp/')
                    ? 'medium'
                    : ($name === '.htaccess' ? 'high' : 'critical');
                $found[] = [
                    'rel_path' => $relPath,
                    'size' => $fileInfo->getSize(),
                    'mtime' => date('Y-m-d H:i:s', $fileInfo->getMTime()),
                    'ext' => $ext ?: $name,
                    'severity' => $severity,
                ];
            }
        }

        usort($found, fn($a, $b) => strcmp($b['mtime'], $a['mtime']));
        return $found;
    }

    private function deleteDangerousFile(string $relPath): array
    {
        $relPath = str_replace(['..', "\0"], '', $relPath);
        $relPath = ltrim($relPath, '/\\');
        if ($relPath === '') {
            return [false, 'Path file tidak valid.'];
        }

        $filesDir = realpath((string) Config::getVar('files', 'files_dir'));
        if ($filesDir === false) {
            return [false, 'files_dir tidak ditemukan.'];
        }

        $target = realpath($filesDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relPath));
        if ($target === false || !str_starts_with($target, $filesDir . DIRECTORY_SEPARATOR) || !is_file($target)) {
            return [false, 'File tidak ditemukan atau berada di luar files_dir.'];
        }

        $ext = strtolower(pathinfo($target, PATHINFO_EXTENSION));
        $base = strtolower(basename($target));
        if (!in_array($ext, self::DANGEROUS_EXTENSIONS, true) && $base !== '.htaccess') {
            return [false, 'Ekstensi file tidak termasuk daftar berbahaya.'];
        }

        if (!@unlink($target)) {
            return [false, "Gagal menghapus {$relPath} (cek permission file)."];
        }
        return [true, "File berbahaya {$relPath} berhasil dihapus."];
    }

    private function auditAdminsAndPlugins(): array
    {
        $admins = DB::table('users as u')
            ->join('user_user_groups as uug', 'u.user_id', '=', 'uug.user_id')
            ->join('user_groups as ug', 'uug.user_group_id', '=', 'ug.user_group_id')
            ->select('u.user_id', 'u.username', 'u.email', 'u.date_last_login', 'u.disabled', 'ug.role_id')
            ->whereIn('ug.role_id', [Role::ROLE_ID_SITE_ADMIN, Role::ROLE_ID_MANAGER])
            ->distinct()
            ->orderBy('ug.role_id')
            ->orderByDesc('u.date_last_login')
            ->get()
            ->all();

        $pluginsDir = dirname(__DIR__);
        $plugins = [];
        if (is_dir($pluginsDir)) {
            foreach (scandir($pluginsDir) as $entry) {
                if ($entry === '.' || $entry === '..') {
                    continue;
                }
                $full = $pluginsDir . DIRECTORY_SEPARATOR . $entry;
                if (is_dir($full)) {
                    $plugins[] = [
                        'name' => $entry,
                        'is_core' => in_array($entry, self::CORE_GENERIC_PLUGINS, true),
                        'mtime' => date('Y-m-d H:i:s', filemtime($full)),
                    ];
                }
            }
            usort($plugins, fn($a, $b) => ($a['is_core'] <=> $b['is_core']) ?: strcmp($b['mtime'], $a['mtime']));
        }

        return ['admins' => $admins, 'plugins' => $plugins];
    }

    private function buildSecuritySummary(array $suspectScan, array $dangerousFiles, array $auditData): array
    {
        $suspectUsers = $suspectScan['items'] ?? [];
        $spamHasMore = !empty($suspectScan['has_more']);
        $counts = ['critical' => 0, 'high' => 0, 'medium' => 0];
        foreach ($dangerousFiles as $f) {
            $sev = $f['severity'] ?? 'high';
            if (isset($counts[$sev])) {
                $counts[$sev]++;
            }
        }
        foreach ($suspectUsers as $u) {
            $sev = $u->severity ?? 'medium';
            if (isset($counts[$sev])) {
                $counts[$sev]++;
            }
        }
        $nonCorePlugins = 0;
        foreach (($auditData['plugins'] ?? []) as $p) {
            if (empty($p['is_core'])) {
                $nonCorePlugins++;
                $counts['high']++;
            }
        }

        $penalty = ($counts['critical'] * 25) + ($nonCorePlugins * 15) + min(30, count($suspectUsers) * 2);
        $score = max(0, 100 - $penalty);
        $statusLabel = $counts['critical'] > 0
            ? 'Kritis — Segera Bersihkan!'
            : ($score >= 85 ? 'Aman Terkendali' : 'Perlu Perhatian');
        $statusClass = $counts['critical'] > 0 ? 'sev-critical' : ($score >= 85 ? 'sev-ok' : 'sev-high');

        return [
            'score' => $score,
            'status_label' => $statusLabel,
            'status_class' => $statusClass,
            'spam_count' => count($suspectUsers),
            'spam_has_more' => $spamHasMore,
            'files_count' => count($dangerousFiles),
            'non_core_plugins' => $nonCorePlugins,
            'admin_count' => count($auditData['admins'] ?? []),
            'counts' => $counts,
        ];
    }

    /**
     * Hitung ringkasan cepat untuk alert dashboard admin (dipakai saat cache belum ada / kedaluwarsa).
     */
    public static function getQuickAlertSummary(int $spamLimit = 50): array
    {
        $handler = new self();
        $spam = $handler->scanSpamUsers('suspect', '', 1, $spamLimit);
        $files = $handler->scanFilesDir();
        return [
            'spam_count' => count($spam['items'] ?? []),
            'spam_has_more' => !empty($spam['has_more']),
            'files_count' => count($files),
            'updated_at' => time(),
        ];
    }

    private function saveAlertCache(int $spamCount, bool $spamHasMore, int $filesCount): void
    {
        $plugin = PluginRegistry::getPlugin('generic', 'securityspamscannerplugin');
        if ($plugin) {
            $plugin->updateSetting(0, 'alertCache', json_encode([
                'spam_count' => $spamCount,
                'spam_has_more' => $spamHasMore,
                'files_count' => $filesCount,
                'updated_at' => time(),
            ]));
        }
    }

    private function clearAlertCache(): void
    {
        $plugin = PluginRegistry::getPlugin('generic', 'securityspamscannerplugin');
        if ($plugin) {
            $plugin->updateSetting(0, 'alertCache', '');
        }
    }

    private function severityBadge(string $severity): string
    {
        return match ($severity) {
            'critical' => '<span class="badge badge-critical">Kritis</span>',
            'high' => '<span class="badge badge-red">Tinggi</span>',
            'medium' => '<span class="badge badge-amber">Sedang</span>',
            default => '<span class="badge">Rendah</span>',
        };
    }

    private function e(string $val): string
    {
        return htmlspecialchars($val, ENT_QUOTES, 'UTF-8');
    }

    private function renderPage(
        $request,
        string $tab,
        string $filter,
        string $search,
        int $page,
        int $perPage,
        ?array $flash,
        array $spamScan,
        array $dangerousFiles,
        array $auditData,
        array $summary
    ): void {
        $spamUsers = $spamScan['items'] ?? [];
        $spamTotal = $spamScan['total'] ?? null;
        $spamHasMore = !empty($spamScan['has_more']);
        $dispatcher = $request->getDispatcher();
        $basePageUrl = $dispatcher->url($request, Application::ROUTE_PAGE, null, 'securityscanner', 'index');
        $actionUrl = $dispatcher->url($request, Application::ROUTE_PAGE, null, 'securityscanner', 'action');
        $dashboardUrl = $dispatcher->url($request, Application::ROUTE_PAGE, null, 'submissions');
        $csrf = (string) $request->getSession()->getCSRFToken();

        header('Content-Type: text/html; charset=utf-8');
        ?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security &amp; Spam Scanner — OJS Admin</title>
<style>
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f6f9;color:#1f2937;margin:0;padding:24px}
  .wrap{max-width:1180px;margin:0 auto}
  .header{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;flex-wrap:wrap;gap:12px}
  h1{font-size:20px;margin:0}
  .btn{display:inline-block;padding:7px 13px;border-radius:6px;border:1px solid #d1d5db;background:#fff;color:#111827;text-decoration:none;font-size:13px;cursor:pointer}
  .btn-primary{background:#006798;border-color:#006798;color:#fff}
  .btn-danger{background:#dc2626;border-color:#dc2626;color:#fff}
  .btn-warn{background:#d97706;border-color:#d97706;color:#fff}
  .tabs{display:flex;gap:8px;margin-bottom:16px;border-bottom:1px solid #d1d5db;padding-bottom:10px}
  .tab{padding:8px 14px;border-radius:6px;text-decoration:none;color:#374151;background:#e5e7eb;font-size:13px;font-weight:600}
  .tab.active{background:#006798;color:#fff}
  .card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:16px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
  .flash{padding:10px 14px;border-radius:6px;margin-bottom:14px;font-size:13px}
  .flash.ok{background:#dcfce7;border:1px solid #86efac;color:#166534}
  .flash.err{background:#fee2e2;border:1px solid #fca5a5;color:#991b1b}
  .toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;align-items:center}
  input[type=text],select{padding:7px 10px;border:1px solid #d1d5db;border-radius:6px;font-size:13px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{padding:8px 10px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top}
  th{background:#f9fafb;font-weight:600;color:#374151}
  .badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:11px;font-weight:600;background:#e5e7eb;color:#374151;margin:1px 2px}
  .badge-red{background:#fee2e2;color:#991b1b}
  .badge-critical{background:#7f1d1d;color:#fff}
  .badge-amber{background:#fef3c7;color:#92400e}
  .badge-green{background:#dcfce7;color:#166534}
  .muted{color:#6b7280;font-size:12px}
  .actions-cell{white-space:nowrap;display:flex;gap:6px}
  .kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-bottom:14px}
  .kpi{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:14px 16px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
  .kpi-label{font-size:12px;color:#6b7280;margin-bottom:4px}
  .kpi-val{font-size:24px;font-weight:700;line-height:1.2}
  .kpi-sub{font-size:12px;color:#6b7280;margin-top:4px}
  .sev-ok{color:#166534}.sev-high{color:#d97706}.sev-critical{color:#dc2626}
  .sev-bar-wrap{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px;margin-bottom:16px}
  .sev-bar{display:flex;height:10px;border-radius:999px;overflow:hidden;background:#e5e7eb;margin:8px 0}
  .seg-crit{background:#7f1d1d}.seg-high{background:#dc2626}.seg-med{background:#f59e0b}.seg-ok{background:#16a34a}
  .sev-legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:#374151}
  .dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:4px}
  .footer{margin-top:20px;padding-top:14px;border-top:1px solid #e5e7eb;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;font-size:12px;color:#6b7280}
  .footer a{color:#006798;text-decoration:none}
  .footer a:hover{text-decoration:underline}
  .pagination{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-top:14px;padding-top:12px;border-top:1px solid #e5e7eb}
  .page-links{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
  .btn.disabled{opacity:.45;pointer-events:none}
  .batch-box{display:none;background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:12px 14px;margin-bottom:14px}
  .batch-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;font-size:13px;margin-bottom:8px}
  .progress-track{height:10px;background:#e5e7eb;border-radius:999px;overflow:hidden}
  .progress-fill{height:100%;width:0%;background:#d97706;transition:width .25s ease}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1>Security &amp; Spam Scanner</h1>
      <div class="muted">Khusus Site Administrator OJS — Audit akun spam, file berbahaya di <code>files_dir</code>, dan hak akses admin/plugin.</div>
    </div>
    <a class="btn" href="<?= $this->e($dashboardUrl) ?>">&larr; Kembali ke Dashboard OJS</a>
  </div>

  <?php if ($flash): ?>
    <div class="flash <?= $flash['type'] === 'ok' ? 'ok' : 'err' ?>"><?= $this->e($flash['message']) ?></div>
  <?php endif; ?>

  <?php
    $cCrit = (int) $summary['counts']['critical'];
    $cHigh = (int) $summary['counts']['high'];
    $cMed = (int) $summary['counts']['medium'];
    $cTotal = max(1, $cCrit + $cHigh + $cMed);
  ?>
  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Skor Kesehatan Keamanan</div>
      <div class="kpi-val <?= $this->e($summary['status_class']) ?>"><?= (int) $summary['score'] ?>/100</div>
      <div class="kpi-sub"><?= $this->e($summary['status_label']) ?></div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Indikasi Kuat Akun Bot/Spam</div>
      <div class="kpi-val <?= $summary['spam_count'] > 0 ? 'sev-high' : 'sev-ok' ?>"><?= (int) $summary['spam_count'] ?><?= !empty($summary['spam_has_more']) ? '+' : '' ?></div>
      <div class="kpi-sub"><?= !empty($summary['spam_has_more']) ? 'Lebih dari 300 akun berpola bot' : 'Akun tanpa naskah &amp; berpola bot' ?></div>
    </div>
    <div class="kpi">
      <div class="kpi-label">File Berbahaya (files_dir)</div>
      <div class="kpi-val <?= $summary['files_count'] > 0 ? 'sev-critical' : 'sev-ok' ?>"><?= (int) $summary['files_count'] ?></div>
      <div class="kpi-sub"><?= $summary['files_count'] === 0 ? 'Bersih dari skrip berbahaya' : 'Perlu segera dihapus' ?></div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Plugin Non-Standar / Admin</div>
      <div class="kpi-val <?= $summary['non_core_plugins'] > 0 ? 'sev-high' : 'sev-ok' ?>"><?= (int) $summary['non_core_plugins'] ?> <span style="font-size:14px;color:#6b7280;font-weight:400">/ <?= (int) $summary['admin_count'] ?> Admin</span></div>
      <div class="kpi-sub"><?= $summary['non_core_plugins'] === 0 ? 'Semua plugin terdaftar' : 'Ada plugin non-standar' ?></div>
    </div>
  </div>

  <div class="sev-bar-wrap">
    <div style="display:flex;justify-content:space-between;font-size:12px;font-weight:600">
      <span>Distribusi Tingkat Keparahan Temuan</span>
      <span class="muted">Total temuan aktif: <?= $cCrit + $cHigh + $cMed ?></span>
    </div>
    <div class="sev-bar">
      <?php if ($cCrit + $cHigh + $cMed === 0): ?>
        <div class="seg-ok" style="width:100%"></div>
      <?php else: ?>
        <?php if ($cCrit > 0): ?><div class="seg-crit" style="width:<?= round($cCrit / $cTotal * 100, 1) ?>%"></div><?php endif; ?>
        <?php if ($cHigh > 0): ?><div class="seg-high" style="width:<?= round($cHigh / $cTotal * 100, 1) ?>%"></div><?php endif; ?>
        <?php if ($cMed > 0): ?><div class="seg-med" style="width:<?= round($cMed / $cTotal * 100, 1) ?>%"></div><?php endif; ?>
      <?php endif; ?>
    </div>
    <div class="sev-legend">
      <span><i class="dot seg-crit"></i>Kritis: <strong><?= $cCrit ?></strong></span>
      <span><i class="dot seg-high"></i>Tinggi: <strong><?= $cHigh ?></strong></span>
      <span><i class="dot seg-med"></i>Sedang: <strong><?= $cMed ?></strong></span>
      <span><i class="dot seg-ok"></i>Status Dasar: <strong><?= ($cCrit + $cHigh + $cMed === 0) ? 'Bersih' : 'Terpantau' ?></strong></span>
    </div>
  </div>

  <div class="tabs">
    <a class="tab <?= $tab === 'spam' ? 'active' : '' ?>" href="<?= $this->e($basePageUrl) ?>?tab=spam">1. Scan Akun Spam/Bot</a>
    <a class="tab <?= $tab === 'files' ? 'active' : '' ?>" href="<?= $this->e($basePageUrl) ?>?tab=files">2. Scan File Berbahaya (files_dir)</a>
    <a class="tab <?= $tab === 'audit' ? 'active' : '' ?>" href="<?= $this->e($basePageUrl) ?>?tab=audit">3. Audit Admin &amp; Plugin</a>
  </div>

  <div class="card">
  <?php if ($tab === 'spam'): ?>
    <form method="get" action="<?= $this->e($basePageUrl) ?>" class="toolbar">
      <input type="hidden" name="tab" value="spam">
      <select name="filter">
        <option value="suspect" <?= $filter === 'suspect' ? 'selected' : '' ?>>Indikasi Kuat Spam/Bot</option>
        <option value="all_inactive" <?= $filter === 'all_inactive' ? 'selected' : '' ?>>Semua Akun Tanpa Naskah/Review</option>
        <option value="disabled" <?= $filter === 'disabled' ? 'selected' : '' ?>>Akun Sudah Dinonaktifkan</option>
      </select>
      <input type="text" name="q" value="<?= $this->e($search) ?>" placeholder="Cari username / email...">
      <select name="per_page" title="Jumlah per halaman">
        <?php foreach ([50, 100, 200, 300] as $pp): ?>
          <option value="<?= $pp ?>" <?= $perPage === $pp ? 'selected' : '' ?>><?= $pp ?> / hal</option>
        <?php endforeach; ?>
      </select>
      <button type="submit" class="btn btn-primary">Filter</button>
      <span class="muted">
        Menampilkan <strong><?= count($spamUsers) ?></strong> akun
        <?php if ($spamTotal !== null): ?>
          dari total <strong><?= (int) $spamTotal ?></strong>
        <?php elseif ($spamHasMore): ?>
          (halaman <?= $page ?>, masih ada halaman berikutnya)
        <?php endif; ?>
      </span>
    </form>

    <form method="post" action="<?= $this->e($actionUrl) ?>" id="bulkForm">
      <input type="hidden" name="csrfToken" value="<?= $this->e($csrf) ?>">
      <input type="hidden" name="tab" value="spam">
      <input type="hidden" name="filter" value="<?= $this->e($filter) ?>">
      <input type="hidden" name="q" value="<?= $this->e($search) ?>">
      <input type="hidden" name="page" value="<?= (int) $page ?>">
      <input type="hidden" name="per_page" value="<?= (int) $perPage ?>">
      <div class="toolbar">
        <button type="submit" name="op" value="bulk_disable" class="btn btn-warn" onclick="return confirm('Nonaktifkan semua akun yang dicentang?')">Nonaktifkan Terpilih</button>
        <button type="submit" name="op" value="bulk_delete" class="btn btn-danger" onclick="return confirm('HAPUS PERMANEN semua akun yang dicentang? Hanya akun tanpa riwayat akademik yang akan dihapus.')">Hapus Permanen Terpilih</button>
        <?php if ($filter === 'suspect' && !empty($spamUsers)): ?>
          <button type="button" id="btnBatchDisableAll" class="btn btn-primary" style="margin-left:auto">Disable Semua Suspect (Auto Batch)</button>
        <?php endif; ?>
      </div>
      <?php if ($filter === 'suspect'): ?>
        <div id="batchProgressBox" class="batch-box">
          <div class="batch-head">
            <span id="batchProgressText">Mempersiapkan batch...</span>
            <button type="button" id="btnBatchStop" class="btn">Hentikan</button>
          </div>
          <div class="progress-track"><div id="batchProgressFill" class="progress-fill"></div></div>
        </div>
      <?php endif; ?>
      <table>
        <thead>
          <tr>
            <th><input type="checkbox" onclick="document.querySelectorAll('.uid-cb').forEach(c=>c.checked=this.checked)"></th>
            <th>ID</th>
            <th>Username &amp; Email</th>
            <th>Nama, Negara &amp; Afiliasi</th>
            <th>Submit / Review</th>
            <th>Daftar / Login Terakhir</th>
            <th>Keparahan</th>
            <th>Indikasi</th>
            <th>Aksi</th>
          </tr>
        </thead>
        <tbody>
        <?php if (empty($spamUsers)): ?>
          <tr><td colspan="9" class="muted">Tidak ada akun yang cocok dengan filter saat ini.</td></tr>
        <?php else: foreach ($spamUsers as $u): ?>
          <tr>
            <td><input type="checkbox" class="uid-cb" name="user_ids[]" value="<?= (int) $u->user_id ?>"></td>
            <td><?= (int) $u->user_id ?></td>
            <td>
              <strong><?= $this->e((string) $u->username) ?></strong><br>
              <span class="muted"><?= $this->e((string) $u->email) ?></span>
            </td>
            <td>
              <?= $this->e(trim((string) $u->given_name . ' ' . (string) $u->family_name) ?: '-') ?>
              <?php if (!empty($u->country)): ?>
                <span class="badge"><?= $this->e((string) $u->country) ?></span>
              <?php endif; ?><br>
              <span class="muted"><?= $this->e((string) ($u->affiliation ?: '-')) ?></span>
            </td>
            <td>
              <?php if ((int) $u->submission_count === 0 && (int) $u->review_count === 0): ?>
                <span class="badge">Belum pernah (0 / 0)</span>
              <?php else: ?>
                <span class="badge badge-green"><?= (int) $u->submission_count ?> Naskah / <?= (int) $u->review_count ?> Review</span>
              <?php endif; ?>
            </td>
            <td>
              Daftar: <?= $this->e((string) $u->date_registered) ?><br>
              <span class="muted">Login: <?= $this->e((string) ($u->date_last_login ?: '-')) ?></span>
            </td>
            <td><?= $this->severityBadge((string) ($u->severity ?? 'low')) ?></td>
            <td>
              <?php if (empty($u->reasons)): ?>
                <span class="badge">Tanpa naskah/review</span>
              <?php else: foreach ($u->reasons as $r): ?>
                <span class="badge badge-amber"><?= $this->e($r) ?></span>
              <?php endforeach; endif; ?>
            </td>
            <td class="actions-cell">
              <?php if ((int) $u->disabled === 0): ?>
                <button type="submit" formaction="<?= $this->e($actionUrl) ?>" name="op" value="disable_user" onclick="this.form.user_id.value=<?= (int) $u->user_id ?>" class="btn btn-warn">Disable</button>
              <?php else: ?>
                <button type="submit" formaction="<?= $this->e($actionUrl) ?>" name="op" value="enable_user" onclick="this.form.user_id.value=<?= (int) $u->user_id ?>" class="btn">Aktifkan</button>
              <?php endif; ?>
              <button type="submit" formaction="<?= $this->e($actionUrl) ?>" name="op" value="delete_user" data-user-id="<?= (int) $u->user_id ?>" data-confirm="Hapus permanen <?= $this->e((string) $u->username) ?>?" class="btn btn-danger js-delete-user">Hapus</button>
            </td>
          </tr>
        <?php endforeach; endif; ?>
        </tbody>
      </table>
      <input type="hidden" name="user_id" value="0">
    </form>
    <?php
      $totalPages = $spamTotal !== null ? max(1, (int) ceil($spamTotal / $perPage)) : null;
      $pageBaseParams = ['tab' => 'spam', 'filter' => $filter, 'q' => $search, 'per_page' => $perPage];
      $prevUrl = $basePageUrl . '?' . http_build_query($pageBaseParams + ['page' => max(1, $page - 1)]);
      $nextUrl = $basePageUrl . '?' . http_build_query($pageBaseParams + ['page' => $page + 1]);
    ?>
    <div class="pagination">
      <span class="muted">
        Halaman <strong><?= (int) $page ?></strong><?= $totalPages !== null ? ' dari <strong>' . $totalPages . '</strong>' : '' ?>
      </span>
      <div class="page-links">
        <a class="btn <?= $page <= 1 ? 'disabled' : '' ?>" href="<?= $this->e($prevUrl) ?>">&laquo; Sebelumnya</a>
        <?php if ($totalPages !== null): ?>
          <?php
            $startPage = max(1, $page - 2);
            $endPage = min($totalPages, $page + 2);
            for ($p = $startPage; $p <= $endPage; $p++):
              $pUrl = $basePageUrl . '?' . http_build_query($pageBaseParams + ['page' => $p]);
          ?>
            <a class="btn <?= $p === $page ? 'btn-primary' : '' ?>" href="<?= $this->e($pUrl) ?>"><?= $p ?></a>
          <?php endfor; ?>
        <?php endif; ?>
        <a class="btn <?= !$spamHasMore ? 'disabled' : '' ?>" href="<?= $this->e($nextUrl) ?>">Berikutnya &raquo;</a>
      </div>
    </div>

  <?php elseif ($tab === 'files'): ?>
    <p class="muted">Memindai <code>files_dir</code> untuk ekstensi skrip berbahaya (<code>.php</code>, <code>.phtml</code>, <code>.phar</code>, <code>.sh</code>, <code>.cgi</code>, <code>.pl</code>, <code>.py</code>, <code>.htaccess</code>).</p>
    <table>
      <thead>
        <tr>
          <th>Path Relatif di files_dir</th>
          <th>Ekstensi</th>
          <th>Keparahan</th>
          <th>Ukuran</th>
          <th>Modifikasi</th>
          <th>Aksi</th>
        </tr>
      </thead>
      <tbody>
      <?php if (empty($dangerousFiles)): ?>
        <tr><td colspan="6"><span class="badge badge-green">Bersih</span> Tidak ditemukan file skrip berbahaya di <code>files_dir</code>.</td></tr>
      <?php else: foreach ($dangerousFiles as $f): ?>
        <tr>
          <td><code><?= $this->e($f['rel_path']) ?></code></td>
          <td><span class="badge badge-red"><?= $this->e($f['ext']) ?></span></td>
          <td><?= $this->severityBadge((string) ($f['severity'] ?? 'high')) ?></td>
          <td><?= (int) $f['size'] ?> B</td>
          <td><?= $this->e($f['mtime']) ?></td>
          <td>
            <form method="post" action="<?= $this->e($actionUrl) ?>" style="margin:0" data-confirm="Hapus file <?= $this->e($f['rel_path']) ?>?">
              <input type="hidden" name="csrfToken" value="<?= $this->e($csrf) ?>">
              <input type="hidden" name="tab" value="files">
              <input type="hidden" name="op" value="delete_file">
              <input type="hidden" name="rel_path" value="<?= $this->e($f['rel_path']) ?>">
              <button type="submit" class="btn btn-danger">Hapus File</button>
            </form>
          </td>
        </tr>
      <?php endforeach; endif; ?>
      </tbody>
    </table>

  <?php else: ?>
    <h3>Akun Site Admin &amp; Journal Manager</h3>
    <table>
      <thead>
        <tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Status</th><th>Login Terakhir</th></tr>
      </thead>
      <tbody>
      <?php foreach ($auditData['admins'] as $a): ?>
        <tr>
          <td><?= (int) $a->user_id ?></td>
          <td><strong><?= $this->e((string) $a->username) ?></strong></td>
          <td><?= $this->e((string) $a->email) ?></td>
          <td><?= (int) $a->role_id === Role::ROLE_ID_SITE_ADMIN ? '<span class="badge badge-red">Site Admin</span>' : '<span class="badge badge-amber">Journal Manager</span>' ?></td>
          <td><?= (int) $a->disabled === 1 ? '<span class="badge">Disabled</span>' : '<span class="badge badge-green">Active</span>' ?></td>
          <td><?= $this->e((string) ($a->date_last_login ?: '-')) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>

    <h3 style="margin-top:22px">Plugin Terpasang di <code>plugins/generic/</code></h3>
    <table>
      <thead>
        <tr><th>Folder Plugin</th><th>Kategori</th><th>Terakhir Diubah</th></tr>
      </thead>
      <tbody>
      <?php foreach ($auditData['plugins'] as $p): ?>
        <tr>
          <td><code><?= $this->e($p['name']) ?></code></td>
          <td><?= $p['is_core'] ? '<span class="badge badge-green">Core / Terdaftar</span>' : '<span class="badge badge-red">Non-Standar (Periksa!)</span>' ?></td>
          <td><?= $this->e($p['mtime']) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>
  </div>
  <?php
    $pluginVersion = '1.0.6';
    $versionXml = @file_get_contents(__DIR__ . '/version.xml');
    if ($versionXml !== false && preg_match('/<release>([^<]+)<\/release>/', $versionXml, $m)) {
        $pluginVersion = preg_replace('/\.0$/', '', trim($m[1]));
    }
  ?>
  <footer class="footer">
    <span><strong>Security &amp; Spam Scanner</strong> v<?= $this->e($pluginVersion) ?> &mdash; Dikembangkan oleh Tim Pengelola Jurnal <strong>STIE Pelita Nusantara Semarang</strong></span>
    <span>Lisensi <a href="https://www.gnu.org/licenses/gpl-3.0.html" target="_blank" rel="noopener noreferrer">GPL-3.0</a> &middot; <a href="https://github.com/Haniel26/ojs-plugins" target="_blank" rel="noopener noreferrer">GitHub Repository</a></span>
  </footer>
</div>
<script>
document.querySelectorAll('.js-delete-user').forEach(function (btn) {
  btn.addEventListener('click', function (e) {
    if (!confirm(btn.getAttribute('data-confirm') || 'Hapus permanen?')) {
      e.preventDefault();
      return;
    }
    btn.form.user_id.value = btn.getAttribute('data-user-id') || '0';
  });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
  form.addEventListener('submit', function (e) {
    if (!confirm(form.getAttribute('data-confirm') || 'Lanjutkan?')) {
      e.preventDefault();
    }
  });
});
(function () {
  var startBtn = document.getElementById('btnBatchDisableAll');
  var box = document.getElementById('batchProgressBox');
  var textEl = document.getElementById('batchProgressText');
  var fillEl = document.getElementById('batchProgressFill');
  var stopBtn = document.getElementById('btnBatchStop');
  if (!startBtn || !box || !textEl || !fillEl || !stopBtn) return;

  var running = false;
  var stopRequested = false;

  stopBtn.addEventListener('click', function () {
    stopRequested = true;
    stopBtn.disabled = true;
    stopBtn.textContent = 'Menghentikan...';
  });

  startBtn.addEventListener('click', async function () {
    if (running) return;
    if (!confirm('Nonaktifkan SEMUA akun berpola bot/suspect secara bertahap (50 akun per batch)?')) {
      return;
    }

    running = true;
    stopRequested = false;
    startBtn.disabled = true;
    stopBtn.disabled = false;
    stopBtn.textContent = 'Hentikan';
    box.style.display = 'block';
    fillEl.style.width = '5%';

    var actionUrl = <?= json_encode($actionUrl, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?>;
    var csrfToken = <?= json_encode($csrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    var searchQ = <?= json_encode($search, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>;

    var batchNum = 0;
    var totalDisabled = 0;

    try {
      while (!stopRequested) {
        batchNum++;
        textEl.textContent = 'Menjalankan batch #' + batchNum + ' (' + totalDisabled + ' akun dinonaktifkan)...';

        var body = new URLSearchParams();
        body.set('op', 'batch_disable_suspects');
        body.set('csrfToken', csrfToken);
        body.set('q', searchQ);
        body.set('batch_size', '50');

        var resp = await fetch(actionUrl, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-Csrf-Token': csrfToken },
          body: body
        });
        if (!resp.ok) {
          throw new Error('HTTP ' + resp.status);
        }
        var data = await resp.json();
        if (!data || !data.ok) {
          throw new Error('Respons server tidak valid');
        }

        totalDisabled += (data.processed || 0);
        if (!data.has_more || (data.processed || 0) === 0) {
          fillEl.style.width = '100%';
          fillEl.style.background = '#16a34a';
          textEl.textContent = 'Selesai! Total ' + totalDisabled + ' akun suspect berhasil dinonaktifkan. Memuat ulang...';
          setTimeout(function () { window.location.reload(); }, 1200);
          return;
        }

        fillEl.style.width = Math.min(92, 10 + batchNum * 8) + '%';
      }

      textEl.textContent = 'Dihentikan oleh admin. Total ' + totalDisabled + ' akun berhasil dinonaktifkan. Memuat ulang...';
      setTimeout(function () { window.location.reload(); }, 1000);
    } catch (err) {
      fillEl.style.background = '#dc2626';
      textEl.textContent = 'Terhenti karena error (' + err.message + '). Total dinonaktifkan: ' + totalDisabled + ' akun.';
      startBtn.disabled = false;
      running = false;
    }
  });
})();
</script>
</body>
</html>
        <?php
    }
}
