<?php

namespace APP\plugins\generic\requirePhone;

use APP\facades\Repo;
use APP\handler\Handler;
use PKP\security\authorization\UserRequiredPolicy;

class RequirePhoneHandler extends Handler
{
    /** Kode negara default untuk nomor yang diawali 0 */
    private const DEFAULT_COUNTRY_CODE = '62';

    public function authorize($request, &$args, $roleAssignments)
    {
        $this->addPolicy(new UserRequiredPolicy($request));
        return parent::authorize($request, $args, $roleAssignments);
    }

    /**
     * POST /requirephone/save  (phone, csrfToken)
     */
    public function save($args, $request)
    {
        if (!$request->isPost() || !$request->checkCSRF()) {
            $this->respond(false, __('plugins.generic.requirePhone.error.generic'), 403);
        }

        $user = $request->getUser();
        if (!$user) {
            $this->respond(false, __('plugins.generic.requirePhone.error.generic'), 401);
        }

        $phone = self::normalize((string) $request->getUserVar('phone'));
        if ($phone === null) {
            $this->respond(false, __('plugins.generic.requirePhone.error.invalid'), 422);
        }

        Repo::user()->edit($user, ['phone' => $phone]);

        $this->respond(true, __('plugins.generic.requirePhone.modal.saved'), 200, $phone);
    }

    /**
     * Normalisasi ke format internasional: 0812-3456-7890 / 62812... / +62 812... => +628123456789
     * Mengembalikan null bila tidak valid.
     */
    public static function normalize(string $raw): ?string
    {
        $raw = trim($raw);
        $hasPlus = str_starts_with($raw, '+');
        $d = preg_replace('/\D/', '', $raw);
        if ($d === '') {
            return null;
        }

        if ($hasPlus) {
            $n = '+' . $d;
        } elseif (str_starts_with($d, '00')) {
            $n = '+' . substr($d, 2);
        } elseif (str_starts_with($d, '0')) {
            $n = '+' . self::DEFAULT_COUNTRY_CODE . substr($d, 1);
        } elseif (str_starts_with($d, self::DEFAULT_COUNTRY_CODE)) {
            $n = '+' . $d;
        } elseif (str_starts_with($d, '8')) {
            $n = '+' . self::DEFAULT_COUNTRY_CODE . $d;
        } else {
            return null;
        }

        return preg_match('/^\+[1-9]\d{7,14}$/', $n) ? $n : null;
    }

    private function respond(bool $ok, string $message, int $status = 200, ?string $phone = null): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['success' => $ok, 'message' => $message, 'phone' => $phone], JSON_UNESCAPED_UNICODE);
        exit;
    }
}
