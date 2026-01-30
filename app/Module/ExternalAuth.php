<?php

namespace App\Module;

use App\Models\User;
use Illuminate\Support\Arr;

class ExternalAuth
{
    public static function isOpen(): bool
    {
        return Base::settingFind('thirdAccessSetting', 'external_open') === 'open';
    }

    /**
     * @param string $username
     * @param string $password
     * @param User|null $user
     * @return array{0: User|null, 1: bool}
     */
    public static function userLogin(string $username, string $password, ?User $user = null): array
    {
        if (!self::isOpen()) {
            return [$user, false];
        }
        $setting = Base::setting('thirdAccessSetting');
        $url = trim($setting['external_url'] ?? '');
        if ($url === '') {
            return [$user, false];
        }
        $userField = $setting['external_user_field'] ?? 'username';
        $passField = $setting['external_pass_field'] ?? 'password';
        $timeout = intval($setting['external_timeout'] ?? 10);
        $payload = [
            $userField => $username,
            $passField => $password,
        ];
        $response = Ihttp::ihttp_post($url, $payload, $timeout);
        if (Base::isError($response)) {
            return [$user, false];
        }
        $content = $response['data'] ?? '';
        if (!self::isOkResponse($content, $setting)) {
            return [$user, false];
        }
        if (empty($user)) {
            $user = User::reg($username, $password);
        }
        if ($user) {
            $user->identity = Base::arrayImplode(array_merge(array_diff($user->identity, ['external']), ['external']));
            $user->save();
        }
        return [$user, true];
    }

    private static function isOkResponse($content, array $setting): bool
    {
        $okValue = strtolower(trim($setting['external_ok_value'] ?? 'ok'));
        $body = is_string($content) ? trim($content) : '';
        if ($body === '') {
            return false;
        }
        $decoded = json_decode($body, true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            return strtolower($body) === $okValue;
        }
        if (!is_array($decoded)) {
            return strtolower(trim((string)$decoded)) === $okValue;
        }
        $okField = trim($setting['external_ok_field'] ?? '');
        if ($okField !== '') {
            $value = Arr::get($decoded, $okField);
            if ($value !== null) {
                return strtolower(trim((string)$value)) === $okValue;
            }
        }
        foreach (['status', 'result', 'msg', 'message', 'ret', 'code'] as $key) {
            if (array_key_exists($key, $decoded)) {
                if (strtolower(trim((string)$decoded[$key])) === $okValue) {
                    return true;
                }
            }
        }
        return false;
    }
}
