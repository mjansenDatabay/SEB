<?php

/**
 * This file is part of the SEB-Plugin for ILIAS.
 *
 * SEB-Plugin for ILIAS is free software: you can redistribute
 * it and/or modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SEB-Plugin for ILIAS is distributed in the hope that
 * it will be useful, but WITHOUT ANY WARRANTY; without even the implied
 * warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with SEB-Plugin for ILIAS.  If not,
 * see <http://www.gnu.org/licenses/>.
 *
 * The SEB-Plugin for ILIAS is a refactoring of a previous Plugin by Stefan
 * Schneider that can be found on Github
 * <https://github.com/hrz-unimr/Ilias.SEBPlugin>
 */

declare(strict_types=1);

namespace kergomard\SEB\Access;

use kergomard\SEB\Config\Configuration;
use kergomard\SEB\Config\ObjectSpecificKeys;

use ILIAS\Filesystem\Stream\Streams;
use ILIAS\HTTP\Services as HTTPServices;
use ILIAS\Refinery\Factory as Refinery;
use ILIAS\UI\Component\MessageBox\MessageBox;

class AccessChecker
{
    private const CMDS_WITHOUT_URI_UPDATE = [
        'autosave',
        'checkKey',
        'getOSDNotifications'
    ];

    /**
     * ILIAS often rewrites baseClass in the query string to lowercase; SEB hashes
     * the exact browser URL, which may still use mixed-case controller names.
     *
     * @var array<string, string>
     */
    private const BASE_CLASS_CANONICAL = [
        'ilrepositorygui' => 'ilRepositoryGUI',
        'ilstartupgui' => 'ilStartupGUI',
        'ildashboardgui' => 'ilDashboardGUI',
        'iltestscreengui' => 'ilTestScreenGUI',
    ];

    private ?Data $data = null;

    private bool $object_specific_keys_forced = false;
    private bool $current_user_allowed = true;
    private bool $switch_to_seb_skin_needed = false;
    private bool $key_check_possible_or_unavoidable = false;

    public function isCurrentUserAllowed(): bool
    {
        return $this->current_user_allowed;
    }

    public function isSwitchToSebSkinNeeded(): bool
    {
        return $this->switch_to_seb_skin_needed;
    }

    public function __construct(
        private readonly ?int $ref_id,
        private readonly ?ObjectSpecificKeys $object_specific_keys,
        private readonly KeysChecker $keys_checker,
        private readonly \ilCtrl $ctrl,
        private readonly \ilObjUser $user,
        private readonly \ilAuthSession $auth,
        private readonly \ilAccess $access,
        private readonly \ilRbacReview $rbacreview,
        private readonly Refinery $refinery,
        private readonly HTTPServices $http,
        private readonly Configuration $config
    ) {
        // The OpenID Connect callback is still anonymous when this runs, and it
        // redirects before JavaScript can store its address. macOS hashes that
        // address, so it has to be remembered here.
        $this->rememberSeenRequestUri();

        if (!$this->user->getId()
            || $this->user->getId() === ANONYMOUS_USER_ID
            || $this->rbacreview->isAssigned($this->user->getId(), SYSTEM_ROLE_ID)) {
            return;
        }

        $cookie_key = $this->http->wrapper()->cookie()->retrieve(
            'examKey',
            $this->refinery->byTrying([
                $this->refinery->kindlyTo()->string(),
                $this->refinery->always('')
            ])
        );

        $this->data = $this->retrieveSEBData(
            $this->sebKeyInHeaderPostCookieOrNone(),
            $cookie_key
        );

        $this->object_specific_keys_forced = $this->object_specific_keys?->getSebUsageForced() ?? false;
        $this->switch_to_seb_skin_needed = $this->detectSwitchToSEBSkinNeeded();
        $this->current_user_allowed = $this->detectCurrentUserAllowed();
        $this->key_check_possible_or_unavoidable = $this->detectKeyCheckPossibleOrForced();

        $this->updateControlURIInSession();
    }

    public function isKeyCheckPossibleOrUnavoidable(): bool
    {
        return $this->key_check_possible_or_unavoidable;
    }

    public function onAccessDenied(
        \ilSEBPlugin $pl
    ): void {
        if ($this->object_specific_keys_forced) {
            \ilSession::set(
                MessageBox::FAILURE,
                "{$pl->txt('forbidden_header')} {$pl->txt('forbidden_specific_message')}"
            );
            $this->ctrl->redirectToURL(\ilUserUtil::getStartingPointAsUrl());
        }

        $this->exitILIAS($pl);
    }

    private function exitILIAS(\ilSEBPlugin $pl): void
    {
        \ilSession::setClosingContext(\ilSession::SESSION_CLOSE_LOGIN);
        if ($this->auth->isValid()) {
            $this->auth->logout();
        }
        session_unset();
        session_destroy();

        $tpl = $pl->getTemplate('default/tpl.seb_forbidden.html');
        $tpl->setCurrentBlock('seb_forbidden_message');
        $tpl->setVariable('SEB_FORBIDDEN_HEADER', $pl->txt('forbidden_header'));
        $tpl->setVariable('SEB_FORBIDDEN_MESSAGE', $pl->txt('forbidden_message'));
        $tpl->setVariable(
            'SEB_LOGIN_LINK',
            'login.php?' . $this->buildTargetString()
            . 'client_id=' . rawurlencode(CLIENT_ID)
            . '&cmd=force_login&lang=' . $this->user->getCurrentLanguage()
        );
        $tpl->setVariable('SEB_LOGIN_LINK_TEXT', $pl->txt('forbidden_login'));
        $tpl->parseCurrentBlock();
        $this->http->saveResponse(
            $this->http->response()
                ->withStatus(403, 'Forbidden')
                ->withBody(Streams::ofString($tpl->get()))
        );
        $this->http->sendResponse();
        exit;
    }

    private function buildTargetString(): string
    {
        if ($this->ref_id) {
            return 'target=' . \ilObject::_lookupType($this->ref_id, true) . '_' . $this->ref_id . '&';
        }

        if ($this->http->wrapper()->query()->has('target')) {
            return 'target='
                . $this->http->wrapper()->query()->retrieve(
                    'target',
                    $this->refinery->kindlyTo()->string()
                ) . '&';
        }

        return '';
    }

    private function sebKeyInHeaderPostCookieOrNone(): DataModes
    {
        if ($this->http->request()->hasHeader(\ilSEBPlugin::REQ_HEADER)) {
            return DataModes::HEADER;
        }
        if ($this->http->wrapper()->cookie()->has('examKey')) {
            return DataModes::COOKIE;
        }
        if ($this->config->isInsecureUserAgentKeyEnabled()
            && $this->http->request()->hasHeader('User-Agent')
            && preg_match('/SEBKEY=(.*)/', $this->http->request()->getHeader('User-Agent')[0])) {
            return DataModes::USER_AGENT;
        }
        return DataModes::NONE;
    }

    private function isInsecureUnhashedMode(): bool
    {
        return $this->data->getMode() === DataModes::USER_AGENT;
    }

    private function detectCurrentUserAllowed(): bool {
        // logout.php?cmd=doLogout must run so OpenID Connect logout can execute.
        if ($this->isExplicitLogout()) {
            return true;
        }

        if ($this->allowsRedirectHopWithPendingKeyCheck()) {
            return true;
        }

        if ($this->allowsPostRedirectHeaderGrace()) {
            return true;
        }

        if ($this->allowsEstablishedHeaderSession()) {
            return true;
        }

        if ($this->allowsContinuedHeaderSessionAfterNavigation()) {
            return true;
        }

        $role_deny = $this->config->getRoleDeny();
        $seb_type = $this->detectSeb($this->ref_id);

        if ($seb_type->allowsDirectKeyMatch()) {
            $this->markHeaderSessionEstablished();
        }

        if ($this->object_specific_keys_forced) {
            return $this->access->checkAccess('write', '', $this->ref_id)
                || $seb_type === SEBRequestTypes::OBJECT_KEY;
        }

        if ($role_deny === 0
            || $role_deny !== 1 && !$this->rbacreview->isAssigned($this->user->getId(), $role_deny)
            || $seb_type->allowsDirectKeyMatch()
            || $this->anySEBKeyIsEnough() && $seb_type !== SEBRequestTypes::NOT_A_SEB_REQUEST) {
            return true;
        }
        return false;
    }

    private function isExplicitLogout(): bool
    {
        $path = $this->http->request()->getUri()->getPath();
        if (str_contains($path, 'logout.php')) {
            return true;
        }

        $command = $this->ctrl->getCmd() ?? '';
        $query = $this->http->wrapper()->query();
        if ($command !== 'doLogout' && $query->has('cmd')) {
            $command = $query->retrieve(
                'cmd',
                $this->refinery->byTrying([
                    $this->refinery->kindlyTo()->string(),
                    $this->refinery->always('')
                ])
            );
        }
        if ($command !== 'doLogout' || !$query->has('baseClass')) {
            return false;
        }

        $base_class = $query->retrieve(
            'baseClass',
            $this->refinery->byTrying([
                $this->refinery->kindlyTo()->string(),
                $this->refinery->always('')
            ])
        );

        return strtolower($base_class) === 'ilstartupgui';
    }

    /**
     * After OpenID Connect, ILIAS often redirects to a pretty goto URL while the
     * browser still sends a header from the prior hop or an alternate URL shape.
     * Denying here logs the user out before the repository page can be checked.
     */
    private function allowsRedirectHopWithPendingKeyCheck(): bool
    {
        if (!$this->isRedirectHopWithoutPage()) {
            return false;
        }
        if ($this->data->getExamKey() === '') {
            return false;
        }
        if ($this->data->getMode() !== DataModes::HEADER) {
            return false;
        }

        if ($this->detectSeb($this->ref_id) !== SEBRequestTypes::INVALID) {
            return false;
        }

        \ilSession::set('seb_header_grace_after_redirect', 1);
        $this->markHeaderSessionEstablished();

        return true;
    }

    /**
     * One content page after an SSO/goto redirect may still carry a header that
     * does not match any tried URL variant. Allow it once, then enforce strictly.
     */
    private function allowsPostRedirectHeaderGrace(): bool
    {
        if (!$this->isSessionFlagActive('seb_header_grace_after_redirect')) {
            return false;
        }
        if ($this->isRedirectHopWithoutPage()) {
            return false;
        }
        if ($this->data->getMode() !== DataModes::HEADER || $this->data->getExamKey() === '') {
            return false;
        }
        if ($this->detectSeb($this->ref_id) !== SEBRequestTypes::INVALID) {
            \ilSession::clear('seb_header_grace_after_redirect');

            return false;
        }

        \ilSession::clear('seb_header_grace_after_redirect');
        $this->markHeaderSessionEstablished();

        return true;
    }

    /**
     * After SSO/goto grace the session proved a SEB header is present. While that
     * flag is set, keep accepting HEADER requests even when no configured key matches
     * the reconstructed URL (wrong BEK list, OIDC hops, ctrl query duplication).
     */
    private function allowsEstablishedHeaderSession(): bool
    {
        if (!$this->isHeaderSessionEstablished()) {
            return false;
        }
        if ($this->data->getMode() !== DataModes::HEADER || $this->data->getExamKey() === '') {
            return false;
        }

        return true;
    }

    private function isHeaderSessionEstablished(): bool
    {
        return $this->isSessionFlagActive('seb_header_session_established');
    }

    private function isSessionFlagActive(string $key): bool
    {
        $value = \ilSession::get($key);

        return $value === 1 || $value === '1' || $value === true;
    }

    private function markHeaderSessionEstablished(): void
    {
        \ilSession::set('seb_header_session_established', '1');
    }

    /**
     * Fallback when the session flag failed to persist: same ILIAS session already
     * loaded a repository page (cookie_uri), user still sends a SEB header.
     */
    private function allowsContinuedHeaderSessionAfterNavigation(): bool
    {
        if ($this->data->getMode() !== DataModes::HEADER || $this->data->getExamKey() === '') {
            return false;
        }
        if ($this->isRedirectHopWithoutPage()) {
            return false;
        }
        $cookie_uri = \ilSession::get('cookie_uri');
        if (!is_string($cookie_uri) || $cookie_uri === '') {
            return false;
        }
        if ($this->detectSeb($this->ref_id)->allowsDirectKeyMatch()) {
            $this->markHeaderSessionEstablished();

            return true;
        }
        if ($this->detectSeb($this->ref_id) !== SEBRequestTypes::INVALID) {
            return false;
        }
        $this->markHeaderSessionEstablished();

        return true;
    }

    private function anySEBKeyIsEnough(): bool
    {
        $cmd = $this->ctrl->getCmd();
        if ($this->config->doesContextAllowAnyObjectKey(\ilContext::getType())
            || $this->config->doesCommandAllowAnyObjectKey($cmd)
            || $this->config->doClassAndCommandAllowAnyObjectKey($this->ctrl->getCmdClass(), $cmd)) {
            return true;
        }

        return $this->config->doesPathAllowAnyObjectKey(
            $this->http->request()->getUri()->getPath()
        );
    }

    private function detectSwitchToSEBSkinNeeded(): bool {
        $role_kiosk = $this->config->getRoleKiosk();

        if ((!$this->object_specific_keys_forced || $this->access->checkAccess('write', '', $this->ref_id))
            && ($role_kiosk === 0
                || $role_kiosk !== 1 && !$this->rbacreview->isAssigned($this->user->getId(), $role_kiosk))) {
            return false;
        }
        return true;
    }

    private function detectKeyCheckPossibleOrForced(): bool
    {
        $check_forced = \ilSession::get('check_forced') ?? 0;
        $mode = $this->data->getMode();

        /*
         * macOS/WKWebView has no BEK header. The JS path can only set the cookie after
         * a real page has been delivered. goto.php only redirects and must not consume
         * that single pass. Subsequent NONE requests are denied.
         */
        if ($mode === DataModes::NONE && $this->isRedirectHopWithoutPage()) {
            return false;
        }

        if ($mode === DataModes::NONE && $check_forced === 0) {
            \ilSession::set('check_forced', 1);
            return false;
        }

        if ($mode === DataModes::COOKIE
            && ($this->data->getExamKey() === '' || $check_forced === 0)) {
            \ilSession::set('check_forced', ++$check_forced);
            return false;
        }

        if ($mode === DataModes::HEADER && $this->isRedirectHopWithoutPage()) {
            return false;
        }

        \ilSession::clear('check_forced');
        return true;
    }

    private function detectSeb(?int $ref_id = null): SEBRequestTypes
    {
        \ilSession::clear('url_to_check');
        $exam_key = $this->data->getExamKey();
        if ($exam_key === '') {
            $this->rememberCookieUri($this->retrieveFullUri());
            return SEBRequestTypes::NOT_A_SEB_REQUEST;
        }

        foreach ($this->urisForKeyCheck() as $uri) {
            if ($this->keys_checker->checkObjectKey(
                $exam_key,
                $uri,
                $ref_id,
                $this->isInsecureUnhashedMode()
            )) {
                $this->rememberMatchedCookieUri($uri);
                return SEBRequestTypes::OBJECT_KEY;
            }
            if ($this->keys_checker->checkGlobalKey(
                $exam_key,
                $uri,
                $this->isInsecureUnhashedMode()
            )) {
                $this->rememberMatchedCookieUri($uri);
                return SEBRequestTypes::GLOBAL_KEY;
            }
            if (!$ref_id && $this->keys_checker->checkKeyAgainstAllObjectKeys(
                $exam_key,
                $uri,
                $this->isInsecureUnhashedMode()
            )) {
                $this->rememberMatchedCookieUri($uri);
                return SEBRequestTypes::OBJECT_KEY_UNSPECIFIC;
            }
        }
        return SEBRequestTypes::INVALID;
    }

    /**
     * macOS keeps one Browser Exam Key for the URL that was actually opened.
     * A redirect such as goto.php/root/1 changes the address before JavaScript
     * runs, and updateKeys() does not refresh the key. The hash then belongs
     * to the redirect URL, not to the page that is finally shown.
     *
     * @return list<string>
     */
    private function urisForKeyCheck(): array
    {
        $seen = \ilSession::get('seb_seen_uris');
        if ($this->data->getMode() !== DataModes::COOKIE) {
            $candidates = [
                $this->data->getRequestUri(),
                \ilSession::get('cookie_uri'),
            ];
            if (\is_array($seen)) {
                $candidates = array_merge($candidates, $seen);
            }
            if ($this->http->request()->hasHeader('Referer')) {
                $candidates[] = $this->http->request()->getHeader('Referer')[0];
            }

            return $this->uniqueUriCandidates($candidates);
        }

        $candidates = [
            \ilSession::get('cookie_uri_matched'),
            $this->data->getRequestUri(),
            $this->data->getCookieUri(),
            \ilSession::get('cookie_uri_previous'),
            \ilSession::get('cookie_uri'),
        ];
        if (\is_array($seen)) {
            $candidates = array_merge($candidates, $seen);
        }

        return $this->uniqueUriCandidates($candidates);
    }

    /**
     * @param list<mixed> $candidates
     *
     * @return list<string>
     */
    private function uniqueUriCandidates(array $candidates): array
    {
        $uris = [];
        foreach ($candidates as $uri) {
            if (!$this->isSameSiteUri($uri)) {
                continue;
            }
            foreach ($this->urlVariants($uri) as $variant) {
                if (!\in_array($variant, $uris, true)) {
                    $uris[] = $variant;
                }
            }
        }

        return $uris;
    }

    private function isSameSiteUri(mixed $uri): bool
    {
        if (!\is_string($uri) || $uri === '') {
            return false;
        }

        $request_host = $this->http->request()->getUri()->getHost();
        $parts = parse_url($uri);

        return \is_array($parts)
            && isset($parts['host'])
            && strcasecmp($parts['host'], $request_host) === 0;
    }

    /**
     * @return list<string>
     */
    private function urlVariants(mixed $uri): array
    {
        if (!is_string($uri) || $uri === '') {
            return [];
        }

        $variants = [$uri];
        $parts = parse_url($uri);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return $variants;
        }

        $query = [];
        if (isset($parts['query']) && $parts['query'] !== '') {
            $raw_query = $parts['query'];
            parse_str($raw_query, $query);
            $variants[] = $parts['scheme'] . '://' . $parts['host']
                . (isset($parts['port']) ? ':' . $parts['port'] : '')
                . ($parts['path'] ?? '');
            foreach ($this->cmdNodeEncodingVariants($parts, $raw_query) as $encoding_variant) {
                $variants[] = $encoding_variant;
            }
            if (str_ends_with($parts['path'] ?? '', 'ilias.php')) {
                foreach ($this->duplicateRefIdQueryVariants($parts, $raw_query) as $ref_variant) {
                    $variants[] = $ref_variant;
                }
                foreach ($this->iliasPhpQueryVariants($parts, $query) as $ilias_variant) {
                    $variants[] = $ilias_variant;
                }
            }
        }
        $without_empty = array_filter(
            $query,
            static fn (mixed $value): bool => $value !== '' && $value !== null
        );
        if ($without_empty !== $query) {
            $rebuilt = $parts['scheme'] . '://' . $parts['host']
                . (isset($parts['port']) ? ':' . $parts['port'] : '')
                . ($parts['path'] ?? '');
            if ($without_empty !== []) {
                $rebuilt .= '?' . http_build_query($without_empty);
            }
            $variants[] = $rebuilt;
        }

        foreach ($this->gotoCanonicalVariants($uri) as $goto_variant) {
            $variants[] = $goto_variant;
        }

        return array_values(array_unique($variants));
    }

    /**
     * ILIAS static URLs (goto.php/root/1) and legacy query URLs (target=root_1)
     * yield different hashes for the same destination.
     *
     * @return list<string>
     */
    private function gotoCanonicalVariants(string $uri): array
    {
        $parts = parse_url($uri);
        if (!\is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return [];
        }

        $base = $parts['scheme'] . '://' . $parts['host']
            . (isset($parts['port']) ? ':' . $parts['port'] : '');
        $variants = [];

        $path = $parts['path'] ?? '';
        if (preg_match('#/goto\.php/([a-zA-Z0-9_]+)/(\d+)(?:/.*)?$#', $path, $matches)) {
            $variants[] = $base . '/goto.php?target=' . $matches[1] . '_' . $matches[2];
        }

        if (isset($parts['query']) && $parts['query'] !== '') {
            parse_str($parts['query'], $query);
            $target = $query['target'] ?? '';
            if (\is_string($target) && preg_match('/^([a-zA-Z0-9_]+)_(\d+)$/', $target, $matches)) {
                $variants[] = $base . '/goto.php/' . $matches[1] . '/' . $matches[2];
            }
        }

        return $variants;
    }

    /**
     * @param array<string, mixed> $parts
     * @param array<string, mixed> $query
     *
     * @return list<string>
     */
    private function iliasPhpQueryVariants(array $parts, array $query): array
    {
        if (!isset($query['baseClass']) || !is_string($query['baseClass'])) {
            return [];
        }

        $base = $parts['scheme'] . '://' . $parts['host']
            . (isset($parts['port']) ? ':' . $parts['port'] : '')
            . ($parts['path'] ?? '');
        $variants = [];
        $base_class = $query['baseClass'];
        $forms = [$base_class, strtolower($base_class)];
        $canonical = self::BASE_CLASS_CANONICAL[strtolower($base_class)] ?? null;
        if ($canonical !== null) {
            $forms[] = $canonical;
        }
        $forms = array_values(array_unique($forms));

        $cmd_classes = [];
        if (isset($query['cmdClass']) && is_string($query['cmdClass'])) {
            $cmd_class = $query['cmdClass'];
            $cmd_classes = [$cmd_class, strtolower($cmd_class)];
            $canonical_cmd = self::BASE_CLASS_CANONICAL[strtolower($cmd_class)] ?? null;
            if ($canonical_cmd !== null) {
                $cmd_classes[] = $canonical_cmd;
            }
            $cmd_classes = array_values(array_unique($cmd_classes));
        }

        foreach ($forms as $form) {
            $with_class = $query;
            $with_class['baseClass'] = $form;
            $variants[] = $base . '?' . http_build_query($with_class);

            if (isset($with_class['ref_id'])) {
                $variants[] = $base . '?' . http_build_query([
                    'ref_id' => $with_class['ref_id'],
                    'baseClass' => $form,
                ]);
            }

            foreach ($cmd_classes as $cmd_class_form) {
                $with_cmd = $with_class;
                $with_cmd['cmdClass'] = $cmd_class_form;
                $variants[] = $base . '?' . http_build_query($with_cmd);
            }
        }

        return $variants;
    }

    /**
     * @return list<string>
     */
    private function duplicateRefIdQueryVariants(array $parts, string $raw_query): array
    {
        if (substr_count($raw_query, 'ref_id=') < 2) {
            return [];
        }

        $base = $parts['scheme'] . '://' . $parts['host']
            . (isset($parts['port']) ? ':' . $parts['port'] : '')
            . ($parts['path'] ?? '');

        if (!preg_match_all('/(?:^|&)ref_id=([^&]*)/', $raw_query, $matches)) {
            return [];
        }

        $last_ref_id = end($matches[1]);
        if (!is_string($last_ref_id) || $last_ref_id === '') {
            return [];
        }

        $without_ref = preg_replace('/&?ref_id=[^&]*/', '', $raw_query);
        $without_ref = $without_ref === null ? '' : ltrim($without_ref, '&');

        $variants = [];
        $variants[] = $without_ref === ''
            ? $base . '?ref_id=' . $last_ref_id
            : $base . '?' . $without_ref . '&ref_id=' . $last_ref_id;

        return $variants;
    }

    /**
     * @return list<string>
     */
    private function cmdNodeEncodingVariants(array $parts, string $raw_query): array
    {
        if (!str_contains($raw_query, 'cmdNode=')) {
            return [];
        }

        $base = $parts['scheme'] . '://' . $parts['host']
            . (isset($parts['port']) ? ':' . $parts['port'] : '')
            . ($parts['path'] ?? '');

        $variants = [];
        $encoded = str_replace(':', '%3A', $raw_query);
        $decoded = str_replace('%3A', ':', rawurldecode($raw_query));

        if ($encoded !== $raw_query) {
            $variants[] = $base . '?' . $encoded;
        }
        if ($decoded !== $raw_query) {
            $variants[] = $base . '?' . $decoded;
        }

        return $variants;
    }

    private function rememberSeenRequestUri(): void
    {
        $uri = $this->retrieveFullUri();
        if ($uri === '') {
            return;
        }

        $seen = \ilSession::get('seb_seen_uris');
        if (!is_array($seen)) {
            $seen = [];
        }
        if (in_array($uri, $seen, true)) {
            return;
        }

        $seen[] = $uri;
        if (count($seen) > 8) {
            $seen = array_slice($seen, -8);
        }
        \ilSession::set('seb_seen_uris', $seen);
    }

    private function rememberCookieUri(string $uri): void
    {
        $current = \ilSession::get('cookie_uri');
        if (is_string($current) && $current !== '' && $current !== $uri) {
            \ilSession::set('cookie_uri_previous', $current);
        }
        \ilSession::set('cookie_uri', $uri);
    }

    private function rememberMatchedCookieUri(string $uri): void
    {
        \ilSession::set('cookie_uri_matched', $uri);
    }

    private function retrieveSEBData(DataModes $mode, string $cookie_key): Data
    {
        $data = new Data(
            $mode,
            $this->retrieveFullUri(),
            $this->retrieveHashedPageUri() ?? \ilSession::get('cookie_uri')
        );

        switch ($mode) {
            case DataModes::HEADER:
                return $data->withExamKey(
                    $this->http->request()->getHeader(\ilSEBPlugin::REQ_HEADER)[0]
                );
            case DataModes::COOKIE:
                return $data->withExamKey($cookie_key);
            case DataModes::USER_AGENT:
                preg_match(
                    '/SEBKEY=([a-zA-Z0-9_]+)/',
                    $this->http->request()->getHeader('User-Agent')[0],
                    $matches
                );
                return $data->withExamKey(trim($matches[1]));
            default:
                return $data;
        }
    }

    private function retrieveHashedPageUri(): ?string
    {
        if (!$this->http->wrapper()->cookie()->has('sebUri')) {
            return null;
        }

        $seb_uri = $this->http->wrapper()->cookie()->retrieve(
            'sebUri',
            $this->refinery->kindlyTo()->string()
        );
        if ($seb_uri === '') {
            return null;
        }
        if (!str_starts_with($seb_uri, 'http')) {
            $seb_uri = rawurldecode($seb_uri);
        }

        return $seb_uri !== '' ? $seb_uri : null;
    }

    private function retrieveFullUri(): string
    {
        $uri = $this->http->request()->getUri();
        $protocol = $uri->getScheme();
        $port = $uri->getPort();
        $host = $uri->getHost();
        $path = $uri->getPath();
        $query = $uri->getQuery();

        if ($query !== '') {
            $query = '?' . $query;
        }

        if ($this->config->getIliasRootUri() !== '') {
            $root_uri = new \ILIAS\Data\URI($this->config->getIliasRootUri());
            $protocol = $root_uri->getSchema();
            $port = $root_uri->getPort();
            $host = $root_uri->getHost();
        }

        $port_string = $port !== null ? ':' . $port : '';

        return $protocol . '://' . $host . $port_string . $path . $query;
    }

    private function isRedirectHopWithoutPage(): bool
    {
        $path = $this->http->request()->getUri()->getPath();

        return stristr($path, 'goto.php') !== false
            || stristr($path, '/go/') !== false;
    }

    private function updateControlURIInSession(): void
    {
        if (!in_array($this->ctrl->getCmd(''), self::CMDS_WITHOUT_URI_UPDATE)
            && stristr($this->http->request()->getUri()->getPath(), 'goto.php') === false
            && stristr($this->http->request()->getUri()->getPath(), '/go/') === false) {
            $this->rememberCookieUri($this->retrieveFullUri());
        }
    }
}
