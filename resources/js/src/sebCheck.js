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

const COOKIE_ATTRIBUTES = ';path=/;SameSite=Lax';

/**
 * @param {DOMDocument} documentParam
 * @returns {boolean}
 */
function hasExamKeyCookie(documentParam) {
  return documentParam.cookie.split(';').some((part) => {
    const cookie = part.trim();
    return cookie.startsWith('examKey=') && cookie.length > 'examKey='.length;
  });
}

/**
 * @param {DOMDocument} documentParam
 * @param {boolean} replaceExisting
 * @returns {void}
 */
function writeSebCookies(documentParam, replaceExisting) {
  const document = documentParam;
  if (typeof SafeExamBrowser === 'undefined'
    || typeof SafeExamBrowser.security === 'undefined'
    || SafeExamBrowser.security.browserExamKey === '') {
    return;
  }
  // A return from the OpenID Connect provider leaves browserExamKey on the
  // callback URL. Replacing a key that already matched logs the user out.
  if (!replaceExisting && hasExamKeyCookie(document)) {
    return;
  }
  const pageUrl = document.defaultView.location.href.split('#')[0];
  document.cookie = `examKey=${SafeExamBrowser.security.browserExamKey}${COOKIE_ATTRIBUTES}`;
  document.cookie = `configKey=${SafeExamBrowser.security.configKey}${COOKIE_ATTRIBUTES}`;
  document.cookie = `sebClientVersion=${SafeExamBrowser.version}${COOKIE_ATTRIBUTES}`;
  document.cookie = `sebUri=${encodeURIComponent(pageUrl)}${COOKIE_ATTRIBUTES}`;
}

/**
 * @param {String} url
 * @param {DOMDocument} document
 * @returns {void}
 */
function sendRequest(url, document) {
  fetch(url, { credentials: 'same-origin' })
    .then((response) => {
      if (response.status === 403) {
        response.text().then((data) => {
          document.open('text/html');
          document.write(data);
          document.close();
        });
      }
    });
}

/**
 * @param {String} url
 * @param {DOMDocument} document
 * @returns {void}
 */
function afterKeysReady(url, document, replaceExisting) {
  writeSebCookies(document, replaceExisting);
  sendRequest(url, document);
}

/**
 * @param {String} url
 * @param {DOMDocument} document
 * @returns {void}
 */
export default function setupCheckSEBKey(url, document) {
  const security = typeof SafeExamBrowser !== 'undefined' ? SafeExamBrowser.security : undefined;
  const writePresentKey = () => {
    if (!hasExamKeyCookie(document)) {
      afterKeysReady(url, document, false);
    }
  };

  // SEB 3.1 already fills browserExamKey on load. updateKeys() may never
  // call back, so the first page still has to store the value that is present.
  if (security && security.browserExamKey) {
    writePresentKey();
  }
  if (security && typeof security.updateKeys === 'function') {
    security.updateKeys(() => {
      afterKeysReady(url, document, true);
    });
    return;
  }
  writePresentKey();
}
