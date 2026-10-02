/**
This file is part of the SEB-Plugin for ILIAS.

SEB-Plugin for ILIAS is free software: you can redistribute
it and/or modify it under the terms of the GNU General Public License
as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

SEB-Plugin for ILIAS is distributed in the hope that
it will be useful, but WITHOUT ANY WARRANTY; without even the implied
warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with SEB-Plugin for ILIAS.  If not,
see http://www.gnu.org/licenses/.

The SEB-Plugin for ILIAS is a refactoring of a previous Plugin by Stefan
Schneider that can be found on Github
https://github.com/hrz-unimr/Ilias.SEBPlugin
*/
(function (document$1, il) {
  'use strict';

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
  function setupCheckSEBKey(url, document) {
    const security = typeof SafeExamBrowser !== 'undefined' ? SafeExamBrowser.security : undefined;
    const writePresentKey = () => {
      if (!hasExamKeyCookie(document)) {
        afterKeysReady(url, document, false);
      }
    };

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

  /**
   * @type Number
   */
  const updateInterval = 500;

  /**
   * @param {HTMLElement} clockElement
   * @returns {void}
   */
  function setTime(clockElementParam) {
    const clockElement = clockElementParam;
    clockElement.innerHTML = `${(new Date()).toLocaleTimeString([document.documentElement.lang, 'en'], { hour: '2-digit', minute: '2-digit' })}`;
  }

  /**
   * @param {HTMLElement} clockElement
   * @param {Function} setInterval
   * @returns {void}
   */
  function init(clockElement, setInterval) {
    setTime(clockElement);
    setInterval(() => { setTime(clockElement); }, updateInterval);
  }

  /**
   * This file is part of ILIAS, a powerful learning management system
   * published by ILIAS open source e-Learning e.V.
   *
   * ILIAS is licensed with the GPL-3.0,
   * see https://www.gnu.org/licenses/gpl-3.0.en.html
   * You should have received a copy of said license along with the
   * source code, too.
   *
   * If this is not the case or you just want to try ILIAS, you'll find
   * us at:
   * https://www.ilias.de
   * https://github.com/ILIAS-eLearning
   */


  il.seb = il.seb || {};
  il.seb.saveAndCheckSEBKey = (url) => setupCheckSEBKey(url, document$1);
  il.seb.sebClockInit = (clockElement) => init(clockElement, document$1.defaultView.setInterval);

})(document, il);
