// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import { initLang } from './i18n.js?v=20261229c';
import { STRINGS } from './strings.js?v=20261230a';

const ORIGIN = 'https://botvow.org';
const path = document.documentElement.dataset.i18nPath || '/';

initLang({
  storageKey: 'botvow-lang',
  origin: ORIGIN,
  path,
  strings: STRINGS,
});
