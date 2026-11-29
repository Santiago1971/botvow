import { initLang } from './i18n.js';
import { STRINGS } from './strings.js';

const ORIGIN = 'https://botvow.org';

initLang({
  storageKey: 'botvow-lang',
  origin: ORIGIN,
  path: '/',
  strings: STRINGS,
});
