import { initLang } from './i18n.js?v=20261201a';
import { STRINGS } from './strings.js?v=20261206b';

const ORIGIN = 'https://botvow.org';

initLang({
  storageKey: 'botvow-lang',
  origin: ORIGIN,
  path: '/',
  strings: STRINGS,
});
