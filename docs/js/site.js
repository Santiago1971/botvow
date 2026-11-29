import { initLang } from './i18n.js?v=20261129b';
import { STRINGS } from './strings.js?v=20261129b';

const ORIGIN = 'https://botvow.org';

initLang({
  storageKey: 'botvow-lang',
  origin: ORIGIN,
  path: '/',
  strings: STRINGS,
});
