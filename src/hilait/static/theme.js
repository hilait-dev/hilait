// Light or dark, as the phone or the computer is set.
(() => {
  'use strict';
  const light = matchMedia('(prefers-color-scheme: light)');
  const apply = () => { document.documentElement.dataset.theme = light.matches ? 'light' : 'dark'; };
  light.addEventListener('change', apply);
  apply();
})();
