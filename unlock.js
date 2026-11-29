(() => {
  'use strict';

  const form = document.querySelector('#unlock-form');
  const input = document.querySelector('#archive-key');
  const button = document.querySelector('#unlock-button');
  const status = document.querySelector('#unlock-status');
  const decoder = new TextDecoder();
  const wrappedKey = {"salt":"iV2LmfuIcQPW0kLPxc0WRw==","iv":"BJ7b7lXMHnngkjDL","ciphertext":"SBJ/YDs8GQZbbeuCwI56X+b6PZx3DvKhWTS7QFfJIpHrFyX6OhCcQJNh0y9Gh/iT"};
  let ciphertext;

  function bytesFromBase64(value) {
    return Uint8Array.from(atob(value), character => character.charCodeAt(0));
  }

  function documentURL(item) {
    const bytes = bytesFromBase64(item.base64);
    return URL.createObjectURL(new Blob([bytes], {type:item.mime}));
  }

  async function encryptedArchive() {
    if (ciphertext) return ciphertext;
    const response = await fetch('./archive.bin', {credentials:'omit'});
    if (!response.ok) throw new Error('Archive request failed');
    ciphertext = new Uint8Array(await response.arrayBuffer());
    return ciphertext;
  }

  async function unlockArchiveKey(password) {
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const wrappingKey = await crypto.subtle.deriveKey(
      {name:'PBKDF2', hash:'SHA-256', salt:bytesFromBase64(wrappedKey.salt), iterations:600000},
      material,
      {name:'AES-GCM', length:256},
      false,
      ['decrypt']
    );
    return crypto.subtle.decrypt(
      {name:'AES-GCM', iv:bytesFromBase64(wrappedKey.iv)},
      wrappingKey,
      bytesFromBase64(wrappedKey.ciphertext)
    );
  }

  async function decryptArchive(key, bytes) {
    const importedKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
    const plaintext = await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.subarray(0,12)}, importedKey, bytes.subarray(12));
    const content = new Blob([plaintext]).stream().pipeThrough(new DecompressionStream('gzip'));
    return new Response(content).json();
  }

  function renderArchive(files) {
    const original = new DOMParser().parseFromString(decoder.decode(bytesFromBase64(files['index.html'].base64)), 'text/html');
    const links = new Map(Object.entries(files)
      .filter(([path]) => path.startsWith('belgeler/'))
      .map(([path,item]) => [`./${path}`, documentURL(item)]));
    const imageURL = documentURL(files['assets/batum-kiyisi.webp']);
    const iconURL = documentURL(files['assets/favicon.svg']);
    const css = decoder.decode(bytesFromBase64(files['assets/styles.css'].base64)).replaceAll('./batum-kiyisi.webp',imageURL);
    const script = decoder.decode(bytesFromBase64(files['assets/archive-app.js'].base64)).replaceAll('./assets/batum-kiyisi.webp',imageURL);

    original.querySelector('link[rel="stylesheet"]').href = URL.createObjectURL(new Blob([css],{type:'text/css'}));
    original.querySelector('link[rel="icon"]').href = iconURL;
    original.querySelector('script[src="./assets/archive-app.js"]').remove();
    for (const link of original.querySelectorAll('a[href^="./belgeler/"]')) link.href = links.get(link.getAttribute('href'));

    const app = document.createElement('script');
    const fileBindings = `const vaultDocumentURLs = new Map(${JSON.stringify([...links])});\n`;
    app.src = URL.createObjectURL(new Blob([fileBindings,script],{type:'text/javascript'}));
    document.head.replaceChildren(...original.head.childNodes);
    document.body.replaceChildren(...original.body.childNodes,app);
  }

  function setStatus(message, error = false) {
    status.dataset.error = String(error);
    status.textContent = message;
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    const password = input.value.replace(/[\s-]/g, '').toUpperCase();
    if (!/^[0-9A-HJKMNP-TV-Z]{16}$/.test(password)) {
      setStatus('16 karakterli arşiv şifreni eksiksiz gir.', true);
      return;
    }
    if (!globalThis.crypto?.subtle || !globalThis.DecompressionStream) {
      setStatus('Arşivi açmak için güncel bir tarayıcı kullan.',true);
      return;
    }
    button.disabled = true;
    setStatus('Arşiv açılıyor…');
    try {
      const key = await unlockArchiveKey(password);
      const archive = await decryptArchive(key, await encryptedArchive());
      input.value = '';
      renderArchive(archive);
    } catch (error) {
      setStatus(error.name === 'OperationError' ? 'Arşiv şifresi hatalı. Yeniden dene.' : 'Arşiv yüklenemedi. Biraz sonra tekrar dene.',true);
    } finally {
      button.disabled = false;
    }
  });
})();
