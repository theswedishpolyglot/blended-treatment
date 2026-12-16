'use strict';

(() => {
  const form = document.querySelector('#preview-login');
  const password = document.querySelector('#preview-password');
  const remember = document.querySelector('#remember-preview');
  const button = form.querySelector('button');
  const downloadButton = document.querySelector('#download-preview');
  const status = document.querySelector('#status');
  const embeddedPreview = document.querySelector('#offline-preview-data');
  const offline = Boolean(embeddedPreview);
  const offlineTemplate = offline ? undefined : document.documentElement.cloneNode(true);
  const scriptUrl = document.currentScript.src;
  const encoder = new TextEncoder();
  const fileVersion = encoder.encode('BT2');
  const payloadIvStart = fileVersion.length + 1;
  const headerEnd = payloadIvStart + 12;
  const saltLength = 16;
  const ivLength = 12;
  const wrappedKeyLength = 32 + 16;
  const keySlotLength = saltLength + ivLength + wrappedKeyLength;

  async function loadPreview() {
    let bytes;
    if (offline) {
      const binary = atob(embeddedPreview.textContent);
      bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    } else {
      const response = await fetch('prototyp.bin?v=3', { cache: 'no-store' });
      if (!response.ok) throw new Error('Preview unavailable');
      bytes = new Uint8Array(await response.arrayBuffer());
    }
    const slotCount = bytes[fileVersion.length];
    if (!slotCount || slotCount > 8 || bytes.length <= headerEnd + slotCount * keySlotLength + 16 ||
        fileVersion.some((byte, index) => byte !== bytes[index])) {
      throw new Error('Invalid preview');
    }
    return bytes;
  }

  async function downloadOfflinePreview(bytes) {
    const response = await fetch(scriptUrl);
    if (!response.ok) throw new Error('Offline preview unavailable');
    const offlineShell = offlineTemplate.cloneNode(true);
    const script = offlineShell.querySelector('#preview-script');
    script.removeAttribute('src');
    script.removeAttribute('defer');
    script.textContent = (await response.text()).replace(/<\/script/gi, '<\\/script');
    offlineShell.querySelector('#preview-intro').textContent =
      'Det här är den nedladdade testversionen. Ange testlösenordet för att öppna den offline.';
    offlineShell.querySelector('#remember-preview').closest('label').hidden = true;
    offlineShell.querySelector('#remember-preview-help').hidden = true;
    offlineShell.querySelector('#download-preview').hidden = true;

    const chunks = [];
    for (let offset = 0; offset < bytes.length; offset += 24_576) {
      chunks.push(btoa(String.fromCharCode(...bytes.subarray(offset, offset + 24_576))));
    }
    const payload = document.createElement('script');
    payload.id = 'offline-preview-data';
    payload.type = 'application/octet-stream';
    payload.textContent = chunks.join('');
    script.before(payload);
    // Run after the form has been parsed, even though the loader is now inline.
    offlineShell.querySelector('body').append(script);
    const html = '<!doctype html>\n' + offlineShell.outerHTML;
    const url = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'Psykologkontakt-offline.html';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }

  function savedUnlock(method, value) {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('blended-treatment-preview', 1);
      request.onupgradeneeded = () => request.result.createObjectStore('unlocks');
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const database = request.result;
        try {
          const transaction = database.transaction('unlocks', method === 'get' ? 'readonly' : 'readwrite');
          const store = transaction.objectStore('unlocks');
          const result = method === 'put' ? store.put(value, 'preview') : store[method]('preview');
          transaction.oncomplete = () => {
            database.close();
            resolve(result.result);
          };
          transaction.onabort = () => {
            database.close();
            reject(transaction.error);
          };
        } catch (error) {
          database.close();
          reject(error);
        }
      };
    });
  }

  async function openPreview(bytes, enteredPassword, saved) {
    const header = bytes.subarray(0, headerEnd);
    const payloadStart = headerEnd + bytes[fileVersion.length] * keySlotLength;
    const material = enteredPassword
      ? await crypto.subtle.importKey('raw', enteredPassword, 'PBKDF2', false, ['deriveKey'])
      : undefined;
    for (let offset = headerEnd; offset < payloadStart; offset += keySlotLength) {
      const saltEnd = offset + saltLength;
      const ivEnd = saltEnd + ivLength;
      const salt = bytes.subarray(offset, saltEnd);
      if (saved && !salt.every((byte, index) => byte === saved.salt?.[index])) continue;
      const wrappingKey = saved?.key ?? await crypto.subtle.deriveKey({
        name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000, salt
      }, material, { name: 'AES-GCM', length: 256 }, false, ['unwrapKey']);

      let payloadKey;
      try {
        payloadKey = await crypto.subtle.unwrapKey('raw', bytes.subarray(ivEnd, offset + keySlotLength), wrappingKey,
          { name: 'AES-GCM', iv: bytes.subarray(saltEnd, ivEnd), additionalData: header },
          { name: 'AES-GCM' }, false, ['decrypt']);
      } catch (error) {
        if (error.name !== 'OperationError') throw error;
        continue;
      }
      const plaintext = await crypto.subtle.decrypt({
        name: 'AES-GCM', iv: bytes.subarray(payloadIvStart, headerEnd), additionalData: header
      }, payloadKey, bytes.subarray(payloadStart));
      return { plaintext, unlock: { key: wrappingKey, salt: salt.slice() } };
    }
    throw new Error('Wrong password');
  }

  function showPreview(plaintext) {
    window.offlinePublishedPreview = offline;
    window.lockPublishedPreview = async () => {
      if (!offline && !remember.disabled) await savedUnlock('delete');
      location.reload();
    };
    document.open();
    document.write(new TextDecoder().decode(plaintext));
    document.close();
  }

  async function restorePreview() {
    let saved;
    try {
      saved = await savedUnlock('get');
    } catch {
      remember.disabled = true;
      status.textContent = 'Den här webbläsaren kan inte komma ihåg inloggningen.';
    }
    if (saved) {
      status.textContent = 'Öppnar testversionen …';
      try {
        showPreview((await openPreview(await loadPreview(), undefined, saved)).plaintext);
        return;
      } catch {
        status.textContent = 'Ange testlösenordet för att öppna testversionen.';
      }
    }
    button.disabled = false;
    downloadButton.disabled = false;
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const download = event.submitter === downloadButton;
    button.disabled = downloadButton.disabled = true;
    status.textContent = download ? 'Kontrollerar testlösenordet …' : 'Öppnar testversionen …';
    const enteredPassword = encoder.encode(password.value.trim().normalize('NFC'));
    password.value = '';
    try {
      let bytes;
      try {
        bytes = await loadPreview();
      } catch {
        status.textContent = offline
          ? 'Det gick inte att öppna den sparade filen. Ladda ner en ny kopia av testversionen.'
          : 'Det gick inte att hämta testversionen. Försök igen.';
        return;
      }

      let opened;
      try {
        opened = await openPreview(bytes, enteredPassword);
      } catch {
        status.textContent = 'Det gick inte att låsa upp testversionen. Kontrollera lösenordet.';
        password.focus();
        return;
      }

      if (download && !offline) {
        try {
          await downloadOfflinePreview(bytes);
          status.textContent = 'Öppna den nedladdade HTML-filen i webbläsaren och ange testlösenordet igen.';
        } catch {
          status.textContent = 'HTML-filen kunde inte laddas ner. Försök igen.';
        }
        return;
      }

      if (!offline && !remember.disabled) {
        try {
          if (remember.checked) await savedUnlock('put', opened.unlock);
          else await savedUnlock('delete');
        } catch {
          status.textContent = 'Inloggningsvalet kunde inte sparas. Kontrollera webbläsarens webbplatsdata och försök igen.';
          return;
        }
      }
      showPreview(opened.plaintext);
    } finally {
      enteredPassword.fill(0);
      button.disabled = false;
      downloadButton.disabled = offline;
    }
  });

  if (globalThis.crypto?.subtle) {
    if (offline) button.disabled = false;
    else void restorePreview();
  } else {
    status.textContent = offline
      ? 'Öppna HTML-filen i en webbläsare med stöd för lokal kryptering, till exempel Chrome.'
      : 'Öppna testsidan över HTTPS för att använda inloggningen.';
  }
})();
