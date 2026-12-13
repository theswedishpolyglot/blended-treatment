'use strict';

(() => {
  const form = document.querySelector('#preview-login');
  const password = document.querySelector('#preview-password');
  const remember = document.querySelector('#remember-preview');
  const button = form.querySelector('button');
  const status = document.querySelector('#status');
  const encoder = new TextEncoder();
  const fileVersion = encoder.encode('BT2');
  const payloadIvStart = fileVersion.length + 1;
  const headerEnd = payloadIvStart + 12;
  const saltLength = 16;
  const ivLength = 12;
  const wrappedKeyLength = 32 + 16;
  const keySlotLength = saltLength + ivLength + wrappedKeyLength;

  async function loadPreview() {
    const response = await fetch('prototyp.bin?v=3', { cache: 'no-store' });
    if (!response.ok) throw new Error('Preview unavailable');
    const bytes = new Uint8Array(await response.arrayBuffer());
    const slotCount = bytes[fileVersion.length];
    if (!slotCount || slotCount > 8 || bytes.length <= headerEnd + slotCount * keySlotLength + 16 ||
        fileVersion.some((byte, index) => byte !== bytes[index])) {
      throw new Error('Invalid preview');
    }
    return bytes;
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
    window.lockPublishedPreview = async () => {
      if (!remember.disabled) await savedUnlock('delete');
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
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    button.disabled = true;
    status.textContent = 'Öppnar testversionen …';
    const enteredPassword = encoder.encode(password.value.trim().normalize('NFC'));
    password.value = '';
    try {
      let bytes;
      try {
        bytes = await loadPreview();
      } catch {
        status.textContent = 'Det gick inte att hämta testversionen. Försök igen.';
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

      if (!remember.disabled) {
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
    }
  });

  if (globalThis.crypto?.subtle) void restorePreview();
  else status.textContent = 'Öppna testsidan över HTTPS för att använda inloggningen.';
})();
