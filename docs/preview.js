'use strict';

(() => {
  const form = document.querySelector('#preview-login');
  const password = document.querySelector('#preview-password');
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
    const response = await fetch('prototyp.bin?v=2', { cache: 'no-store' });
    if (!response.ok) throw new Error('Preview unavailable');
    const bytes = new Uint8Array(await response.arrayBuffer());
    const slotCount = bytes[fileVersion.length];
    if (!slotCount || slotCount > 8 || bytes.length <= headerEnd + slotCount * keySlotLength + 16 ||
        fileVersion.some((byte, index) => byte !== bytes[index])) {
      throw new Error('Invalid preview');
    }
    return bytes;
  }

  async function openPreview(bytes, enteredPassword) {
    const header = bytes.subarray(0, headerEnd);
    const payloadStart = headerEnd + bytes[fileVersion.length] * keySlotLength;
    const material = await crypto.subtle.importKey('raw', enteredPassword, 'PBKDF2', false, ['deriveKey']);
    for (let offset = headerEnd; offset < payloadStart; offset += keySlotLength) {
      const saltEnd = offset + saltLength;
      const ivEnd = saltEnd + ivLength;
      const wrappingKey = await crypto.subtle.deriveKey({
        name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000, salt: bytes.subarray(offset, saltEnd)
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
      return crypto.subtle.decrypt({
        name: 'AES-GCM', iv: bytes.subarray(payloadIvStart, headerEnd), additionalData: header
      }, payloadKey, bytes.subarray(payloadStart));
    }
    throw new Error('Wrong password');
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

      let plaintext;
      try {
        plaintext = await openPreview(bytes, enteredPassword);
      } catch {
        status.textContent = 'Det gick inte att låsa upp testversionen. Kontrollera lösenordet.';
        password.focus();
        return;
      }

      document.open();
      document.write(new TextDecoder().decode(plaintext));
      document.close();
    } finally {
      enteredPassword.fill(0);
      button.disabled = false;
    }
  });

  if (globalThis.crypto?.subtle) button.disabled = false;
  else status.textContent = 'Öppna testsidan över HTTPS för att använda inloggningen.';
})();
