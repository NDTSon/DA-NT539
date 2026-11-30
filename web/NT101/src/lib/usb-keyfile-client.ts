import { uint8ArrayToBase64Url } from './crypto-utils';

export interface UsbKeyfilePayload {
  format: 'nt101-usb-keyfile-v1';
  credentialId: string;
  username: string;
  rpId: string;
  algorithm: string;
  createdAt: string;
  privateKeyJwk: JsonWebKey;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

async function saveKeyfileToDisk(filename: string, content: string): Promise<void> {
  const win = window as any;
  if (typeof win.showSaveFilePicker === 'function') {
    try {
      const handle = await win.showSaveFilePicker({
        suggestedName: filename,
        types: [
          {
            description: 'NT101 USB Security Keyfile (.nt101key)',
            accept: { 'application/json': ['.nt101key'] },
          },
        ],
      });
      const writable = await handle.createWritable();
      await writable.write(content);
      await writable.close();
      return;
    } catch (err: any) {
      if (err.name === 'AbortError') {
        throw new Error('Bạn đã hủy lưu file khóa vào ổ USB.');
      }
      // Fallback to anchor download on other non-abort errors
    }
  }

  const blob = new Blob([content], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function openKeyfileFromDisk(): Promise<string> {
  const win = window as any;
  if (typeof win.showOpenFilePicker === 'function') {
    try {
      const [handle] = await win.showOpenFilePicker({
        multiple: false,
        types: [
          {
            description: 'NT101 USB Security Keyfile (.nt101key)',
            accept: { 'application/json': ['.nt101key', '.json'] },
          },
        ],
      });
      const file = await handle.getFile();
      return await file.text();
    } catch (err: any) {
      if (err.name === 'AbortError') {
        throw new Error('Bạn đã hủy chọn file khóa từ ổ USB.');
      }
      // Fallback to input[type=file]
    }
  }

  return await new Promise<string>((resolve, reject) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.nt101key,.json';
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) {
        reject(new Error('Chưa chọn file khóa USB.'));
        return;
      }
      try {
        resolve(await file.text());
      } catch (e) {
        reject(e);
      }
    };
    input.oncancel = () => reject(new Error('Bạn đã hủy chọn file khóa từ ổ USB.'));
    input.click();
  });
}

export async function registerUsbKeyfile(params: {
  username: string;
  displayName?: string;
  deviceName?: string;
}): Promise<any> {
  if (!window.crypto?.subtle) {
    throw new Error('Trình duyệt không hỗ trợ Web Crypto API (cần chạy trên localhost hoặc HTTPS).');
  }

  const keyPair = await window.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const spkiBuffer = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
  const publicKeySpkiBase64 = arrayBufferToBase64(spkiBuffer);
  const privateKeyJwk = await window.crypto.subtle.exportKey('jwk', keyPair.privateKey);

  const randomBytes = new Uint8Array(24);
  window.crypto.getRandomValues(randomBytes);
  const credentialId = uint8ArrayToBase64Url(randomBytes);

  const payload: UsbKeyfilePayload = {
    format: 'nt101-usb-keyfile-v1',
    credentialId,
    username: params.username.trim(),
    rpId: window.location.hostname,
    algorithm: 'ES256 (ECDSA P-256)',
    createdAt: new Date().toISOString(),
    privateKeyJwk,
  };

  const safeUser = params.username.trim().replace(/[^a-zA-Z0-9_-]/g, '_');
  const filename = `nt101-key-${safeUser}.nt101key`;

  await saveKeyfileToDisk(filename, JSON.stringify(payload, null, 2));

  const res = await fetch('/api/auth/usb-key/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: params.username.trim(),
      displayName: params.displayName?.trim() || params.username.trim(),
      credentialId,
      publicKeySpkiBase64,
      deviceName: params.deviceName?.trim() || 'Ổ đĩa USB Keyfile (.nt101key)',
    }),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Đăng ký khóa USB Keyfile thất bại');
  }
  return data;
}

export async function loginWithUsbKeyfile(params: { username?: string }): Promise<any> {
  if (!window.crypto?.subtle) {
    throw new Error('Trình duyệt không hỗ trợ Web Crypto API.');
  }

  const optRes = await fetch('/api/auth/usb-key/login-options', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  const optData = await optRes.json();
  if (!optRes.ok) {
    throw new Error(optData.error || 'Không thể khởi tạo phiên đăng nhập USB Keyfile');
  }

  const fileText = await openKeyfileFromDisk();
  let keyData: UsbKeyfilePayload;
  try {
    keyData = JSON.parse(fileText);
  } catch {
    throw new Error('File khóa không đúng định dạng JSON (.nt101key).');
  }

  if (keyData.format !== 'nt101-usb-keyfile-v1' || !keyData.privateKeyJwk || !keyData.credentialId) {
    throw new Error('File khóa USB không hợp lệ hoặc bị hỏng.');
  }

  const privateKey = await window.crypto.subtle.importKey(
    'jwk',
    keyData.privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );

  const clientDataObj = {
    type: 'usb-keyfile.get',
    challenge: optData.challenge,
    origin: optData.origin,
    rpId: optData.rpId,
    crossOrigin: false,
  };
  const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
  const clientDataJSONBase64Url = uint8ArrayToBase64Url(clientDataBytes);

  const sigBuffer = await window.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    clientDataBytes
  );
  const signatureBase64Url = uint8ArrayToBase64Url(new Uint8Array(sigBuffer));

  const verifRes = await fetch('/api/auth/usb-key/login-verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: params.username?.trim() || undefined,
      credentialId: keyData.credentialId,
      clientDataJSONBase64Url,
      signatureBase64Url,
    }),
  });

  const verifData = await verifRes.json();
  if (!verifRes.ok) {
    throw new Error(verifData.error || 'Xác minh chữ ký từ khóa USB thất bại');
  }

  return verifData;
}
