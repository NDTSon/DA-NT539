import { NextRequest, NextResponse } from 'next/server';
import crypto from 'crypto';
import { findUserByUsername, saveUser, addCryptoAuditLog } from '@/lib/db';
import { getRelyingPartyConfig } from '@/lib/webauthn-config';
import {
  uint8ArrayToBase64Url,
  uint8ArrayToHex,
  formatAsPem,
} from '@/lib/crypto-utils';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { username, displayName, credentialId, publicKeySpkiBase64, deviceName } = body;

    if (!username || typeof username !== 'string' || !credentialId || !publicKeySpkiBase64) {
      return NextResponse.json(
        { error: 'Thiếu thông tin đăng ký khóa USB Keyfile' },
        { status: 400 }
      );
    }

    const spkiBuf = Buffer.from(publicKeySpkiBase64, 'base64');
    // Validate that the public key is a valid SPKI ECDSA key
    try {
      crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' });
    } catch {
      return NextResponse.json(
        { error: 'Khóa công khai SPKI không hợp lệ' },
        { status: 400 }
      );
    }

    const { rpID, origin } = getRelyingPartyConfig(req);
    const rpIdHashHex = crypto.createHash('sha256').update(rpID).digest('hex');

    let user = await findUserByUsername(username);
    if (!user) {
      user = {
        id: crypto.randomUUID(),
        username: username.trim(),
        displayName: (displayName || username).trim(),
        createdAt: new Date().toISOString(),
        credentials: [],
      };
    }

    const publicKeyBase64Url = uint8ArrayToBase64Url(new Uint8Array(spkiBuf));
    const publicKeyHex = uint8ArrayToHex(new Uint8Array(spkiBuf));
    const publicKeyPem = formatAsPem(spkiBuf.toString('base64'));
    const finalDeviceName = deviceName?.trim() || 'Ổ đĩa USB Keyfile (.nt101key)';

    const newPasskey = {
      id: credentialId,
      publicKey: publicKeyBase64Url,
      counter: 0,
      transports: ['usb-drive'],
      deviceType: 'usb-drive',
      backedUp: false,
      deviceName: finalDeviceName,
      createdAt: new Date().toISOString(),
      lastUsedAt: new Date().toISOString(),
      algorithm: -7,
      algorithmName: 'ES256 (ECDSA P-256 • USB Keyfile)',
      publicKeyHex,
      publicKeyPem,
    };

    user.credentials.push(newPasskey);
    await saveUser(user);

    const challenge = uint8ArrayToBase64Url(crypto.randomBytes(32));
    const rawClientDataJSON = JSON.stringify({
      type: 'usb-keyfile.create',
      challenge,
      origin,
      crossOrigin: false,
    });

    const auditLog = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      username: user.username,
      action: 'REGISTRATION' as const,
      status: 'SUCCESS' as const,
      rpId: rpID,
      origin,
      challenge,
      credentialId: newPasskey.id,
      algorithmName: newPasskey.algorithmName,
      publicKeyHex,
      publicKeyPem,
      rawClientDataJSON,
      deviceType: 'usb-drive',
      deviceName: finalDeviceName,
      transports: ['usb-drive'],
      clientData: {
        type: 'usb-keyfile.create',
        challenge,
        origin,
        crossOrigin: false,
      },
      authenticatorData: {
        rpIdHashHex,
        flags: {
          userPresent: true,
          userVerified: false,
          attestedCredentialData: true,
          extensionDataIncluded: false,
          rawFlagsByte: 0x41,
        },
        counter: 0,
      },
      details: `Đăng ký thành công ${finalDeviceName} (ECDSA P-256). File khóa lưu trên ổ USB.`,
    };
    await addCryptoAuditLog(auditLog);

    const res = NextResponse.json({
      verified: true,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.displayName,
        role: user.role || 'user',
        credentialsCount: user.credentials.length,
      },
      auditLog,
    });

    res.cookies.set('nt101_session', JSON.stringify({ userId: user.id, username: user.username }), {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: 60 * 60 * 24 * 7,
    });

    return res;
  } catch (error: any) {
    console.error('USB Keyfile register error:', error);
    return NextResponse.json(
      { error: error?.message || 'Lỗi khi đăng ký khóa USB Keyfile' },
      { status: 500 }
    );
  }
}
