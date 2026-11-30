import { NextRequest, NextResponse } from 'next/server';
import crypto from 'crypto';
import { findUserByCredentialId, findUserByUsername, saveUser, addCryptoAuditLog } from '@/lib/db';
import { getRelyingPartyConfig } from '@/lib/webauthn-config';
import {
  base64UrlToUint8Array,
  uint8ArrayToHex,
} from '@/lib/crypto-utils';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { username, credentialId, clientDataJSONBase64Url, signatureBase64Url } = body;

    if (!credentialId || !clientDataJSONBase64Url || !signatureBase64Url) {
      return NextResponse.json(
        { error: 'Thiếu dữ liệu chữ ký số từ file khóa USB' },
        { status: 400 }
      );
    }

    const expectedChallenge = req.cookies.get('nt101_usb_challenge')?.value;
    if (!expectedChallenge) {
      return NextResponse.json(
        { error: 'Challenge đã hết hạn. Vui lòng thử đăng nhập lại.' },
        { status: 400 }
      );
    }

    const { rpID, origin } = getRelyingPartyConfig(req);
    const rpIdHashHex = crypto.createHash('sha256').update(rpID).digest('hex');

    const found = await findUserByCredentialId(credentialId);
    if (!found) {
      return NextResponse.json(
        { error: 'Không tìm thấy khóa công khai tương ứng với file khóa USB này trên hệ thống.' },
        { status: 404 }
      );
    }

    const { user, credential } = found;

    // If user typed a username, verify the USB key belongs to that account
    if (username && typeof username === 'string' && user.username.toLowerCase() !== username.trim().toLowerCase()) {
      return NextResponse.json(
        { error: `File khóa USB này thuộc về tài khoản @${user.username}, không khớp với "${username.trim()}".` },
        { status: 403 }
      );
    }

    const clientDataBytes = Buffer.from(base64UrlToUint8Array(clientDataJSONBase64Url));
    const rawClientDataJSON = clientDataBytes.toString('utf-8');
    let parsedClientData: any;
    try {
      parsedClientData = JSON.parse(rawClientDataJSON);
    } catch {
      return NextResponse.json({ error: 'ClientDataJSON không hợp lệ' }, { status: 400 });
    }

    const sigBytes = Buffer.from(base64UrlToUint8Array(signatureBase64Url));
    const signatureHex = uint8ArrayToHex(new Uint8Array(sigBytes));

    // Verify challenge, type, origin, rpId
    if (
      parsedClientData.type !== 'usb-keyfile.get' ||
      parsedClientData.challenge !== expectedChallenge ||
      parsedClientData.origin !== origin ||
      parsedClientData.rpId !== rpID
    ) {
      await addCryptoAuditLog({
        id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        username: user.username,
        action: 'AUTHENTICATION',
        status: 'FAILED',
        rpId: rpID,
        origin,
        challenge: expectedChallenge,
        credentialId: credential.id,
        signatureHex,
        rawClientDataJSON,
        deviceType: 'usb-drive',
        deviceName: credential.deviceName,
        transports: credential.transports,
        clientData: parsedClientData,
        errorMessage: 'Challenge, Origin hoặc RP ID không khớp (Phát hiện giả mạo/Replay)',
      });

      return NextResponse.json(
        { error: 'Challenge hoặc Origin không khớp!' },
        { status: 401 }
      );
    }

    // Verify ECDSA P-256 signature using stored SPKI public key
    let isSignatureValid = false;
    try {
      const spkiBytes = Buffer.from(base64UrlToUint8Array(credential.publicKey));
      const pubKeyObj = crypto.createPublicKey({ key: spkiBytes, format: 'der', type: 'spki' });
      isSignatureValid = crypto.verify(
        'sha256',
        clientDataBytes,
        { key: pubKeyObj, dsaEncoding: 'ieee-p1363' },
        sigBytes
      );
    } catch (verifyErr) {
      console.error('ECDSA verify error:', verifyErr);
      isSignatureValid = false;
    }

    if (!isSignatureValid) {
      await addCryptoAuditLog({
        id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        username: user.username,
        action: 'AUTHENTICATION',
        status: 'FAILED',
        rpId: rpID,
        origin,
        challenge: expectedChallenge,
        credentialId: credential.id,
        signatureHex,
        rawClientDataJSON,
        deviceType: 'usb-drive',
        deviceName: credential.deviceName,
        transports: credential.transports,
        clientData: parsedClientData,
        errorMessage: 'Chữ ký số ECDSA P-256 từ file khóa USB không hợp lệ!',
      });

      return NextResponse.json(
        { error: 'Chữ ký mật mã không hợp lệ! Khóa bí mật trên USB không khớp.' },
        { status: 401 }
      );
    }

    const previousCounter = credential.counter;
    credential.counter += 1;
    credential.lastUsedAt = new Date().toISOString();
    await saveUser(user);

    const auditLog = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      username: user.username,
      action: 'AUTHENTICATION' as const,
      status: 'SUCCESS' as const,
      rpId: rpID,
      origin,
      challenge: expectedChallenge,
      credentialId: credential.id,
      algorithmName: credential.algorithmName,
      publicKeyHex: credential.publicKeyHex,
      publicKeyPem: credential.publicKeyPem,
      signatureHex,
      rawClientDataJSON,
      deviceType: 'usb-drive',
      deviceName: credential.deviceName,
      transports: ['usb-drive'],
      clientData: {
        type: parsedClientData.type,
        challenge: parsedClientData.challenge,
        origin: parsedClientData.origin,
        crossOrigin: false,
      },
      authenticatorData: {
        rpIdHashHex,
        flags: {
          userPresent: true,
          userVerified: false,
          attestedCredentialData: false,
          extensionDataIncluded: false,
          rawFlagsByte: 0x01,
        },
        counter: credential.counter,
      },
      details: `Xác thực thành công qua ${credential.deviceName}. SignCounter tăng từ ${previousCounter} lên ${credential.counter}`,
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
    res.cookies.delete('nt101_usb_challenge');

    return res;
  } catch (error: any) {
    console.error('USB Keyfile login verify error:', error);
    return NextResponse.json(
      { error: error?.message || 'Lỗi khi xác minh chữ ký từ USB Keyfile' },
      { status: 500 }
    );
  }
}
