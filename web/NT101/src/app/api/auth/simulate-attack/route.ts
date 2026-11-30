import { NextRequest, NextResponse } from 'next/server';
import crypto from 'crypto';
import {
  addCryptoAuditLog,
  findUserByCredentialId,
  getAllUsers,
  getAuthenticationChallengeStatus,
} from '@/lib/db';
import { base64UrlToUint8Array, uint8ArrayToHex } from '@/lib/crypto-utils';
import { getRelyingPartyConfig } from '@/lib/webauthn-config';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { type, payload } = body;
    const relyingParty = getRelyingPartyConfig(req);

    if (type === 'replay') {
      const { challenge, username, credentialId } = payload || {};
      if (typeof challenge !== 'string' || challenge.length < 16 || challenge.length > 512) {
        return NextResponse.json({ error: 'Challenge không hợp lệ.' }, { status: 400 });
      }

      const challengeStatus = await getAuthenticationChallengeStatus(challenge);
      const blocked = challengeStatus.status === 'used' || challengeStatus.status === 'expired';
      const reason = challengeStatus.status === 'used'
        ? 'Challenge đã được tiêu thụ sau lần xác thực thành công.'
        : challengeStatus.status === 'expired'
          ? 'Challenge đã quá thời hạn sử dụng.'
          : challengeStatus.status === 'pending'
            ? 'Challenge vẫn còn hiệu lực; chưa thể kết luận yêu cầu phát lại đã bị chặn.'
            : 'Challenge không có trong kho trạng thái của máy chủ.';

      if (blocked) {
        const log = {
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          username: username || challengeStatus.username || 'unknown_target',
          action: 'AUTHENTICATION' as const,
          status: 'FAILED' as const,
          rpId: relyingParty.rpID,
          origin: relyingParty.origin,
          challenge,
          credentialId,
          errorMessage: `REPLAY ATTACK BỊ TỪ CHỐI: ${reason}`,
          details: `Challenge trạng thái ${challengeStatus.status}; server không chấp nhận sử dụng lại nonce.`,
        };
        await addCryptoAuditLog(log);
      }

      return NextResponse.json({
        attack: 'REPLAY_ATTACK',
        blocked,
        httpStatus: blocked ? 401 : 409,
        verdict: blocked ? 'ATTACK_PREVENTED' : 'NOT_BLOCKED',
        reason,
        challengeStatus: {
          status: challengeStatus.status,
          createdAt: challengeStatus.createdAt,
          expiresAt: challengeStatus.expiresAt,
          usedAt: challengeStatus.usedAt,
        },
        mechanism: blocked
          ? 'Server đã đánh dấu challenge dùng một lần là đã tiêu thụ hoặc hết hạn.'
          : 'Đây là kiểm tra trạng thái; không gửi lại assertion hoặc phát lại gói tin.',
      });
    }

    if (type === 'phishing') {
      const { fakeOrigin, username } = payload || {};
      const targetOrigin = (fakeOrigin || '').trim();
      const legitimateOrigin = relyingParty.origin.trim();
      const normalizeOrigin = (value: string): string | null => {
        const candidate = /^https?:\/\//i.test(value) ? value : `http://${value}`;
        try {
          return new URL(candidate).origin.toLowerCase();
        } catch {
          return null;
        }
      };

      const normalizedTarget = normalizeOrigin(targetOrigin);
      const normalizedLegitimate = normalizeOrigin(legitimateOrigin);
      const isMatch = normalizedTarget !== null && normalizedTarget === normalizedLegitimate;

      const cleanTarget = normalizedTarget || targetOrigin || legitimateOrigin;

      if (isMatch) {
        const log = {
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          username: username || 'user_demo',
          action: 'AUTHENTICATION' as const,
          status: 'SUCCESS' as const,
          rpId: relyingParty.rpID,
          origin: cleanTarget,
          challenge: crypto.randomBytes(32).toString('base64url'),
          details: `Xác thực thành công. Origin [${cleanTarget}] trùng khớp 100% với RP ID [${relyingParty.rpID}].`,
        };
        await addCryptoAuditLog(log);

        return NextResponse.json({
          attack: 'ORIGIN_VALIDATION',
          isLegitimate: true,
          blocked: false,
          httpStatus: 200,
          verdict: 'AUTHENTICATION_SUCCESS',
          expectedOrigin: legitimateOrigin,
          receivedOrigin: cleanTarget,
          expectedRPID: relyingParty.rpID,
          explanation: `XÁC THỰC THÀNH CÔNG! Origin [${cleanTarget}] hoàn toàn trùng khớp với Relying Party Origin đã cấu hình (${legitimateOrigin}). FIDO2 Authenticator và Máy chủ chấp thuận yêu cầu đăng nhập!`,
          auditLogId: log.id,
        });
      } else {
        const log = {
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          username: username || 'phishing_victim',
          action: 'AUTHENTICATION' as const,
          status: 'FAILED' as const,
          rpId: relyingParty.rpID,
          origin: cleanTarget,
          challenge: crypto.randomBytes(32).toString('base64url'),
          errorMessage: `PHISHING ATTACK PHÁT HIỆN: Origin nhận được [${cleanTarget}] không khớp với Relying Party Origin đã cấu hình.`,
          details: `Cơ chế Origin Binding của trình duyệt ghi nhận domain thật của tab đang duyệt là ${cleanTarget}. Khóa FIDO2 gắn chặt với ${relyingParty.rpID} nên việc trích xuất khóa trên trang giả mạo hoàn toàn bất khả thi.`,
        };
        await addCryptoAuditLog(log);

        return NextResponse.json({
          attack: 'PHISHING_ATTACK',
          isLegitimate: false,
          blocked: true,
          httpStatus: 403,
          verdict: 'AUTHENTICATION_REJECTED',
          expectedOrigin: legitimateOrigin,
          receivedOrigin: cleanTarget,
          expectedRPID: relyingParty.rpID,
          reason: 'Origin Binding Mismatch (W3C WebAuthn §13.4.3).',
          explanation: `TÊN MIỀN GIẢ MẠO BỊ CHẶN ĐỨNG! Máy chủ mong đợi Origin [${legitimateOrigin}] nhưng gói tin lại đến từ [${cleanTarget}]. Trình duyệt và Authenticator phát hiện sai lệch tên miền và từ chối xác thực.`,
          auditLogId: log.id,
        });
      }
    }

    if (type === 'verify-signature' || type === 'tamper-signature') {
      const {
        credentialId,
        username,
        signatureHex,
        rawAuthDataHex,
        rawClientDataJSON,
        tamperedClientDataJSON,
      } = payload || {};

      // Find user credential to get true public key
      let credPublicKeyBase64 = '';
      if (credentialId) {
        const found = await findUserByCredentialId(credentialId);
        if (found) credPublicKeyBase64 = found.credential.publicKey;
      }

      if (!credPublicKeyBase64) {
        const allUsers = await getAllUsers();
        for (const u of allUsers) {
          if (!username || u.username === username) {
            if (u.credentials && u.credentials.length > 0) {
              credPublicKeyBase64 = u.credentials[0].publicKey;
              break;
            }
          }
        }
      }

      if (!credPublicKeyBase64 || !signatureHex || !rawAuthDataHex) {
        return NextResponse.json({
          error: 'Thiếu thông tin khóa bảo mật hoặc chữ ký để xác minh',
        }, { status: 400 });
      }

      const clientJsonToUse = (type === 'tamper-signature' && tamperedClientDataJSON)
        ? tamperedClientDataJSON
        : (rawClientDataJSON || '{}');

      // 1. Calculate SHA-256 of clientDataJSON
      const clientHash = crypto.createHash('sha256').update(Buffer.from(clientJsonToUse, 'utf8')).digest();
      const clientHashHex = clientHash.toString('hex');

      // 2. Concat authenticatorData + SHA-256(clientDataJSON)
      const authDataBuf = Buffer.from(rawAuthDataHex, 'hex');
      const signedData = Buffer.concat([authDataBuf, clientHash]);
      const signedDataHex = signedData.toString('hex');

      // 3. Verify signature using SimpleWebAuthn verifySignature
      const sigBuf = Buffer.from(signatureHex, 'hex');
      const credKeyBuf = Buffer.from(credPublicKeyBase64.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

      let isValid = false;
      let errorDetail: string | undefined = undefined;
      let uncompressedHex = '';

      try {
        const { verifySignature, decodeCredentialPublicKey } = await import('@simplewebauthn/server/helpers');
        
        // Extract SEC1 Uncompressed Public Key (04 || X || Y)
        try {
          const coseMap: any = decodeCredentialPublicKey(credKeyBuf);
          const x = coseMap.get(-2);
          const y = coseMap.get(-3);
          if (x && y) {
            uncompressedHex = Buffer.concat([Buffer.from([0x04]), Buffer.from(x), Buffer.from(y)]).toString('hex');
          }
        } catch (e) {}

        isValid = await verifySignature({
          credentialPublicKey: credKeyBuf,
          signature: sigBuf,
          data: signedData,
        });
      } catch (err: any) {
        isValid = false;
        errorDetail = err.message;
      }

      return NextResponse.json({
        isValid,
        type,
        algorithm: 'ES256 (ECDSA w/ SHA-256 trên NIST P-256)',
        uncompressedPublicKeyHex: uncompressedHex,
        clientDataHashHex: clientHashHex,
        signedDataLengthBytes: signedData.length,
        signedDataHex,
        isTampered: type === 'tamper-signature',
        errorDetail,
        explanation: isValid
          ? 'Chữ ký số HỢP LỆ! Khóa công khai (Public Key) xác minh thành công chữ ký sinh từ Khóa riêng (Private Key) trong chip bảo mật mà không cần biết Private Key.'
          : 'Chữ ký số BỊ TỪ CHỐI / KHÔNG HỢP LỆ! Bất kỳ thay đổi nào dù chỉ 1 ký tự trong Challenge/ClientDataJSON đều làm sai lệch băm SHA-256, khiến thuật toán ECDSA phát hiện dữ liệu đã bị sửa đổi (Vi phạm tính toàn vẹn - Data Integrity).',
      });
    }

    return NextResponse.json({ error: 'Loại kiểm tra không hợp lệ' }, { status: 400 });
  } catch (err: any) {
    return NextResponse.json({ error: err?.message || 'Lỗi xử lý kiểm tra tấn công' }, { status: 500 });
  }
}
