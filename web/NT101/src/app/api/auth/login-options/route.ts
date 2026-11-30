import { NextRequest, NextResponse } from 'next/server';
import { generateAuthenticationOptions } from '@simplewebauthn/server';
import {
  AUTH_CHALLENGE_TTL_SECONDS,
  createAuthenticationChallenge,
  findUserByUsername,
} from '@/lib/db';
import { getRelyingPartyConfig } from '@/lib/webauthn-config';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json().catch(() => ({}));
    const { username, deviceType } = body;

    const { rpID, origin } = getRelyingPartyConfig(req);

    let allowCredentials = undefined;
    let user = null;

    if (username && typeof username === 'string') {
      user = await findUserByUsername(username);
      if (!user) {
        return NextResponse.json(
          { error: `Không tìm thấy tài khoản "${username}". Vui lòng đăng ký trước.` },
          { status: 404 }
        );
      }

      if (user.credentials.length === 0) {
        return NextResponse.json(
          { error: `Tài khoản "${username}" chưa có khóa bảo mật FIDO2 nào được liên kết.` },
          { status: 400 }
        );
      }

      // If user specifically requests USB login
      if (deviceType === 'usb') {
        const usbCreds = user.credentials.filter((cred) =>
          cred.transports?.includes('usb') ||
          cred.deviceName?.toLowerCase().includes('usb') ||
          cred.deviceName?.toLowerCase().includes('yubikey') ||
          cred.deviceName?.toLowerCase().includes('titan') ||
          cred.deviceName?.toLowerCase().includes('security key')
        );

        if (usbCreds.length > 0) {
          allowCredentials = usbCreds.map((cred) => ({
            id: cred.id,
            transports: (cred.transports || ['usb']) as any,
          }));
        } else {
          // If no specific USB tag, allow user credentials but will guide via hints
          allowCredentials = user.credentials.map((cred) => ({
            id: cred.id,
            transports: cred.transports as any,
          }));
        }
      } else {
        allowCredentials = user.credentials.map((cred) => ({
          id: cred.id,
          transports: cred.transports as any,
        }));
      }
    }

    const options = await generateAuthenticationOptions({
      rpID,
      allowCredentials,
      userVerification: 'preferred',
    });

    if (deviceType === 'usb') {
      options.hints = ['security-key'];
    } else if (deviceType === 'platform') {
      options.hints = ['client-device'];
    } else if (deviceType === 'hybrid') {
      options.hints = ['hybrid'];
    }

    await createAuthenticationChallenge({
      challenge: options.challenge,
      username: user?.username,
      rpId: rpID,
      origin,
    });

    const res = NextResponse.json({
      options,
      hasUser: !!user,
      username: user?.username,
    });

    // Store challenge in temporary cookie to support discoverable resident credentials
    res.cookies.set('nt101_auth_challenge', options.challenge, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: AUTH_CHALLENGE_TTL_SECONDS,
    });

    return res;
  } catch (error: any) {
    console.error('Login options error:', error);
    return NextResponse.json(
      { error: error?.message || 'Lỗi khi tạo yêu cầu xác thực FIDO2' },
      { status: 500 }
    );
  }
}
