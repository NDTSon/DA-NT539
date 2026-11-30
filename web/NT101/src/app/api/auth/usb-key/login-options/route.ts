import { NextRequest, NextResponse } from 'next/server';
import crypto from 'crypto';
import { getRelyingPartyConfig } from '@/lib/webauthn-config';
import { uint8ArrayToBase64Url } from '@/lib/crypto-utils';

export async function POST(req: NextRequest) {
  try {
    const { rpID, origin } = getRelyingPartyConfig(req);
    const challenge = uint8ArrayToBase64Url(crypto.randomBytes(32));

    const res = NextResponse.json({
      challenge,
      rpId: rpID,
      origin,
    });

    res.cookies.set('nt101_usb_challenge', challenge, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: 300,
    });

    return res;
  } catch (error: any) {
    console.error('USB Keyfile login options error:', error);
    return NextResponse.json(
      { error: error?.message || 'Lỗi khi tạo challenge cho USB Keyfile' },
      { status: 500 }
    );
  }
}
