import { NextRequest, NextResponse } from 'next/server';
import { getAuthenticationChallengeStatus } from '@/lib/db';
import { getSessionUser } from '@/lib/auth-session';

export async function POST(req: NextRequest) {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      return NextResponse.json({ error: 'Đăng nhập để xem trạng thái challenge.' }, { status: 401 });
    }

    const body = await req.json();
    const challenge = body?.challenge;
    if (typeof challenge !== 'string' || challenge.length < 16 || challenge.length > 512) {
      return NextResponse.json({ error: 'Challenge không hợp lệ.' }, { status: 400 });
    }

    const status = await getAuthenticationChallengeStatus(challenge);
    if (status.status === 'unknown') {
      return NextResponse.json({ error: 'Không tìm thấy challenge được theo dõi.' }, { status: 404 });
    }

    if (user.role !== 'admin' && status.username &&
      status.username.toLowerCase() !== user.username.toLowerCase()) {
      return NextResponse.json({ error: 'Không có quyền xem challenge này.' }, { status: 404 });
    }

    return NextResponse.json({
      status: status.status,
      createdAt: status.createdAt,
      expiresAt: status.expiresAt,
      usedAt: status.usedAt,
    });
  } catch (error: unknown) {
    console.error('Challenge status error:', error);
    return NextResponse.json(
      { error: error instanceof Error ? error.message : 'Không thể đọc trạng thái challenge.' },
      { status: 500 }
    );
  }
}
