import { NextRequest, NextResponse } from 'next/server';
import { getCryptoAuditLogs } from '@/lib/db';
import { getSessionUser } from '@/lib/auth-session';

export async function GET(req: NextRequest) {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      return NextResponse.json({
        logs: [],
        scope: 'anonymous',
        role: null,
      });
    }

    const searchParams = req.nextUrl.searchParams;
    const limit = parseInt(searchParams.get('limit') || '50', 10);
    const allLogs = await getCryptoAuditLogs(150);

    if (user.role === 'admin') {
      return NextResponse.json({
        logs: allLogs.slice(0, limit),
        scope: 'all',
        role: 'admin',
      });
    }

    // Regular users can only view their own authentication and key usage history
    const selfLogs = allLogs
      .filter((log) => log.username.toLowerCase() === user.username.toLowerCase())
      .slice(0, limit);

    return NextResponse.json({
      logs: selfLogs,
      scope: 'self',
      role: 'user',
    });
  } catch (error: any) {
    return NextResponse.json({ error: error?.message || 'Lỗi khi tải audit logs' }, { status: 500 });
  }
}
