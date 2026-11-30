import { NextRequest, NextResponse } from 'next/server';
import { getAllUsers, updateUserByAdmin, deleteUser, findUserById } from '@/lib/db';
import { getSessionUser } from '@/lib/auth-session';

async function requireAdmin(req: NextRequest) {
  const actor = await getSessionUser(req);
  if (!actor) {
    return { error: NextResponse.json({ error: 'Chưa đăng nhập' }, { status: 401 }) };
  }
  if (actor.role !== 'admin') {
    return {
      error: NextResponse.json(
        { error: 'Từ chối truy cập (403): Chỉ Admin mới có quyền quản trị tài khoản hệ thống.' },
        { status: 403 }
      ),
    };
  }
  return { actor };
}

export async function GET(req: NextRequest) {
  try {
    const auth = await requireAdmin(req);
    if (auth.error) return auth.error;

    const users = await getAllUsers();
    const sanitized = users.map((u) => ({
      id: u.id,
      username: u.username,
      displayName: u.displayName,
      role: u.role || 'user',
      createdAt: u.createdAt,
      credentialsCount: u.credentials.length,
      lastUsedAt: u.credentials.reduce<string | null>((latest, c) => {
        if (!c.lastUsedAt) return latest;
        if (!latest || new Date(c.lastUsedAt) > new Date(latest)) return c.lastUsedAt;
        return latest;
      }, null),
      credentials: u.credentials.map((c) => ({
        id: c.id,
        deviceName: c.deviceName,
        deviceType: c.deviceType,
        transports: c.transports,
        createdAt: c.createdAt,
        lastUsedAt: c.lastUsedAt,
        counter: c.counter,
      })),
    }));

    return NextResponse.json({ users: sanitized });
  } catch (err: any) {
    return NextResponse.json({ error: err?.message || 'Lỗi tải danh sách tài khoản' }, { status: 500 });
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const auth = await requireAdmin(req);
    if (auth.error) return auth.error;

    const { userId, displayName, role } = await req.json();
    if (!userId) {
      return NextResponse.json({ error: 'Thiếu userId cần cập nhật' }, { status: 400 });
    }

    const target = await findUserById(userId);
    if (!target) {
      return NextResponse.json({ error: 'Không tìm thấy tài khoản' }, { status: 404 });
    }

    if (role === 'user' && target.role === 'admin') {
      const allUsers = await getAllUsers();
      const adminCount = allUsers.filter((u) => u.role === 'admin').length;
      if (adminCount <= 1) {
        return NextResponse.json(
          { error: 'Không thể hạ quyền Admin duy nhất của hệ thống.' },
          { status: 400 }
        );
      }
    }

    const updated = await updateUserByAdmin(userId, { displayName, role });
    if (!updated) {
      return NextResponse.json({ error: 'Không thể cập nhật tài khoản' }, { status: 404 });
    }

    return NextResponse.json({
      success: true,
      user: {
        id: updated.id,
        username: updated.username,
        displayName: updated.displayName,
        role: updated.role || 'user',
      },
    });
  } catch (err: any) {
    return NextResponse.json({ error: err?.message || 'Lỗi cập nhật tài khoản' }, { status: 500 });
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const auth = await requireAdmin(req);
    if (auth.error) return auth.error;

    const { userId } = await req.json();
    if (!userId) {
      return NextResponse.json({ error: 'Thiếu userId cần xóa' }, { status: 400 });
    }

    const target = await findUserById(userId);
    if (!target) {
      return NextResponse.json({ error: 'Không tìm thấy tài khoản cần xóa' }, { status: 404 });
    }

    if (target.role === 'admin') {
      const allUsers = await getAllUsers();
      const adminCount = allUsers.filter((u) => u.role === 'admin').length;
      if (adminCount <= 1) {
        return NextResponse.json(
          { error: 'Không thể xóa Admin duy nhất của hệ thống.' },
          { status: 400 }
        );
      }
    }

    await deleteUser(target.id);

    const res = NextResponse.json({
      success: true,
      message: `Admin đã xóa tài khoản @${target.username} và thu hồi ${target.credentials.length} Passkeys.`,
    });

    if (target.id === auth.actor.id) {
      res.cookies.delete('nt101_session');
    }
    return res;
  } catch (err: any) {
    return NextResponse.json({ error: err?.message || 'Lỗi khi xóa tài khoản' }, { status: 500 });
  }
}
