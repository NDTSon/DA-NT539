'use client';

import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  Users,
  Trash2,
  Edit2,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Key,
  Shield,
  User as UserIcon,
  X,
  History,
  Crown,
} from 'lucide-react';

interface AdminUserItem {
  id: string;
  username: string;
  displayName: string;
  role: 'admin' | 'user';
  createdAt: string;
  credentialsCount: number;
  lastUsedAt: string | null;
  credentials: Array<{
    id: string;
    deviceName: string;
    deviceType?: string;
    transports?: string[];
    counter: number;
  }>;
}

interface AdminPanelProps {
  currentUser: any;
  onRefreshSession: () => void;
  onLogout: () => void;
  onNavigateToInspector: () => void;
}

export default function AdminPanel({
  currentUser,
  onRefreshSession,
  onLogout,
  onNavigateToInspector,
}: AdminPanelProps) {
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Edit user modal
  const [editingUser, setEditingUser] = useState<AdminUserItem | null>(null);
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editRole, setEditRole] = useState<'admin' | 'user'>('user');

  // Delete confirmation modal
  const [deletingUser, setDeletingUser] = useState<AdminUserItem | null>(null);

  const fetchAllUsers = async () => {
    setLoading(true);
    setMsg(null);
    try {
      const res = await fetch('/api/auth/admin/users');
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Không có quyền truy cập danh sách tài khoản');
      }
      setUsers(data.users || []);
    } catch (err: any) {
      setMsg({ type: 'error', text: err.message || 'Lỗi tải danh sách tài khoản' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (currentUser?.role === 'admin') {
      fetchAllUsers();
    } else {
      setLoading(false);
    }
  }, [currentUser]);

  const openEditModal = (u: AdminUserItem) => {
    setEditingUser(u);
    setEditDisplayName(u.displayName || u.username);
    setEditRole(u.role || 'user');
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingUser || !editDisplayName.trim()) return;
    setActionLoading(true);
    setMsg(null);
    try {
      const res = await fetch('/api/auth/admin/users', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userId: editingUser.id,
          displayName: editDisplayName.trim(),
          role: editRole,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Không thể cập nhật tài khoản');

      setMsg({
        type: 'success',
        text: `Đã cập nhật tài khoản @${editingUser.username} (Role: ${editRole.toUpperCase()})`,
      });
      setEditingUser(null);
      await fetchAllUsers();
      if (editingUser.id === currentUser?.id) {
        onRefreshSession();
      }
    } catch (err: any) {
      setMsg({ type: 'error', text: err.message || 'Lỗi khi cập nhật tài khoản' });
    } finally {
      setActionLoading(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingUser) return;
    setActionLoading(true);
    setMsg(null);
    try {
      const res = await fetch('/api/auth/admin/users', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: deletingUser.id }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Không thể xóa tài khoản');

      const deletedSelf = deletingUser.id === currentUser?.id;
      setMsg({
        type: 'success',
        text: data.message || `Đã xóa tài khoản @${deletingUser.username}`,
      });
      setDeletingUser(null);
      if (deletedSelf) {
        onLogout();
      } else {
        await fetchAllUsers();
      }
    } catch (err: any) {
      setMsg({ type: 'error', text: err.message || 'Lỗi khi xóa tài khoản' });
      setDeletingUser(null);
    } finally {
      setActionLoading(false);
    }
  };

  if (currentUser?.role !== 'admin') {
    return (
      <div className="max-w-2xl mx-auto p-8 rounded-2xl border border-rose-500/40 bg-rose-950/30 text-center space-y-3">
        <ShieldAlert className="w-10 h-10 text-rose-400 mx-auto" />
        <h2 className="text-lg font-bold text-white">Từ Chối Truy Cập (403 Forbidden)</h2>
        <p className="text-xs text-rose-200">
          Khu vực này chỉ dành cho tài khoản có quyền <strong>ADMIN</strong>. Tài khoản hiện tại của bạn chỉ có quyền <strong>USER</strong>.
        </p>
      </div>
    );
  }

  const totalAdmins = users.filter((u) => u.role === 'admin').length;
  const totalRegularUsers = users.filter((u) => u.role !== 'admin').length;
  const totalKeys = users.reduce((sum, u) => sum + (u.credentialsCount || 0), 0);

  return (
    <div className="w-full max-w-6xl mx-auto space-y-6">
      {/* Alert Banner */}
      {msg && (
        <div
          className={`p-4 rounded-xl flex items-center justify-between text-xs font-semibold ${
            msg.type === 'success'
              ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-500/40'
              : 'bg-rose-950/60 text-rose-300 border border-rose-500/40'
          }`}
        >
          <span>{msg.text}</span>
          <button onClick={() => setMsg(null)} className="text-white/60 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Header & Stats */}
      <div className="p-6 rounded-2xl border border-[#1C5246] bg-[#0E352D] shadow-2xl space-y-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#18483D] pb-4">
          <div className="flex items-center gap-3">
            <div className="w-12 h-12 rounded-xl bg-[#F59E0B] text-[#0A1A17] flex items-center justify-center shadow-lg shadow-amber-500/20">
              <Crown className="w-6 h-6" />
            </div>
            <div>
              <div className="text-xs uppercase tracking-wider font-bold text-[#F59E0B]">
                RBAC SYSTEM ADMINISTRATION
              </div>
              <h2 className="text-xl font-bold text-[#F8FAFC]">
                Quản Trị Tài Khoản & Phân Quyền Hệ Thống
              </h2>
              <p className="text-xs text-[#A7C2BC] mt-0.5">
                Admin có quyền xem toàn bộ lịch sử đăng nhập, sửa thông tin, phân quyền và xóa tài khoản người dùng.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={onNavigateToInspector}
              className="px-3.5 py-2 rounded-xl bg-[#09221D] hover:bg-[#113B32] text-[#F8FAFC] text-xs font-bold border border-[#1A574A] flex items-center gap-1.5 transition-all"
            >
              <History className="w-4 h-4 text-[#F59E0B]" />
              <span>Xem Lịch Sử Toàn Hệ Thống</span>
            </button>
            <button
              onClick={fetchAllUsers}
              disabled={loading}
              className="px-3.5 py-2 rounded-xl bg-[#F59E0B] hover:bg-amber-400 text-[#0A1A17] text-xs font-extrabold flex items-center gap-1.5 transition-all shadow"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Làm Mới</span>
            </button>
          </div>
        </div>

        {/* Summary Cards */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
          <div className="p-3.5 rounded-xl bg-[#081C17] border border-[#195042]">
            <div className="text-[#94A3B8] text-[11px]">Tổng Tài Khoản</div>
            <div className="text-lg font-extrabold text-[#F8FAFC] mt-0.5">{users.length}</div>
          </div>
          <div className="p-3.5 rounded-xl bg-[#081C17] border border-[#195042]">
            <div className="text-[#94A3B8] text-[11px]">Quản Trị Viên (Admin)</div>
            <div className="text-lg font-extrabold text-[#F59E0B] mt-0.5">{totalAdmins}</div>
          </div>
          <div className="p-3.5 rounded-xl bg-[#081C17] border border-[#195042]">
            <div className="text-[#94A3B8] text-[11px]">Người Dùng (User)</div>
            <div className="text-lg font-extrabold text-emerald-400 mt-0.5">{totalRegularUsers}</div>
          </div>
          <div className="p-3.5 rounded-xl bg-[#081C17] border border-[#195042]">
            <div className="text-[#94A3B8] text-[11px]">Tổng Khóa FIDO2 / USB</div>
            <div className="text-lg font-extrabold text-sky-400 mt-0.5">{totalKeys}</div>
          </div>
        </div>
      </div>

      {/* Users Table */}
      <div className="p-6 rounded-2xl border border-[#1C5246] bg-[#0E352D] shadow-2xl space-y-4">
        <div className="flex items-center justify-between border-b border-[#18483D] pb-3">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-[#F59E0B]" />
            <h3 className="text-sm font-bold text-[#F8FAFC] uppercase tracking-wider">
              Danh Sách Tất Cả Tài Khoản ({users.length})
            </h3>
          </div>
        </div>

        <div className="overflow-x-auto rounded-xl border border-[#17483D] bg-[#09221D]">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#154439] bg-[#061914] text-[#94A3B8] font-mono">
                <th className="p-3.5">Tài Khoản</th>
                <th className="p-3.5">Tên Hiển Thị</th>
                <th className="p-3.5">Quyền (Role)</th>
                <th className="p-3.5">Khóa Bảo Mật</th>
                <th className="p-3.5">Hoạt Động Cuối</th>
                <th className="p-3.5 text-right">Hành Động</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#133D33]">
              {loading ? (
                <tr>
                  <td colSpan={6} className="p-8 text-center text-[#94A3B8]">
                    Đang tải danh sách người dùng...
                  </td>
                </tr>
              ) : users.length === 0 ? (
                <tr>
                  <td colSpan={6} className="p-8 text-center text-[#64748B]">
                    Chưa có tài khoản nào trên hệ thống.
                  </td>
                </tr>
              ) : (
                users.map((u) => {
                  const isSelf = u.id === currentUser?.id;
                  const isAdmin = u.role === 'admin';
                  return (
                    <tr key={u.id} className="hover:bg-[#0D332B] transition-colors">
                      <td className="p-3.5 font-mono font-bold text-[#F8FAFC]">
                        <div className="flex items-center gap-2">
                          <span>@{u.username}</span>
                          {isSelf && (
                            <span className="px-1.5 py-0.5 rounded text-[9px] bg-[#164438] text-emerald-300 border border-emerald-500/30">
                              Bạn
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="p-3.5 text-[#CBD5E1]">{u.displayName || u.username}</td>
                      <td className="p-3.5">
                        {isAdmin ? (
                          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-extrabold bg-[#F59E0B]/20 text-[#F59E0B] border border-[#F59E0B]/40">
                            <Crown className="w-3 h-3" /> ADMIN
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold bg-[#0A2E25] text-emerald-300 border border-emerald-500/30">
                            <UserIcon className="w-3 h-3" /> USER
                          </span>
                        )}
                      </td>
                      <td className="p-3.5 font-mono">
                        <span className="inline-flex items-center gap-1 text-[#F59E0B] font-bold">
                          <Key className="w-3.5 h-3.5" /> {u.credentialsCount}
                        </span>
                      </td>
                      <td className="p-3.5 font-mono text-[11px] text-[#A7C2BC]">
                        {u.lastUsedAt
                          ? new Date(u.lastUsedAt).toLocaleString('vi-VN')
                          : new Date(u.createdAt).toLocaleDateString('vi-VN')}
                      </td>
                      <td className="p-3.5 text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            onClick={() => openEditModal(u)}
                            className="px-2.5 py-1.5 rounded-lg bg-[#09241E] hover:bg-[#144B3D] text-[#F59E0B] text-[11px] font-bold border border-[#1C5B4E] inline-flex items-center gap-1 transition-all"
                          >
                            <Edit2 className="w-3 h-3" /> Sửa
                          </button>
                          <button
                            onClick={() => setDeletingUser(u)}
                            className="px-2.5 py-1.5 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 text-rose-300 text-[11px] font-bold border border-rose-500/30 inline-flex items-center gap-1 transition-all"
                          >
                            <Trash2 className="w-3 h-3" /> Xóa
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Edit User Modal */}
      {editingUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <form
            onSubmit={handleSaveEdit}
            className="w-full max-w-md p-6 rounded-2xl bg-[#0E241E] border border-[#1C5246] shadow-2xl space-y-4"
          >
            <div className="flex items-center justify-between border-b border-[#18483D] pb-3">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-[#F59E0B]" />
                <h3 className="text-base font-bold text-white">
                  Sửa Tài Khoản @{editingUser.username}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setEditingUser(null)}
                className="text-[#94A3B8] hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-[#A7C2BC] font-semibold mb-1">
                  Tên hiển thị (Display Name):
                </label>
                <input
                  type="text"
                  value={editDisplayName}
                  onChange={(e) => setEditDisplayName(e.target.value)}
                  required
                  className="w-full bg-[#051410] border border-[#1A5043] rounded-xl px-3.5 py-2.5 text-[#F8FAFC] focus:outline-none focus:border-[#F59E0B]"
                />
              </div>

              <div>
                <label className="block text-[#A7C2BC] font-semibold mb-1">
                  Vai trò phân quyền (Role RBAC):
                </label>
                <select
                  value={editRole}
                  onChange={(e) => setEditRole(e.target.value as 'admin' | 'user')}
                  className="w-full bg-[#051410] border border-[#1A5043] rounded-xl px-3.5 py-2.5 text-[#F8FAFC] focus:outline-none focus:border-[#F59E0B]"
                >
                  <option value="admin">👑 ADMIN (Toàn quyền hệ thống)</option>
                  <option value="user">👤 USER (Chỉ quản lý tài khoản & log cá nhân)</option>
                </select>
              </div>
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setEditingUser(null)}
                className="px-4 py-2 rounded-xl bg-[#09221D] hover:bg-[#113B32] text-[#94A3B8] text-xs font-semibold border border-[#1A574A]"
              >
                Hủy
              </button>
              <button
                type="submit"
                disabled={actionLoading}
                className="px-4 py-2 rounded-xl bg-[#F59E0B] hover:bg-amber-400 text-[#0A1A17] text-xs font-extrabold flex items-center gap-1.5"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>{actionLoading ? 'Đang lưu...' : 'Lưu Thay Đổi'}</span>
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Delete Confirmation Modal (Admin verifying before deleting any account) */}
      {deletingUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-md p-6 rounded-2xl bg-[#0E241E] border border-rose-500/50 shadow-2xl space-y-4">
            <div className="flex items-center gap-3 text-rose-400">
              <div className="p-2.5 rounded-xl bg-rose-950/60 border border-rose-500/40">
                <AlertTriangle className="w-6 h-6" />
              </div>
              <h3 className="text-base font-bold text-white">
                Xác nhận xóa tài khoản @{deletingUser.username}?
              </h3>
            </div>

            <p className="text-xs text-[#CBD5E1] leading-relaxed">
              Bạn có chắc chắn muốn xóa tài khoản <strong className="text-white">@{deletingUser.username}</strong> ({deletingUser.role.toUpperCase()}) không?
              Tất cả <strong className="text-rose-300">{deletingUser.credentialsCount} khóa bảo mật (Passkey / USB)</strong> của tài khoản này sẽ bị thu hồi vĩnh viễn và không thể khôi phục.
            </p>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setDeletingUser(null)}
                className="px-4 py-2 rounded-xl bg-[#09221D] hover:bg-[#113B32] text-[#94A3B8] text-xs font-semibold border border-[#1A574A]"
              >
                Không, Hủy bỏ
              </button>
              <button
                type="button"
                disabled={actionLoading}
                onClick={handleConfirmDelete}
                className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-extrabold shadow"
              >
                {actionLoading ? 'Đang xóa...' : 'Có, Xác Nhận Xóa'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
