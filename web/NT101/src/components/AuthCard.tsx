'use client';

import React, { useState } from 'react';
import {
  Fingerprint,
  Key,
  ArrowRight,
  AlertCircle,
  CheckCircle2,
  Lock,
  Laptop,
  Smartphone,
  Usb,
  HardDrive,
} from 'lucide-react';
import { startRegistration, startAuthentication } from '@simplewebauthn/browser';
import { registerUsbKeyfile, loginWithUsbKeyfile } from '@/lib/usb-keyfile-client';

interface AuthCardProps {
  onAuthSuccess: (user: any, auditLog: any) => void;
  onInspectRequested: () => void;
}

type RegisterMethod = 'usb-drive' | 'usb' | 'platform' | 'hybrid';
type AuthMethod = 'all' | 'usb-drive' | 'usb' | 'platform' | 'hybrid';

export default function AuthCard({ onAuthSuccess, onInspectRequested }: AuthCardProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [registerMethod, setRegisterMethod] = useState<RegisterMethod>('usb-drive');
  const [loginMethod, setLoginMethod] = useState<AuthMethod>('usb-drive');
  const [loading, setLoading] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successInfo, setSuccessInfo] = useState<any>(null);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim()) {
      setErrorMessage('Vui lòng nhập tên tài khoản (Username)');
      return;
    }

    setLoading(true);
    setErrorMessage(null);
    setSuccessInfo(null);

    try {
      // Branch 1: USB Flash Drive Keyfile (e.g. USB Drive D:)
      if (registerMethod === 'usb-drive') {
        setStatusMessage('💾 Đang tạo cặp khóa ECDSA P-256... Hãy chọn ổ USB (D:) để lưu file khóa (.nt101key).');
        const verifData = await registerUsbKeyfile({
          username: username.trim(),
          displayName: displayName.trim() || username.trim(),
          deviceName: 'Ổ đĩa USB Keyfile (.nt101key)',
        });

        setStatusMessage(null);
        setSuccessInfo({
          type: 'Đăng ký & Lưu Khóa USB Thành Công!',
          message:
            'File khóa bí mật (.nt101key) đã được lưu vào ổ USB của bạn. Server chỉ lưu Khóa Công Khai (Public Key). Hãy giữ an toàn USB này để đăng nhập!',
          log: verifData.auditLog,
        });
        onAuthSuccess(verifData.user, verifData.auditLog);
        return;
      }

      // Branch 2: Standard WebAuthn (FIDO2 USB Hardware Key, Windows Hello, Smartphone)
      setStatusMessage('Đang yêu cầu Server phát sinh Challenge ngẫu nhiên...');

      const optRes = await fetch('/api/auth/register-options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim(),
          displayName: displayName.trim() || username.trim(),
          deviceType: registerMethod,
          authenticatorAttachment: registerMethod === 'platform' ? 'platform' : 'cross-platform',
        }),
      });

      const optData = await optRes.json();
      if (!optRes.ok) {
        throw new Error(optData.error || 'Không thể tạo tùy chọn đăng ký FIDO2');
      }

      if (registerMethod === 'usb') {
        setStatusMessage('🔑 Vui lòng cắm khóa FIDO2 USB (hoặc bật WebAuthn Virtual USB) và chạm tay vào nút cảm ứng...');
      } else if (registerMethod === 'platform') {
        setStatusMessage('💻 Vui lòng xác thực Windows Hello (Nhập mã PIN hoặc chạm vân tay trên máy)...');
      } else {
        setStatusMessage('📱 Cửa sổ mở ra: Hãy quét mã QR bằng camera điện thoại để xác thực...');
      }

      let attResp;
      try {
        attResp = await startRegistration({ optionsJSON: optData.options });
      } catch (clientErr: any) {
        if (clientErr.name === 'NotAllowedError') {
          if (registerMethod === 'usb') {
            throw new Error(
              'Thao tác bị hủy hoặc chưa cắm khóa FIDO2 USB chuyên dụng. Nếu bạn dùng USB lưu trữ thường (ổ D:), hãy chọn mục "Ổ Đĩa USB (D:)".'
            );
          } else if (registerMethod === 'platform') {
            throw new Error(
              'Thao tác bị hủy hoặc thiết bị chưa được kích hoạt. Hãy đảm bảo đã cài Windows Hello PIN trong Settings.'
            );
          } else {
            throw new Error('Thao tác quét mã QR bị hủy hoặc hết thời gian chờ.');
          }
        }
        throw new Error(clientErr.message || 'Lỗi khi giao tiếp với thiết bị bảo mật.');
      }

      setStatusMessage('Đang gửi Khóa công khai về máy chủ để lưu trữ và xác minh...');

      const defaultName =
        registerMethod === 'usb'
          ? 'Khóa bảo mật USB (FIDO2 Hardware Key)'
          : registerMethod === 'platform'
          ? 'Windows Hello (Sinh trắc / TPM)'
          : 'Điện thoại thông minh (Passkey)';

      const verifRes = await fetch('/api/auth/register-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim(),
          response: attResp,
          deviceType: registerMethod,
          deviceName: defaultName,
        }),
      });

      const verifData = await verifRes.json();
      if (!verifRes.ok) {
        throw new Error(verifData.error || 'Xác minh khóa công khai thất bại');
      }

      setStatusMessage(null);
      setSuccessInfo({
        type: 'Đăng ký thành công!',
        message: `Đã khởi tạo cặp khóa mật mã bất đối xứng (ES256). Khóa bí mật được lưu và bảo vệ tuyệt đối trong phần cứng thiết bị.`,
        log: verifData.auditLog,
      });

      onAuthSuccess(verifData.user, verifData.auditLog);
    } catch (err: any) {
      console.error(err);
      setStatusMessage(null);
      setErrorMessage(err.message || 'Quá trình đăng ký gặp sự cố');
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setLoading(true);
    setErrorMessage(null);
    setSuccessInfo(null);

    try {
      // Branch 1: USB Flash Drive Keyfile
      if (loginMethod === 'usb-drive') {
        setStatusMessage('💾 Đang yêu cầu Challenge... Hãy chọn file khóa (.nt101key) trong ổ USB (D:) của bạn.');
        const verifData = await loginWithUsbKeyfile({
          username: username.trim() || undefined,
        });

        setStatusMessage(null);
        setSuccessInfo({
          type: 'Mở tài khoản bằng Ổ USB Thành Công!',
          message: `Đã đọc Private Key từ ổ USB, ký số ECDSA P-256 lên Challenge và xác minh thành công tại Server!`,
          log: verifData.auditLog,
        });
        onAuthSuccess(verifData.user, verifData.auditLog);
        return;
      }

      // Branch 2: Standard WebAuthn Login
      setStatusMessage('Đang gửi yêu cầu đăng nhập đến Server...');

      const optRes = await fetch('/api/auth/login-options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim() || undefined,
          deviceType: loginMethod,
        }),
      });

      const optData = await optRes.json();
      if (!optRes.ok) {
        throw new Error(optData.error || 'Không thể tạo phiên đăng nhập');
      }

      if (loginMethod === 'usb') {
        setStatusMessage('🔑 Vui lòng cắm khóa FIDO2 USB và chạm vào điểm cảm ứng khi đèn nhấp nháy...');
      } else if (loginMethod === 'platform') {
        setStatusMessage('💻 Vui lòng xác thực Windows Hello (Mã PIN hoặc vân tay trên máy)...');
      } else if (loginMethod === 'hybrid') {
        setStatusMessage('📱 Vui lòng dùng Camera điện thoại quét mã QR để xác thực...');
      } else {
        setStatusMessage('Chờ xác thực mã PIN / vân tay / USB hoặc quét mã QR...');
      }

      let asseResp;
      try {
        asseResp = await startAuthentication({ optionsJSON: optData.options });
      } catch (clientErr: any) {
        if (clientErr.name === 'NotAllowedError') {
          if (loginMethod === 'usb') {
            throw new Error(
              'Thao tác bị hủy hoặc không tìm thấy khóa FIDO2 USB phần cứng. Nếu bạn dùng USB thường (ổ D:), hãy chuyển sang mục "Ổ USB (D:)".'
            );
          }
          throw new Error('Thao tác bị hủy bởi người dùng hoặc xác thực không khớp.');
        }
        throw new Error(clientErr.message || 'Lỗi khi giao tiếp với thiết bị.');
      }

      setStatusMessage('Server đang kiểm tra Chữ ký số bằng Khóa công khai...');

      const verifRes = await fetch('/api/auth/login-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim() || undefined,
          response: asseResp,
        }),
      });

      const verifData = await verifRes.json();
      if (!verifRes.ok) {
        throw new Error(verifData.error || 'Chữ ký mật mã không hợp lệ');
      }

      setStatusMessage(null);
      setSuccessInfo({
        type: 'Đăng nhập thành công!',
        message: `Xác thực thành công không cần mật khẩu! Chữ ký số đã được máy chủ xác minh an toàn.`,
        log: verifData.auditLog,
      });

      onAuthSuccess(verifData.user, verifData.auditLog);
    } catch (err: any) {
      console.error(err);
      setStatusMessage(null);
      setErrorMessage(err.message || 'Quá trình đăng nhập gặp lỗi');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="w-full max-w-lg mx-auto">
      {/* Container in Forest Pine / Deep Emerald with Navy border */}
      <div className="rounded-2xl border border-[#1C5246] bg-[#0E352D] p-6 sm:p-8 shadow-2xl shadow-black/50">
        {/* Header Tabs Switcher */}
        <div className="flex items-center justify-between border-b border-[#18483D] pb-5 mb-6">
          <div>
            <h2 className="text-xl font-bold text-[#F8FAFC]">
              {mode === 'login' ? 'Đăng Nhập FIDO2 / Passkey' : 'Đăng Ký Khóa Bảo Mật'}
            </h2>
            <p className="text-xs text-[#A7C2BC] mt-0.5">
              Xác thực không mật khẩu bằng USB, Windows Hello hoặc Điện thoại
            </p>
          </div>

          <div className="flex bg-[#0A2621] p-1 rounded-xl border border-[#16443A]">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setErrorMessage(null);
                setStatusMessage(null);
              }}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                mode === 'login'
                  ? 'bg-[#F59E0B] text-[#0A1A17] font-extrabold shadow-sm'
                  : 'text-[#A7C2BC] hover:text-[#F8FAFC]'
              }`}
            >
              Đăng nhập
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setErrorMessage(null);
                setStatusMessage(null);
              }}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                mode === 'register'
                  ? 'bg-[#F59E0B] text-[#0A1A17] font-extrabold shadow-sm'
                  : 'text-[#A7C2BC] hover:text-[#F8FAFC]'
              }`}
            >
              Đăng ký
            </button>
          </div>
        </div>

        {/* Main Form */}
        <form onSubmit={mode === 'login' ? handleLogin : handleRegister} className="space-y-4">
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label className="block text-xs font-semibold text-[#E2E8F0]">
                Tên tài khoản (Username)
              </label>
              {mode === 'login' && (loginMethod === 'usb' || loginMethod === 'usb-drive') && (
                <span className="text-[10px] text-[#F59E0B] font-mono">
                  (Có thể để trống để tự nhận diện)
                </span>
              )}
            </div>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={
                mode === 'login' && (loginMethod === 'usb' || loginMethod === 'usb-drive')
                  ? 'Nhập username (hoặc để trống tự đọc từ khóa USB)'
                  : 'Nhập username của bạn'
              }
              className="w-full px-4 py-3 rounded-xl bg-[#121C24] border border-[#1E4E42] text-[#F8FAFC] text-sm placeholder:text-[#64748B] focus:outline-none focus:ring-2 focus:ring-[#F59E0B] focus:border-[#F59E0B] transition-all"
            />
          </div>

          {mode === 'register' && (
            <div>
              <label className="block text-xs font-semibold text-[#E2E8F0] mb-1.5">
                Họ tên hiển thị
              </label>
              <input
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Nhập họ và tên hiển thị"
                className="w-full px-4 py-3 rounded-xl bg-[#121C24] border border-[#1E4E42] text-[#F8FAFC] text-sm placeholder:text-[#64748B] focus:outline-none focus:ring-2 focus:ring-[#F59E0B] focus:border-[#F59E0B] transition-all"
              />
            </div>
          )}

          {/* REGISTER METHOD SELECTOR (2x2 Grid) */}
          {mode === 'register' && (
            <div>
              <label className="block text-xs font-semibold text-[#E2E8F0] mb-1.5">
                Chọn loại thiết bị lưu trữ khóa bảo mật:
              </label>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setRegisterMethod('usb-drive')}
                  className={`p-3 rounded-xl border text-left flex items-center gap-2.5 transition-all ${
                    registerMethod === 'usb-drive'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <HardDrive className={`w-5 h-5 shrink-0 ${registerMethod === 'usb-drive' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <div>
                    <div className="text-xs font-bold">Ổ Đĩa USB (D:)</div>
                    <div className="text-[10px] text-[#A7C2BC]">Lưu file .nt101key</div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setRegisterMethod('usb')}
                  className={`p-3 rounded-xl border text-left flex items-center gap-2.5 transition-all ${
                    registerMethod === 'usb'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <Usb className={`w-5 h-5 shrink-0 ${registerMethod === 'usb' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <div>
                    <div className="text-xs font-bold">Khóa FIDO2 USB</div>
                    <div className="text-[10px] text-[#A7C2BC]">YubiKey / CTAP2</div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setRegisterMethod('platform')}
                  className={`p-3 rounded-xl border text-left flex items-center gap-2.5 transition-all ${
                    registerMethod === 'platform'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <Laptop className={`w-5 h-5 shrink-0 ${registerMethod === 'platform' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <div>
                    <div className="text-xs font-bold">Windows Hello</div>
                    <div className="text-[10px] text-[#A7C2BC]">PIN / Vân tay PC</div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setRegisterMethod('hybrid')}
                  className={`p-3 rounded-xl border text-left flex items-center gap-2.5 transition-all ${
                    registerMethod === 'hybrid'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <Smartphone className={`w-5 h-5 shrink-0 ${registerMethod === 'hybrid' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <div>
                    <div className="text-xs font-bold">Điện Thoại</div>
                    <div className="text-[10px] text-[#A7C2BC]">Quét mã QR</div>
                  </div>
                </button>
              </div>
            </div>
          )}

          {/* LOGIN METHOD SELECTOR */}
          {mode === 'login' && (
            <div>
              <label className="block text-xs font-semibold text-[#E2E8F0] mb-1.5">
                Phương thức xác thực đăng nhập:
              </label>
              <div className="grid grid-cols-5 gap-1.5">
                <button
                  type="button"
                  onClick={() => setLoginMethod('usb-drive')}
                  className={`p-2 rounded-xl border flex flex-col items-center justify-center gap-1 transition-all ${
                    loginMethod === 'usb-drive'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <HardDrive className={`w-4 h-4 ${loginMethod === 'usb-drive' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <span className="text-[10px] font-bold text-center leading-tight">Ổ USB</span>
                </button>

                <button
                  type="button"
                  onClick={() => setLoginMethod('usb')}
                  className={`p-2 rounded-xl border flex flex-col items-center justify-center gap-1 transition-all ${
                    loginMethod === 'usb'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <Usb className={`w-4 h-4 ${loginMethod === 'usb' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <span className="text-[10px] font-bold text-center leading-tight">FIDO2 USB</span>
                </button>

                <button
                  type="button"
                  onClick={() => setLoginMethod('platform')}
                  className={`p-2 rounded-xl border flex flex-col items-center justify-center gap-1 transition-all ${
                    loginMethod === 'platform'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <Laptop className={`w-4 h-4 ${loginMethod === 'platform' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <span className="text-[10px] font-bold text-center leading-tight">Hello PIN</span>
                </button>

                <button
                  type="button"
                  onClick={() => setLoginMethod('hybrid')}
                  className={`p-2 rounded-xl border flex flex-col items-center justify-center gap-1 transition-all ${
                    loginMethod === 'hybrid'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <Smartphone className={`w-4 h-4 ${loginMethod === 'hybrid' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <span className="text-[10px] font-bold text-center leading-tight">Quét QR</span>
                </button>

                <button
                  type="button"
                  onClick={() => setLoginMethod('all')}
                  className={`p-2 rounded-xl border flex flex-col items-center justify-center gap-1 transition-all ${
                    loginMethod === 'all'
                      ? 'border-[#F59E0B] bg-[#114237] text-[#F8FAFC] ring-1 ring-[#F59E0B]/50'
                      : 'border-[#18483D] bg-[#0A2621] text-[#94A3B8] hover:border-[#225C50]'
                  }`}
                >
                  <Fingerprint className={`w-4 h-4 ${loginMethod === 'all' ? 'text-[#F59E0B]' : 'text-[#64748B]'}`} />
                  <span className="text-[10px] font-bold text-center leading-tight">Tự Động</span>
                </button>
              </div>
            </div>
          )}

          {/* Quick helpful guidance banners */}
          {mode === 'login' && loginMethod === 'usb-drive' && (
            <div className="p-3.5 rounded-xl bg-[#09221D] border border-[#1A574A] text-xs text-[#CBD5E1] space-y-1.5">
              <div className="font-bold text-amber-400 flex items-center gap-1.5">
                <HardDrive className="w-4 h-4 text-[#F59E0B]" />
                Hướng dẫn mở tài khoản bằng Ổ đĩa USB (D:):
              </div>
              <div className="text-[11px] text-[#A7C2BC] leading-relaxed space-y-1">
                <div>1. Cắm ổ <strong>USB Drive (D:)</strong> chứa file <code>.nt101key</code> vào máy tính.</div>
                <div>2. Nhấn nút bên dưới và chọn file khóa trong ổ USB của bạn.</div>
                <div>3. Trình duyệt dùng Private Key trên USB ký số <strong>ECDSA P-256</strong> gửi về Server để mở khóa tài khoản (rút USB ra sẽ không thể đăng nhập).</div>
              </div>
            </div>
          )}

          {mode === 'register' && registerMethod === 'usb-drive' && (
            <div className="p-3.5 rounded-xl bg-[#09221D] border border-[#1A574A] text-xs text-[#CBD5E1] space-y-1.5">
              <div className="font-bold text-amber-400 flex items-center gap-1.5">
                <HardDrive className="w-4 h-4 text-[#F59E0B]" />
                Hướng dẫn tạo khóa trên Ổ đĩa USB thường (D:):
              </div>
              <div className="text-[11px] text-[#A7C2BC] leading-relaxed space-y-1">
                <div>1. Cắm ổ <strong>USB Drive (D:)</strong> vào máy tính.</div>
                <div>2. Nhấn nút <strong>"Tạo Khóa & Lưu Vào Ổ USB"</strong>.</div>
                <div>3. Khi hộp thoại Save hiện ra, chọn lưu file <code>.nt101key</code> thẳng vào ổ <strong>USB Drive (D:)</strong>.</div>
              </div>
            </div>
          )}

          {mode === 'login' && loginMethod === 'usb' && (
            <div className="p-3.5 rounded-xl bg-[#09221D] border border-[#1A574A] text-xs text-[#CBD5E1] space-y-1.5">
              <div className="font-bold text-amber-400 flex items-center gap-1.5">
                <Usb className="w-4 h-4 text-[#F59E0B]" />
                Hướng dẫn đăng nhập bằng Khóa phần cứng FIDO2 USB:
              </div>
              <div className="text-[11px] text-[#A7C2BC] leading-relaxed space-y-1">
                <div>1. Cắm khóa FIDO2 USB (YubiKey, Titan Key...) hoặc bật <strong>DevTools WebAuthn USB ảo</strong>.</div>
                <div>2. Nhấn nút bên dưới và chạm tay vào điểm cảm ứng trên khóa để ký số.</div>
              </div>
            </div>
          )}

          {mode === 'register' && registerMethod === 'usb' && (
            <div className="p-3.5 rounded-xl bg-[#09221D] border border-[#1A574A] text-xs text-[#CBD5E1] space-y-1.5">
              <div className="font-bold text-amber-400 flex items-center gap-1.5">
                <Usb className="w-4 h-4 text-[#F59E0B]" />
                Hướng dẫn đăng ký Khóa FIDO2 USB chuẩn CTAP2:
              </div>
              <div className="text-[11px] text-[#A7C2BC] leading-relaxed space-y-1">
                <div>1. Cắm khóa bảo mật FIDO2 USB (YubiKey) hoặc bật giả lập <code>ctap2 + usb</code> trong Chrome DevTools.</div>
                <div>2. Nhấn nút bên dưới và chạm nút cảm ứng trên khóa USB.</div>
              </div>
            </div>
          )}

          {mode === 'register' && registerMethod === 'platform' && (
            <div className="p-3.5 rounded-xl bg-[#09221D] border border-[#164D40] text-xs text-[#CBD5E1] space-y-1">
              <div className="font-bold text-[#F8FAFC] flex items-center gap-1.5">
                <Laptop className="w-4 h-4 text-[#F59E0B]" />
                Xác thực bằng Windows Hello:
              </div>
              <div className="text-[11px] text-[#94A3B8] leading-relaxed pl-5 list-disc space-y-0.5">
                <div>Windows sẽ mở cửa sổ yêu cầu nhập <strong>Mã PIN máy tính</strong> (hoặc vân tay).</div>
                <div>Sau khi xác nhận, chip TPM sẽ tạo cặp khóa bảo mật FIDO2 an toàn.</div>
              </div>
            </div>
          )}

          {mode === 'register' && registerMethod === 'hybrid' && (
            <div className="p-3.5 rounded-xl bg-[#09221D] border border-[#164D40] text-xs text-[#CBD5E1] space-y-1">
              <div className="font-bold text-[#F8FAFC] flex items-center gap-1.5">
                <Smartphone className="w-4 h-4 text-[#F59E0B]" />
                Xác thực qua điện thoại:
              </div>
              <div className="text-[11px] text-[#94A3B8] leading-relaxed pl-5 list-disc space-y-0.5">
                <div>1. Nhấn nút bên dưới → Chọn <strong>"Use a phone or tablet"</strong>.</div>
                <div>2. Mở Camera điện thoại quét mã QR và chạm <strong>FaceID / Vân tay</strong>.</div>
              </div>
            </div>
          )}

          {/* Status Feedback */}
          {statusMessage && (
            <div className="p-3 rounded-xl bg-[#09221D] border border-[#1A574A] text-xs text-[#E2E8F0] flex items-start gap-2.5">
              <Fingerprint className="w-4 h-4 text-[#F59E0B] shrink-0 mt-0.5 animate-pulse" />
              <div className="leading-relaxed">{statusMessage}</div>
            </div>
          )}

          {/* Error Message */}
          {errorMessage && (
            <div className="p-4 rounded-xl bg-[#2D1619] border border-[#5C2329] text-xs text-[#FCA5A5] space-y-1.5">
              <div className="flex items-start gap-2 font-semibold">
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div className="leading-relaxed">{errorMessage}</div>
              </div>
            </div>
          )}

          {/* Success Message Banner */}
          {successInfo && (
            <div className="p-4 rounded-xl bg-[#0B2A22] border border-[#165545] text-xs text-[#A7F3D0] space-y-2">
              <div className="flex items-center gap-2 font-bold text-[#D1FAE5]">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                {successInfo.type}
              </div>
              <div className="leading-relaxed text-[#6EE7B7]">{successInfo.message}</div>
              <button
                type="button"
                onClick={onInspectRequested}
                className="mt-2 w-full py-2 px-3 rounded-lg bg-[#114237] hover:bg-[#165545] border border-[#1E6956] text-[#F8FAFC] text-xs font-bold flex items-center justify-center gap-1.5 transition-all"
              >
                <Key className="w-3.5 h-3.5 text-[#F59E0B]" /> Xem chi tiết Khóa & Chữ Ký trong FIDO2 Inspector
              </button>
            </div>
          )}

          {/* High-contrast Golden Yellow Submit Button */}
          <button
            type="submit"
            disabled={loading}
            className={`w-full py-3.5 px-4 rounded-xl font-extrabold text-sm flex items-center justify-center gap-2.5 transition-all shadow-lg ${
              loading
                ? 'bg-[#18483D] text-[#64748B] cursor-not-allowed'
                : 'bg-gradient-to-r from-[#F59E0B] to-[#FBBF24] hover:from-[#FBBF24] hover:to-[#D97706] text-[#091815] shadow-amber-500/25 active:scale-[0.99]'
            }`}
          >
            {loading ? (
              <>
                <div className="w-4 h-4 border-2 border-[#091815]/30 border-t-[#091815] rounded-full animate-spin" />
                <span>Đang xử lý xác thực...</span>
              </>
            ) : mode === 'login' ? (
              <>
                {loginMethod === 'usb-drive' ? (
                  <HardDrive className="w-5 h-5 text-[#091815]" />
                ) : loginMethod === 'usb' ? (
                  <Usb className="w-5 h-5 text-[#091815]" />
                ) : loginMethod === 'platform' ? (
                  <Laptop className="w-5 h-5 text-[#091815]" />
                ) : loginMethod === 'hybrid' ? (
                  <Smartphone className="w-5 h-5 text-[#091815]" />
                ) : (
                  <Fingerprint className="w-5 h-5 text-[#091815]" />
                )}
                <span>
                  {loginMethod === 'usb-drive'
                    ? 'Chọn File Khóa Trên USB Để Đăng Nhập'
                    : loginMethod === 'usb'
                    ? 'Đăng Nhập Bằng Khóa FIDO2 USB'
                    : loginMethod === 'platform'
                    ? 'Đăng Nhập Bằng Windows Hello'
                    : loginMethod === 'hybrid'
                    ? 'Đăng Nhập Bằng Quét QR'
                    : 'Xác Thực Đăng Nhập Passkey'}
                </span>
                <ArrowRight className="w-4 h-4" />
              </>
            ) : (
              <>
                {registerMethod === 'usb-drive' ? (
                  <HardDrive className="w-5 h-5 text-[#091815]" />
                ) : registerMethod === 'usb' ? (
                  <Usb className="w-5 h-5 text-[#091815]" />
                ) : registerMethod === 'platform' ? (
                  <Laptop className="w-5 h-5 text-[#091815]" />
                ) : (
                  <Smartphone className="w-5 h-5 text-[#091815]" />
                )}
                <span>
                  {registerMethod === 'usb-drive'
                    ? 'Tạo Khóa & Lưu Vào Ổ USB (.nt101key)'
                    : registerMethod === 'usb'
                    ? 'Tạo Khóa & Đăng Ký FIDO2 USB'
                    : registerMethod === 'platform'
                    ? 'Tạo Khóa & Đăng Ký Windows Hello'
                    : 'Tạo Khóa & Đăng Ký Điện Thoại'}
                </span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </form>

        {/* Footer info */}
        <div className="mt-5 pt-4 border-t border-[#18483D] text-[11px] text-[#A7C2BC] flex items-center justify-between">
          <span className="flex items-center gap-1">
            <Lock className="w-3 h-3 text-[#F59E0B]" /> Bảo vệ bởi ECDSA P-256 / FIDO2
          </span>
          <span className="text-emerald-400 font-semibold">Chống Phishing 100%</span>
        </div>
      </div>
    </div>
  );
}
