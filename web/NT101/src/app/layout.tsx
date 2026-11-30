import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "NT101 - FIDO2 & WebAuthn Security Lab",
  description: "Hệ thống xác thực bảo mật không mật khẩu FIDO2 & Passkey",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="vi" suppressHydrationWarning className="h-full antialiased">
      <body suppressHydrationWarning className="min-h-full flex flex-col font-sans">
        {children}
      </body>
    </html>
  );
}
