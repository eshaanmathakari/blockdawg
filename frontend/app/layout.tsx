import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "BlockDawg",
  description: "Review historical transaction evidence and accounting limits locally.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="antialiased">
        {children}
      </body>
    </html>
  );
}
