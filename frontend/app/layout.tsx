import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "BlockDawg Observatory — DeFi Threat & Forensic Intelligence",
  description:
    "Live security intelligence observatory, temporal incident graph, evidence-grounded investigator, drop-in analyzer, and honest replay benchmarks.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased bg-[#06090f] text-[#e6edf7] selection:bg-sky-500/30 selection:text-sky-100">
        {children}
      </body>
    </html>
  );
}
