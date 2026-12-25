import type { Metadata } from "next";
import type { ReactNode } from "react";
import Providers from "@/components/Providers";
import SignatureWatermark from "@/components/Signature";
import "./globals.css";

export const metadata: Metadata = {
  title: "AegisTrace — Prompt Firewall & NHI Radar",
  description: "Inspect every packet, trace every identity: prompt firewall, non-human identity radar, tool policies and hash-chained audit for AI agents.",
  icons: { icon: "/favicon.svg" },
};
export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en-IN">
      <body><Providers>{children}</Providers><SignatureWatermark /></body>
    </html>
  );
}
