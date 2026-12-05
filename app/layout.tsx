import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PauseFirst — A moment of clarity",
  description: "Check suspicious messages, understand pressure tactics, and decide your next safe step.",
  icons: { icon: "/favicon.svg" },
  manifest: "/manifest.webmanifest"
};

const themeScript = `(function(){try{var t=localStorage.getItem("pausefirst-theme");var d=t==="dark"||(!t&&window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches);if(d)document.documentElement.classList.add("dark");}catch(e){}})();`;

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <meta name="theme-color" content="#14664f" />
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
