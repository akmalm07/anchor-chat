import type { Metadata } from "next";
import "@fontsource-variable/manrope/wght.css";
import "./styles.css";

export const metadata: Metadata = {
  title: "Anchor Chat",
  description: "End-to-end encrypted messaging with passkeys.",
  icons: { icon: "/anchor.svg" },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
