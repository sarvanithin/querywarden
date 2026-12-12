import type { Metadata, Viewport } from 'next';
import { Fragment_Mono, Instrument_Sans } from 'next/font/google';
import './globals.css';

const sans = Instrument_Sans({ subsets: ['latin'], variable: '--font-sans', display: 'swap' });
const mono = Fragment_Mono({ subsets: ['latin'], weight: '400', variable: '--font-mono', display: 'swap' });

export const metadata: Metadata = {
  title: 'querywarden: a SQL firewall for AI agents',
  description:
    'Policy-as-code SQL firewall between AI agents and a database. Parses every query, enforces tenant row filters, column masks and allowlists by rewriting, and proves it by execution.',
};

export const viewport: Viewport = { width: 'device-width', initialScale: 1, themeColor: '#f6f7f9' };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`}>
      <body>{children}</body>
    </html>
  );
}
