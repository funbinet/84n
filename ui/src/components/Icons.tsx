import React from 'react';
type P = { size?: number; className?: string };
const S = ({ size = 18, className, children }: P & { children: React.ReactNode }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">{children}</svg>
);
export const GearIcon = (p: P) => <S {...p}><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 .3 1.7 1.7 0 0 0-.82 1.46V21a2 2 0 0 1-4 0v-.09a1.7 1.7 0 0 0-.67-1.31 1.7 1.7 0 0 0-1-.3 1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-.3-1 1.7 1.7 0 0 0-1.46-.82H2.75a2 2 0 0 1 0-4h.09a1.7 1.7 0 0 0 1.31-.67 1.7 1.7 0 0 0 .3-1 1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-.3 1.7 1.7 0 0 0 .82-1.46V2.75a2 2 0 0 1 4 0v.09a1.7 1.7 0 0 0 .67 1.31 1.7 1.7 0 0 0 1 .3 1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.4 9a1.7 1.7 0 0 0 .3 1 1.7 1.7 0 0 0 1.46.82h.09a2 2 0 0 1 0 4h-.09a1.7 1.7 0 0 0-1.31.67 1.7 1.7 0 0 0-.3 1z"/></S>;
export const SearchIcon = (p: P) => <S {...p}><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></S>;
export const DashboardIcon = (p: P) => <S {...p}><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></S>;
export const ReportsIcon = (p: P) => <S {...p}><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M9 15h6M9 18h6"/></S>;
export const ProvidersIcon = (p: P) => <S {...p}><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.3 7 12 12l8.7-5M12 22V12"/></S>;
export const JobsIcon = (p: P) => <S {...p}><path d="M12 8v4l3 3"/><circle cx="12" cy="12" r="9"/></S>;
export const CollapseIcon = (p: P) => <S {...p}><path d="M15 18l-6-6 6-6"/></S>;
export const ExpandIcon = (p: P) => <S {...p}><path d="M9 18l6-6-6-6"/></S>;
export const PlayIcon = (p: P) => <S {...p}><polygon points="5,3 19,12 5,21"/></S>;
export const SaveIcon = (p: P) => <S {...p}><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><path d="M17 21v-8H7v8M7 3v5h8"/></S>;
export const DownloadIcon = (p: P) => <S {...p}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></S>;
export const ChevronDown = (p: P) => <S {...p}><path d="m6 9 6 6 6-6"/></S>;
export const ChevronRight = (p: P) => <S {...p}><path d="m9 18 6-6-6-6"/></S>;
export const XIcon = (p: P) => <S {...p}><path d="M18 6 6 18M6 6l12 12"/></S>;
export const EditIcon = (p: P) => <S {...p}><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.1 2.1 0 0 1 3 3L12 15l-4 1 1-4z"/></S>;
export const PhaseIcon = (p: P) => <S {...p}><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></S>;
export const ReconIcon = (p: P) => <S {...p}><circle cx="11" cy="11" r="6"/><path d="m20 20-3.2-3.2"/><path d="M11 8v6M8 11h6"/></S>;
export const SurfaceIcon = (p: P) => <S {...p}><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></S>;
export const VulnIcon = (p: P) => <S {...p}><path d="M12 2 3 7v6c0 5 3.8 7.7 9 9 5.2-1.3 9-4 9-9V7z"/><path d="M12 8v4M12 16h.01"/></S>;
export const ExploitIcon = (p: P) => <S {...p}><path d="M13 2 4.5 13H11l-1 9 9.5-11H13z"/></S>;
export const PayloadIcon = (p: P) => <S {...p}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5-5 5 5M12 5v12"/></S>;
export const EscalationIcon = (p: P) => <S {...p}><path d="M12 19V5M5 12l7-7 7 7"/></S>;
export const CredsIcon = (p: P) => <S {...p}><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V8a5 5 0 0 1 10 0v3"/></S>;
export const LateralIcon = (p: P) => <S {...p}><path d="M16 3h5v5M4 20l6-6M21 3l-7 7M8 21H3v-5"/></S>;
export const PersistenceIcon = (p: P) => <S {...p}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></S>;
export const WirelessIcon = (p: P) => <S {...p}><path d="M5 12.55a11 11 0 0 1 14.08 0M1.42 9a16 16 0 0 1 21.16 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01"/></S>;
export const CtfIcon = (p: P) => <S {...p}><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><path d="M4 22v-7"/></S>;
export const CapabilityIcon = (p: P) => <S {...p}><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><path d="M3 17h7"/></S>;
export const CapIconA = (p: P) => <S {...p}><path d="M4 4h16v16H4z"/><path d="M8 8h8v8H8z"/></S>;
export const CapIconB = (p: P) => <S {...p}><circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/></S>;
export const CapIconC = (p: P) => <S {...p}><path d="M12 2l9 4.5v11L12 22l-9-4.5v-11z"/></S>;
export const CapIconD = (p: P) => <S {...p}><path d="M3 12h18M12 3v18"/><circle cx="12" cy="12" r="7"/></S>;
export const CapIconE = (p: P) => <S {...p}><path d="M4 7h16M4 12h16M4 17h10"/></S>;
export const CapIconF = (p: P) => <S {...p}><path d="M12 3l7 3v5c0 5-3 7.5-7 10-4-2.5-7-5-7-10V6z"/></S>;
export const CapIconG = (p: P) => <S {...p}><path d="M21 21l-4.35-4.35M10.5 18a7.5 7.5 0 1 1 0-15 7.5 7.5 0 0 1 0 15z"/></S>;

export const EyeIcon = (p: P) => <S {...p}><path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12z"/><circle cx="12" cy="12" r="2.5"/></S>;
export const CopyIcon = (p: P) => <S {...p}><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></S>;
export const CapIconH = (p: P) => <S {...p}><path d="M3 5h18v14H3z"/><path d="M7 9h4v6H7z"/></S>;
export const DnsIcon = (p: P) => <S {...p}><rect x="2" y="4" width="20" height="6" rx="1"/><rect x="2" y="14" width="20" height="6" rx="1"/><path d="M6 7h.01M6 17h.01"/></S>;
export const WebIcon = (p: P) => <S {...p}><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/></S>;
export const BugIcon = (p: P) => <S {...p}><path d="M8 2l1.88 1.88M14.12 3.88 16 2M9 7.13v-1a3 3 0 1 1 6 0v1"/><path d="M12 20c-3.3 0-6-2.7-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3c0 3.3-2.7 6-6 6z"/><path d="M12 20v-9M6.53 9C4.6 8.8 3 7.1 3 5M6 13H2M6 17H3M20.97 5c0 2.1-1.6 3.8-3.53 4M22 13h-4M21 17h-3"/></S>;
export const CloudIcon = (p: P) => <S {...p}><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></S>;
export const KeyIcon = (p: P) => <S {...p}><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></S>;
export const MailIcon = (p: P) => <S {...p}><path d="M4 4h16v16H4z"/><path d="m22 6-10 7L2 6"/></S>;
export const TerminalIcon = (p: P) => <S {...p}><path d="M4 17l6-5-6-5M12 19h8"/></S>;
export const FolderIcon = (p: P) => <S {...p}><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></S>;
export const LockIcon = (p: P) => <S {...p}><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></S>;
export const WifiIcon = (p: P) => <S {...p}><path d="M5 12.55a11 11 0 0 1 14.08 0M1.42 9a16 16 0 0 1 21.16 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01"/></S>;
export const CodeIcon = (p: P) => <S {...p}><path d="M16 18l6-6-6-6M8 6l-6 6 6 6"/></S>;
export const DatabaseIcon = (p: P) => <S {...p}><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></S>;
export const FileIcon = (p: P) => <S {...p}><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></S>;
export const RadarIcon = (p: P) => <S {...p}><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/><path d="M12 2v4M12 18v4"/></S>;
export const LinkIcon = (p: P) => <S {...p}><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></S>;
export const ServerIcon = (p: P) => <S {...p}><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6 6h.01M6 18h.01"/></S>;

export const CAP_ICONS = [CapabilityIcon,CapIconA,CapIconB,CapIconC,CapIconD,CapIconE,CapIconF,CapIconG,CapIconH,DnsIcon,WebIcon,BugIcon,CloudIcon,KeyIcon,MailIcon,TerminalIcon,FolderIcon,LockIcon,WifiIcon,CodeIcon,DatabaseIcon,FileIcon,RadarIcon,LinkIcon,ServerIcon];

const CAP_POOL = [
  DnsIcon,WebIcon,BugIcon,CloudIcon,KeyIcon,MailIcon,TerminalIcon,FolderIcon,LockIcon,WifiIcon,CodeIcon,DatabaseIcon,FileIcon,RadarIcon,LinkIcon,ServerIcon,
  SearchIcon,GearIcon,ReportsIcon,JobsIcon,DownloadIcon,SaveIcon,PlayIcon,EditIcon,
  ReconIcon,SurfaceIcon,VulnIcon,ExploitIcon,PayloadIcon,EscalationIcon,CredsIcon,LateralIcon,PersistenceIcon,WirelessIcon,CtfIcon,
  CapIconA,CapIconB,CapIconC,CapIconD,CapIconE,CapIconF,CapIconG,CapIconH,CapabilityIcon
];
export function iconForCapability(id: string, label: string) {
  const s = `${id} ${label}`.toLowerCase();
  let bias = 0;
  if (s.includes('dns') || s.includes('domain')) bias = 0;
  else if (s.includes('web') || s.includes('http') || s.includes('crawl') || s.includes('url')) bias = 1;
  else if (s.includes('vuln') || s.includes('xss') || s.includes('sqli') || s.includes('inject')) bias = 2;
  else if (s.includes('cloud') || s.includes('aws') || s.includes('azure') || s.includes('gcp')) bias = 3;
  else if (s.includes('cred') || s.includes('password') || s.includes('hash') || s.includes('token')) bias = 4;
  else if (s.includes('mail') || s.includes('smtp') || s.includes('email')) bias = 5;
  else if (s.includes('shell') || s.includes('command') || s.includes('rce') || s.includes('exec')) bias = 6;
  else if (s.includes('file') || s.includes('dir') || s.includes('path')) bias = 7;
  else if (s.includes('tls') || s.includes('ssl') || s.includes('cert') || s.includes('crypto')) bias = 8;
  else if (s.includes('wifi') || s.includes('wireless') || s.includes('bluetooth') || s.includes('rf')) bias = 9;
  else if (s.includes('code') || s.includes('script') || s.includes('source')) bias = 10;
  else if (s.includes('db') || s.includes('sql') || s.includes('database')) bias = 11;
  else if (s.includes('port') || s.includes('scan') || s.includes('network') || s.includes('host')) bias = 13;
  else if (s.includes('api') || s.includes('endpoint') || s.includes('link')) bias = 14;
  else if (s.includes('server') || s.includes('service') || s.includes('container') || s.includes('kube')) bias = 15;
  else { let h=0; for (let i=0;i<id.length;i++) h=(h*31+id.charCodeAt(i))>>>0; return CAP_POOL[h % CAP_POOL.length]; }
  // for keyword matches, still vary by id to avoid identical icons
  let h=0; for (let i=0;i<id.length;i++) h=(h*31+id.charCodeAt(i))>>>0;
  const offset = h % 5;
  return CAP_POOL[(bias + offset) % CAP_POOL.length];
}

export const RefreshIcon = (p: P) => <S {...p}><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></S>;
export const ResumeIcon = (p: P) => <S {...p}><polygon points="5 3 19 12 5 21 5 3"/></S>;
export const StopIcon = (p: P) => <S {...p}><rect x="6" y="6" width="12" height="12" rx="1"/></S>;

export const CopySmallIcon = (p: P) => <S {...p}><rect x="9" y="9" width="13" height="13" rx="1.5"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></S>;
