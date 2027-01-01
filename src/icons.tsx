import type { CSSProperties } from "react";

export type IconName =
  | "compass"
  | "search"
  | "flask"
  | "settings"
  | "lock"
  | "unlock"
  | "shield"
  | "clipboard"
  | "target"
  | "stop"
  | "monitor"
  | "alertTriangle"
  | "alertOctagon"
  | "lifebuoy"
  | "check"
  | "refresh"
  | "arrowLeft"
  | "arrowRight"
  | "undo"
  | "clock"
  | "externalLink"
  | "github"
  | "download";

interface IconProps {
  name: IconName;
  size?: number;
  className?: string;
  style?: CSSProperties;
}

export function Icon({ name, size = 14, className = "", style }: IconProps) {
  const cls = className ? `glyph ${className}` : "glyph";
  return (
    <svg
      className={cls}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={style}
    >
      {renderPaths(name)}
    </svg>
  );
}

function renderPaths(name: IconName) {
  switch (name) {
    case "compass":
      return (
        <>
          <circle cx="12" cy="12" r="9.5" />
          <polygon points="15.8 8.2 13.7 13.7 8.2 15.8 10.3 10.3 15.8 8.2" />
        </>
      );
    case "search":
      return (
        <>
          <circle cx="11" cy="11" r="7.5" />
          <line x1="20.5" y1="20.5" x2="16.4" y2="16.4" />
        </>
      );
    case "flask":
      return (
        <>
          <path d="M9 3h6" />
          <path d="M10 3v5.6L5.1 17.5A2.2 2.2 0 0 0 7 20.8h10a2.2 2.2 0 0 0 1.9-3.3L14 8.6V3" />
          <path d="M7.6 14.5h8.8" />
        </>
      );
    case "settings":
      return (
        <>
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3h.1a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8v.1a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z" />
        </>
      );
    case "lock":
      return (
        <>
          <rect x="4.5" y="10.5" width="15" height="10" rx="2.5" />
          <path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" />
        </>
      );
    case "unlock":
      return (
        <>
          <rect x="4.5" y="10.5" width="15" height="10" rx="2.5" />
          <path d="M8 10.5V7.5a4 4 0 0 1 7.6-1.7" />
        </>
      );
    case "shield":
      return <path d="M12 3 5 6v5.5c0 4.6 3 8.4 7 9.5 4-1.1 7-4.9 7-9.5V6l-7-3Z" />;
    case "clipboard":
      return (
        <>
          <rect x="5" y="4.5" width="14" height="16.5" rx="2.2" />
          <path d="M9 4.5V3.5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v1" />
          <line x1="9" y1="10.5" x2="15" y2="10.5" />
          <line x1="9" y1="14.5" x2="13.5" y2="14.5" />
        </>
      );
    case "target":
      return (
        <>
          <circle cx="12" cy="12" r="9" />
          <circle cx="12" cy="12" r="5" />
          <circle cx="12" cy="12" r="1.5" fill="currentColor" stroke="none" />
        </>
      );
    case "stop":
      return <rect x="5" y="5" width="14" height="14" rx="2" fill="currentColor" stroke="none" />;
    case "monitor":
      return (
        <>
          <rect x="3" y="4" width="18" height="12.5" rx="2" />
          <line x1="8.5" y1="20" x2="15.5" y2="20" />
          <line x1="12" y1="16.5" x2="12" y2="20" />
        </>
      );
    case "alertTriangle":
      return (
        <>
          <path d="M10.3 4.3 2.8 17.5A1.9 1.9 0 0 0 4.5 20.3h15a1.9 1.9 0 0 0 1.7-2.8L13.7 4.3a1.9 1.9 0 0 0-3.4 0Z" />
          <line x1="12" y1="9.5" x2="12" y2="13.5" />
          <circle cx="12" cy="16.8" r="0.9" fill="currentColor" stroke="none" />
        </>
      );
    case "alertOctagon":
      return (
        <>
          <polygon points="7.8 3 16.2 3 21 7.8 21 16.2 16.2 21 7.8 21 3 16.2 3 7.8 7.8 3" />
          <line x1="12" y1="8.2" x2="12" y2="12.8" />
          <circle cx="12" cy="16.2" r="0.95" fill="currentColor" stroke="none" />
        </>
      );
    case "lifebuoy":
      return (
        <>
          <circle cx="12" cy="12" r="9" />
          <circle cx="12" cy="12" r="4" />
          <line x1="5.6" y1="5.6" x2="9.2" y2="9.2" />
          <line x1="18.4" y1="5.6" x2="14.8" y2="9.2" />
          <line x1="18.4" y1="18.4" x2="14.8" y2="14.8" />
          <line x1="5.6" y1="18.4" x2="9.2" y2="14.8" />
        </>
      );
    case "check":
      return <polyline points="5 12.5 10 17.2 19 7.2" />;
    case "refresh":
      return (
        <>
          <path d="M20 11a8 8 0 1 0-2.3 5.7" />
          <polyline points="20 4.5 20 11 13.5 11" />
        </>
      );
    case "arrowLeft":
      return (
        <>
          <line x1="19" y1="12" x2="5.5" y2="12" />
          <polyline points="11.5 6 5.5 12 11.5 18" />
        </>
      );
    case "arrowRight":
      return (
        <>
          <line x1="5" y1="12" x2="18.5" y2="12" />
          <polyline points="12.5 6 18.5 12 12.5 18" />
        </>
      );
    case "undo":
      return (
        <>
          <polyline points="9 14 4 9 9 4" />
          <path d="M20 20v-7a4 4 0 0 0-4-4H4" />
        </>
      );
    case "clock":
      return (
        <>
          <circle cx="12" cy="12" r="9" />
          <polyline points="12 7 12 12 15.5 14" />
        </>
      );
    case "externalLink":
      return (
        <>
          <path d="M15 3h6v6" />
          <path d="M10 14 21 3" />
          <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
        </>
      );
    case "github":
      return (
        <path d="M9 19c-4.5 1.4-4.5-2.5-6-3m12 6v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V22" />
      );
    case "download":
      return (
        <>
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
          <polyline points="7 10 12 15 17 10" />
          <line x1="12" y1="15" x2="12" y2="3" />
        </>
      );
  }
}

export type LampTone = "gray" | "green" | "amber" | "red";

export function Lamp({ tone, size = 10 }: { tone: LampTone; size?: number }) {
  return (
    <span
      className={`lamp lamp-${tone}`}
      style={{ width: size, height: size }}
      aria-hidden="true"
    />
  );
}
