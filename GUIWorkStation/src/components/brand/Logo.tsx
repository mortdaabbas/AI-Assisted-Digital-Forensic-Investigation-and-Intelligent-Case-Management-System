import { cn } from "@/lib/cn";

interface LogoProps {
  size?: number;
  className?: string;
  flat?: boolean;
  title?: string;
}

/**
 * Original emblem: a fedora-wearing investigator framed by a ziggurat, an
 * eight-pointed Ishtar star and cuneiform wedges that resolve into circuit
 * tracks. Antique bronze carries the Mesopotamian motif; cyan marks the
 * cyber-forensic lens.
 */
export function Logo({ size = 64, className, flat = false, title = "AI-Assisted Digital Forensic Investigation and Intelligent Case Management System emblem" }: LogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 512 512"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      role="img"
      aria-label={title}
      className={cn("shrink-0", className)}
    >
      <defs>
        <radialGradient id="fws-bg" cx="50%" cy="38%" r="72%">
          <stop offset="0%" stopColor="#132a45" />
          <stop offset="48%" stopColor="#0a1626" />
          <stop offset="100%" stopColor="#050910" />
        </radialGradient>
        <linearGradient id="fws-gold" x1="88" y1="64" x2="430" y2="452" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#fbf0d7" />
          <stop offset="32%" stopColor="#e2c283" />
          <stop offset="68%" stopColor="#cfa55e" />
          <stop offset="100%" stopColor="#8a5f2a" />
        </linearGradient>
        <linearGradient id="fws-cyan" x1="190" y1="220" x2="410" y2="360" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#b5f2fa" />
          <stop offset="55%" stopColor="#4ed2e4" />
          <stop offset="100%" stopColor="#1a8b9f" />
        </linearGradient>
        <linearGradient id="fws-coat" x1="150" y1="290" x2="365" y2="430" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#12253d" />
          <stop offset="100%" stopColor="#070f1b" />
        </linearGradient>
        <filter id="fws-glow" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="5" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {!flat && (
        <>
          <rect x="8" y="8" width="496" height="496" rx="112" fill="url(#fws-bg)" stroke="url(#fws-gold)" strokeOpacity="0.55" strokeWidth="4" />
          <rect x="26" y="26" width="460" height="460" rx="96" stroke="#4ed2e4" strokeOpacity="0.12" strokeWidth="1.5" />
        </>
      )}

      {/* Ornamental rings */}
      <circle cx="256" cy="256" r="204" stroke="url(#fws-gold)" strokeOpacity="0.55" strokeWidth="2.2" />
      <circle cx="256" cy="256" r="186" stroke="#e2c283" strokeOpacity="0.2" strokeWidth="1.2" strokeDasharray="3 9" />
      <g stroke="#e2c283" strokeOpacity="0.45" strokeWidth="2">
        {Array.from({ length: 24 }).map((_, index) => {
          const angle = (index * 15 * Math.PI) / 180;
          const inner = index % 2 === 0 ? 190 : 195;
          const x1 = 256 + Math.cos(angle) * inner;
          const y1 = 256 + Math.sin(angle) * inner;
          const x2 = 256 + Math.cos(angle) * 203;
          const y2 = 256 + Math.sin(angle) * 203;
          return <line key={index} x1={x1} y1={y1} x2={x2} y2={y2} />;
        })}
      </g>

      {/* Eight-pointed star of Ishtar */}
      <g transform="translate(256 88)" filter="url(#fws-glow)">
        <rect x="-17" y="-17" width="34" height="34" fill="url(#fws-gold)" fillOpacity="0.92" />
        <rect x="-17" y="-17" width="34" height="34" fill="url(#fws-gold)" fillOpacity="0.92" transform="rotate(45)" />
        <circle r="7.5" fill="#07101c" stroke="#4ed2e4" strokeWidth="2.5" />
        <circle r="2.4" fill="#b5f2fa" />
      </g>
      <path d="M180 88h40M292 88h40" stroke="#e2c283" strokeOpacity="0.55" strokeWidth="1.6" strokeLinecap="round" />

      {/* Cuneiform wedges resolving into circuit traces */}
      <g stroke="url(#fws-gold)" strokeOpacity="0.8" strokeWidth="4" strokeLinecap="round">
        <path d="M74 238l22 -9M74 238l23 6M77 236l4 16" />
        <path d="M64 282l26 -10M64 282l25 4M67 280l6 16" />
        <path d="M82 326l24 -9M82 326l22 4M85 324l5 15" />

        <path d="M438 238l-22 -9M438 238l-23 6M435 236l-4 16" />
        <path d="M448 282l-26 -10M448 282l-25 4M445 280l-6 16" />
        <path d="M430 326l-24 -9M430 326l-22 4M427 324l-5 15" />
      </g>
      <g stroke="#4ed2e4" strokeOpacity="0.55" strokeWidth="2" strokeLinecap="round" fill="none">
        <path d="M108 252h34l16 16" />
        <path d="M96 296h44l22 -22" />
        <path d="M114 340h30l20 22" />
        <path d="M404 252h-34l-16 16" />
        <path d="M416 296h-44l-22 -22" />
        <path d="M398 340h-30l-20 22" />
        <circle cx="160" cy="270" r="3.2" fill="#4ed2e4" stroke="none" />
        <circle cx="164" cy="274" r="3.2" fill="#4ed2e4" stroke="none" />
        <circle cx="164" cy="362" r="3.2" fill="#4ed2e4" stroke="none" />
        <circle cx="352" cy="270" r="3.2" fill="#4ed2e4" stroke="none" />
        <circle cx="348" cy="274" r="3.2" fill="#4ed2e4" stroke="none" />
        <circle cx="348" cy="362" r="3.2" fill="#4ed2e4" stroke="none" />
      </g>

      {/* Ziggurat */}
      <g>
        <path d="M96 426h320l-14 -26H110z" fill="#0b1727" stroke="url(#fws-gold)" strokeWidth="2.5" />
        <path d="M128 400h256l-16 -26H144z" fill="#0d1c2f" stroke="url(#fws-gold)" strokeWidth="2.5" />
        <path d="M162 374h188l-18 -26H180z" fill="#102138" stroke="url(#fws-gold)" strokeWidth="2.5" />
        <path d="M200 348h112l-16 -24h-80z" fill="#132844" stroke="url(#fws-gold)" strokeWidth="2.5" />
        <path d="M228 324h56v-22h-56z" fill="#17304f" stroke="url(#fws-gold)" strokeWidth="2.5" />
        <path d="M256 270v32" stroke="#4ed2e4" strokeWidth="2.4" strokeLinecap="round" strokeOpacity="0.7" />
        <path d="M110 426v18M402 426v18M144 400v26M368 400v26M178 374v26M334 374v26M208 348v26M304 348v26" stroke="#e2c283" strokeOpacity="0.5" strokeWidth="1.6" />
        <path d="M116 434l8 -8 8 8M140 426l8 -8 8 8M200 426l8 -8 8 8M328 434l8 -8 8 8" stroke="#e2c283" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" opacity="0.8" />
      </g>

      {/* Detective: coat and shoulders */}
      <path
        d="M126 412c5 -45 23 -79 58 -96l38 -20 20 28 14 20 14 -20 20 -28 38 20c35 17 53 51 58 96z"
        fill="url(#fws-coat)"
        stroke="url(#fws-gold)"
        strokeWidth="3"
        strokeLinejoin="round"
      />
      <path d="M222 296l20 28-34 20 10 60" stroke="#e2c283" strokeOpacity="0.85" strokeWidth="2.8" strokeLinejoin="round" />
      <path d="M290 296l-20 28 34 20-10 60" stroke="#e2c283" strokeOpacity="0.85" strokeWidth="2.8" strokeLinejoin="round" />
      <path d="M256 344l13 18-13 66-13 -66z" fill="#0a1524" stroke="#4ed2e4" strokeOpacity="0.7" strokeWidth="2" strokeLinejoin="round" />
      <path d="M188 330l-12 70M324 330l12 70" stroke="#4ed2e4" strokeOpacity="0.28" strokeWidth="1.8" />

      {/* Neck and head shadow */}
      <path d="M232 286c3 14 11 22 24 22s21 -8 24 -22z" fill="#0b1625" stroke="#cfa55e" strokeWidth="2" />
      <path d="M206 212c0 -17 21 -30 50 -30s50 13 50 30l-4 42c-3 22 -19 38 -46 38s-43 -16 -46 -38z" fill="#0a1524" stroke="#cfa55e" strokeWidth="2.6" />

      {/* Fedora */}
      <path
        d="M185 190c4 -36 15 -58 28 -70 11 -6 27 -10 43 -10s32 4 43 10c13 12 24 34 28 70z"
        fill="#0d1c30"
        stroke="url(#fws-gold)"
        strokeWidth="3.2"
        strokeLinejoin="round"
      />
      <path d="M194 168c20 6 40 8 62 8s42 -2 62 -8" stroke="#4ed2e4" strokeWidth="6.5" strokeLinecap="round" />
      <path d="M202 150c18 5 36 7 54 7s36 -2 54 -7" stroke="#e2c283" strokeOpacity="0.35" strokeWidth="1.8" strokeLinecap="round" />
      <path
        d="M132 194c22 -22 72 -31 124 -31s102 9 124 31c10 11 2 22 -18 19 -20 -4 -36 -10 -54 -14 -15 12 -34 18 -52 18s-37 -6 -52 -18c-18 4 -34 10 -54 14 -20 3 -28 -8 -18 -19z"
        fill="#102238"
        stroke="url(#fws-gold)"
        strokeWidth="3.2"
        strokeLinejoin="round"
      />

      {/* Shadowed features: brow, eyes, nose bridge */}
      <path d="M225 232c10 -4 20 -4 29 0M282 232c10 -4 20 -4 29 0" stroke="#cfa55e" strokeOpacity="0.6" strokeWidth="2.4" strokeLinecap="round" />
      <path d="M228 242c9 -4 18 -4 27 0" stroke="#d9e8f7" strokeOpacity="0.5" strokeWidth="2.4" strokeLinecap="round" />
      <path d="M254 240v22l-7 6h14" stroke="#cfa55e" strokeOpacity="0.42" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M238 280c10 4 26 4 36 0" stroke="#cfa55e" strokeOpacity="0.5" strokeWidth="2.2" strokeLinecap="round" />

      {/* Cyan forensics lens / monocle */}
      <g filter="url(#fws-glow)">
        <circle cx="300" cy="242" r="25" fill="#4ed2e4" fillOpacity="0.1" stroke="url(#fws-cyan)" strokeWidth="5.5" />
        <circle cx="300" cy="242" r="15" stroke="#b5f2fa" strokeOpacity="0.35" strokeWidth="1.4" />
        <path d="M291 236c3 -5 8 -8 13 -8" stroke="#e7fcff" strokeWidth="2.6" strokeLinecap="round" />
        <path d="M320 260l34 34" stroke="url(#fws-cyan)" strokeWidth="9" strokeLinecap="round" />
        <path d="M354 294l22 22" stroke="#0b1727" strokeWidth="12" strokeLinecap="round" opacity="0.75" />
      </g>

      {/* Cuneiform data notches on the coat */}
      <g stroke="#e2c283" strokeOpacity="0.45" strokeWidth="1.6" strokeLinecap="round">
        <path d="M164 390l10 -4M164 390l10 3M166 389l2 7" />
        <path d="M176 390l10 -4M176 390l10 3M178 389l2 7" />
        <path d="M338 390l10 -4M338 390l10 3M340 389l2 7" />
        <path d="M350 390l10 -4M350 390l10 3M352 389l2 7" />
      </g>
    </svg>
  );
}
