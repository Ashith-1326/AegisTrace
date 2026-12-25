"use client";
import { useId } from "react";

/** Hand-drawn signature strokes spelling "Ashith Shetty" + flourish underline. */
const STROKES = [
  // A
  "M8,62 C16,38 24,16 30,10 C34,20 38,42 44,60",
  "M13,47 C23,41 34,42 47,37",
  // s
  "M52,50 C58,38 67,36 65,44 C63,52 52,52 54,58 C56,64 68,62 72,54",
  // h
  "M78,64 C80,44 84,20 90,12 C92,26 88,44 86,54 C92,40 102,36 104,46 C105,52 104,58 107,62",
  // i (+ dot)
  "M115,47 C113,53 113,60 117,62",
  "M114,35 C115,37 116,38 117,38",
  // t (+ cross)
  "M127,23 C125,37 123,54 127,62 C130,66 137,62 139,55",
  "M117,40 C127,36 137,36 145,38",
  // h
  "M149,64 C151,44 155,20 161,12 C163,26 159,44 157,54 C163,40 173,36 175,46 C176,52 175,58 178,62",
  // S
  "M198,21 C190,10 175,16 179,28 C183,40 201,42 199,54 C197,67 181,68 177,57",
  // h
  "M207,64 C209,44 213,20 219,12 C221,26 217,44 215,54 C221,40 231,36 233,46 C234,52 233,58 236,62",
  // e
  "M243,50 C249,40 257,40 255,47 C253,53 243,52 244,58 C245,64 255,63 259,55",
  // t (+ cross)
  "M267,23 C265,37 263,54 267,62 C270,66 277,62 279,55",
  "M259,40 C267,37 275,37 282,39",
  // t (+ cross)
  "M287,23 C285,37 283,54 287,62 C290,66 297,62 299,55",
  "M279,40 C287,37 295,37 302,39",
  // y with descender loop
  "M306,45 C308,56 305,69 296,79 C289,87 278,85 282,76 C286,67 298,61 309,51",
  // flourish underline swash
  "M10,75 C90,88 220,85 324,63 C335,59 338,70 327,74 C318,77 308,73 312,67",
];

export function Signature({ width = 150, className = "" }: { width?: number; className?: string }) {
  const gid = useId().replace(/[^a-zA-Z0-9]/g, "");
  return (
    <svg
      className={`sig-svg ${className}`}
      width={width}
      height={Math.round((width * 96) / 340)}
      viewBox="0 0 340 96"
      role="img"
      aria-label="Built by Ashith Shetty"
      style={{ transform: "rotate(-6deg)", overflow: "visible", display: "block" }}
    >
      <title>Built by Ashith Shetty</title>
      <defs>
        <linearGradient id={`sig-${gid}`} x1="0" y1="0" x2="1" y2="0.35">
          <stop offset="0%" stopColor="#00F0FF" />
          <stop offset="52%" stopColor="#8B5CF6" />
          <stop offset="100%" stopColor="#FF2A5F" />
        </linearGradient>
      </defs>
      {STROKES.map((d, i) => (
        <path
          key={i}
          d={d}
          pathLength={1}
          fill="none"
          stroke={`url(#sig-${gid})`}
          strokeWidth={i === STROKES.length - 1 ? 2.2 : 2.7}
          strokeLinecap="round"
          strokeLinejoin="round"
          className="sig-stroke"
          style={{ animationDelay: `${0.15 + i * 0.14}s` }}
        />
      ))}
    </svg>
  );
}

/** Fixed corner watermark on every page: above background, below dock/header (z-50) and modals (z-80). */
export default function SignatureWatermark() {
  return (
    <div
      aria-label="Built by Ashith Shetty"
      title="Built by Ashith Shetty"
      className="sig-watermark"
    >
      <Signature width={150} />
    </div>
  );
}
