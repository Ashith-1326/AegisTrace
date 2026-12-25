/** @type {import('next').NextConfig} */
// Same-origin proxy: browser talks only to web origin; session cookies stay
// first-party HttpOnly. API origin from API_INTERNAL_URL or NEXT_PUBLIC_API_URL.
const apiOrigin = (process.env.API_INTERNAL_URL || process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/$/, "");
const csp = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://checkout.razorpay.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' https://checkout.razorpay.com https://api.razorpay.com",
  "frame-src https://checkout.razorpay.com https://api.razorpay.com",
  "frame-ancestors 'none'", "base-uri 'self'",
  "form-action 'self' https://checkout.razorpay.com", "object-src 'none'",
].join("; ");
export default {
  output: "standalone", reactStrictMode: true, poweredByHeader: false,
  async rewrites() { return [{ source: "/api/:path*", destination: `${apiOrigin}/api/:path*` }]; },
  async headers() {
    return [{ source: "/:path*", headers: [
      { key: "Content-Security-Policy", value: csp },
      { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
      { key: "X-Frame-Options", value: "DENY" },
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
      { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
    ]}];
  },
};
