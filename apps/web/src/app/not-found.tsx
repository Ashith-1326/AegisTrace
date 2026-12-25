import Link from "next/link";
export default function NotFound() {
  return <main className="min-h-screen flex items-center justify-center p-6">
    <div className="text-center">
      <div className="mono text-6xl font-black" style={{ color: "#FF2A5F" }}>404</div>
      <div className="micro mt-2">No contact at these coordinates</div>
      <Link href="/" className="btn mt-6">Return to perimeter</Link>
    </div></main>;
}
