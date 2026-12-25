"use client";
export default function ErrorPage({ reset }: { reset: () => void }) {
  return <main className="min-h-screen flex items-center justify-center p-6">
    <div className="panel scanlines p-6 max-w-md text-center">
      <div className="micro" style={{ color: "#FF2A5F" }}>Signal lost</div>
      <h1 className="text-2xl font-black uppercase mt-2">Console fault</h1>
      <p className="text-sm mt-2" style={{ color: "#7D8B9F" }}>The sweep hit interference. Retry the acquisition.</p>
      <button className="btn mt-5" onClick={reset}>Retry sweep</button>
    </div></main>;
}
