"use client";

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import Link from "next/link";
import { ShieldCheck, MessageSquareText, ImagePlus, FileText, LockKeyhole, Hand, Check, X, AlertTriangle, Loader2, CircleHelp, Copy, HeartHandshake, ScanLine, Upload, ChevronDown, Sun, Moon, Mic, MicOff, Volume2, VolumeX, Link2, Globe, ThumbsUp, ThumbsDown, PhoneCall } from "lucide-react";
import { examples, type Analysis } from "../lib/examples";
import { redactSensitiveData, inspectUrls, SUPPORTED_LANGUAGES, VERIFIED_HELPLINES } from "../lib/fraud.mjs";

type UrlFinding = { url: string; host: string; flags: string[]; risk: string };
type Signals = { urls: UrlFinding[]; piiMaskedCount: number; verifiedHelplines: typeof VERIFIED_HELPLINES };
const LANGUAGE_LOCALES: Record<string, string> = {
  English: "en-IN",
  Hindi: "hi-IN",
  Tamil: "ta-IN",
  Telugu: "te-IN",
  Kannada: "kn-IN",
  Bengali: "bn-IN",
  Marathi: "mr-IN"
};
type SpeechRecognitionLike = {
  lang: string;
  interimResults: boolean;
  continuous: boolean;
  onresult: ((event: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
};

function subscribeTheme(onStoreChange: () => void) {
  window.addEventListener("pausefirst-theme-change", onStoreChange);
  return () => window.removeEventListener("pausefirst-theme-change", onStoreChange);
}
function subscribeEmpty() {
  return () => {};
}
function getSpeechConstructor(): (new () => SpeechRecognitionLike) | null {
  if (typeof window === "undefined") return null;
  const win = window as unknown as { SpeechRecognition?: new () => SpeechRecognitionLike; webkitSpeechRecognition?: new () => SpeechRecognitionLike };
  return win.SpeechRecognition || win.webkitSpeechRecognition || null;
}

type Mode = "message" | "screenshot" | "describe";
type ImageInput = { data: string; mimeType: string; name: string; preview: string };
type Modal = "pause" | "privacy" | "how" | null;
const situations = [
  { name: "They want money", advice: "Pause the payment. Verify the request independently.", steps: ["End the conversation if you feel pressured.", "Contact the person or organization through a number or app you already know.", "Talk it through with someone you trust before sending money."] },
  { name: "They want an OTP or password", advice: "Keep the code or password to yourself.", steps: ["Do not read out or forward security codes.", "Open the official app yourself to check the request.", "If you already shared access, contact the service through its official support channel promptly."] },
  { name: "They are threatening me", advice: "Take a breath. You can pause this conversation.", steps: ["You do not need to make a decision while someone is pressuring you.", "Contact a trusted person and explain what is happening.", "Independently verify the claimed organization before following instructions."] },
  { name: "I already sent money or details", advice: "Act quickly: freeze access, call 1930, and preserve evidence.", steps: ["Call 1930 (India) or your bank’s official number on the back of your card right away to freeze cards, UPI, or netbanking.", "If you shared a password or installed a remote app/APK, uninstall it, disconnect from the internet if needed, and change passwords from a clean device.", "Save screenshots, phone numbers, chat logs, and transaction/UTR reference IDs for your report."] }
];

export default function Home() {
  const [mode, setMode] = useState<Mode>("message");
  const [text, setText] = useState("");
  const [upload, setUpload] = useState<ImageInput | null>(null);
  const [consent, setConsent] = useState(false);
  const [configured, setConfigured] = useState<boolean | null>(null);
  const [statusFailed, setStatusFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [fallbackSignals, setFallbackSignals] = useState<{ warnings: string[]; verifiedHelplines: typeof VERIFIED_HELPLINES } | null>(null);
  const [result, setResult] = useState<Analysis | null>(null);
  const [signals, setSignals] = useState<Signals | null>(null);
  const [demo, setDemo] = useState(false);
  const [context, setContext] = useState("");
  const [language, setLanguage] = useState("English");
  const [autoMask, setAutoMask] = useState(true);
  const [listening, setListening] = useState(false);
  const [speaking, setSpeaking] = useState(false);
  const [feedback, setFeedback] = useState<"yes" | "no" | null>(null);
  const [modal, setModal] = useState<Modal>(null);
  const [situation, setSituation] = useState<number | null>(null);
  const [notice, setNotice] = useState("");
  const darkMode = useSyncExternalStore(subscribeTheme, () => document.documentElement.classList.contains("dark"), () => false);
  const speechSupported = useSyncExternalStore(subscribeEmpty, () => getSpeechConstructor() !== null, () => false);
  const ttsSupported = useSyncExternalStore(subscribeEmpty, () => typeof window !== "undefined" && "speechSynthesis" in window, () => false);
  const fileRef = useRef<HTMLInputElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const resultRef = useRef<HTMLElement>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const controller = useRef<AbortController | null>(null);
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const operation = useRef(0);

  useEffect(() => {
    const abort = new AbortController();
    fetch("/api/status", { signal: abort.signal }).then(r => {
      if (!r.ok) throw new Error(); return r.json() as Promise<{ configured: boolean }>;
    }).then(data => setConfigured(data.configured === true)).catch(e => {
      if (e.name !== "AbortError") setStatusFailed(true);
    });
    const params = new URLSearchParams(window.location.search);
    const shared = [params.get("title"), params.get("text"), params.get("url")].filter(Boolean).join("\n").trim();
    if (shared) {
      queueMicrotask(() => {
        setText(shared.slice(0, 12000));
        setNotice("Shared message loaded. Review it and tap Check for warning signs.");
      });
      window.history.replaceState({}, "", window.location.pathname);
    }
    return () => {
      abort.abort();
      controller.current?.abort();
      recognitionRef.current?.stop();
      if ("speechSynthesis" in window) window.speechSynthesis.cancel();
    };
  }, []);
  useEffect(() => {
    const el = dialog.current;
    if (!el) return;
    if (modal && !el.open) el.showModal();
    else if (!modal && el.open) el.close();
  }, [modal]);
  useEffect(() => {
    if (result) { resultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }); resultRef.current?.focus({ preventScroll: true }); }
  }, [result]);
  useEffect(() => { if (notice) { const t = setTimeout(() => setNotice(""), 3500); return () => clearTimeout(t); } }, [notice]);

  function toggleTheme() {
    const next = !document.documentElement.classList.contains("dark");
    document.documentElement.classList.toggle("dark", next);
    try { localStorage.setItem("pausefirst-theme", next ? "dark" : "light"); } catch {}
    window.dispatchEvent(new Event("pausefirst-theme-change"));
  }
  function stopSpeaking() {
    if (typeof window !== "undefined" && "speechSynthesis" in window) window.speechSynthesis.cancel();
    setSpeaking(false);
  }
  function speakText(content: string, langOverride?: string) {
    if (!ttsSupported) return;
    if (speaking) { stopSpeaking(); return; }
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(content);
    utterance.lang = langOverride || LANGUAGE_LOCALES[language] || "en-IN";
    utterance.rate = 0.95;
    utterance.onend = () => setSpeaking(false);
    utterance.onerror = () => setSpeaking(false);
    setSpeaking(true);
    window.speechSynthesis.speak(utterance);
  }
  function toggleDictation() {
    if (listening) {
      recognitionRef.current?.stop();
      setListening(false);
      return;
    }
    const SpeechCtor = getSpeechConstructor();
    if (!SpeechCtor) return;
    invalidate();
    const rec = new SpeechCtor();
    rec.lang = LANGUAGE_LOCALES[language] || "en-IN";
    rec.interimResults = false;
    rec.continuous = false;
    rec.onresult = event => {
      const spoken = Array.from(event.results).map(r => r[0]?.transcript || "").join(" ").trim();
      if (spoken) setText(prev => (prev ? prev.trimEnd() + " " + spoken : spoken).slice(0, 12000));
    };
    rec.onerror = () => setListening(false);
    rec.onend = () => setListening(false);
    recognitionRef.current = rec;
    setListening(true);
    try { rec.start(); } catch { setListening(false); }
  }
  function invalidate() { operation.current++; controller.current?.abort(); stopSpeaking(); setBusy(false); setResult(null); setSignals(null); setFeedback(null); setDemo(false); setContext(""); setError(""); setFallbackSignals(null); }
  function reset() { invalidate(); setText(""); setUpload(null); setConsent(false); if (fileRef.current) fileRef.current.value = ""; inputRef.current?.focus(); }
  function selectMode(next: Mode) { invalidate(); setMode(next); setUpload(null); setConsent(false); if (fileRef.current) fileRef.current.value = ""; }
  function openPause() { setSituation(null); setModal("pause"); }
  async function readFile(file?: File) {
    if (!file) return;
    invalidate();
    setUpload(null);
    if (!["image/png", "image/jpeg", "image/webp"].includes(file.type) || file.size > 4 * 1024 * 1024) {
      setError("Choose a PNG, JPEG or WebP image smaller than 4 MB."); return;
    }
    const current = operation.current;
    try {
      const bitmap = await createImageBitmap(file);
      const maxDim = 1600;
      const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
      const width = Math.max(1, Math.round(bitmap.width * scale));
      const height = Math.max(1, Math.round(bitmap.height * scale));
      const canvas = document.createElement("canvas");
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext("2d");
      if (!ctx) { bitmap.close(); throw new Error("Canvas unavailable"); }
      ctx.drawImage(bitmap, 0, 0, width, height);
      bitmap.close();
      const outType = file.type === "image/png" ? "image/png" : file.type === "image/webp" ? "image/webp" : "image/jpeg";
      const preview = canvas.toDataURL(outType, 0.9);
      if (operation.current !== current) return;
      const base64 = preview.includes(",") ? preview.split(",")[1] : "";
      if (!base64) { setError("This image could not be read. Try another screenshot."); return; }
      setUpload({ data: base64, mimeType: outType, name: file.name, preview });
    } catch { if (operation.current === current) setError("This image could not be opened. Try another screenshot."); }
  }
  async function analyze(followUp = false) {
    setError(""); setFallbackSignals(null);
    if (!text.trim() && !upload) { setError("Add a message, describe the situation, or choose a screenshot first."); inputRef.current?.focus(); return; }
    if (!consent) { setError("Please confirm that this content can be sent to Gemini for analysis."); return; }
    const previousContext = followUp ? context : "";
    if (followUp && !previousContext.trim()) { setError("Add your answer before updating the check."); return; }
    const preparedText = autoMask ? redactSensitiveData(text) : { text, redactedCount: 0 };
    const preparedContext = autoMask ? redactSensitiveData(previousContext) : { text: previousContext, redactedCount: 0 };
    const clientRedacted = preparedText.redactedCount + preparedContext.redactedCount;
    const id = ++operation.current;
    controller.current?.abort();
    stopSpeaking();
    const abort = new AbortController(); controller.current = abort;
    const timeout = setTimeout(() => abort.abort(), 60000);
    setBusy(true); setDemo(false); if (!followUp) { setResult(null); setSignals(null); setFeedback(null); }
    try {
      const response = await fetch("/api/analyze", {
        method: "POST", headers: { "Content-Type": "application/json" }, signal: abort.signal,
        body: JSON.stringify({ text: preparedText.text, context: preparedContext.text, language, image: upload ? { data: upload.data, mimeType: upload.mimeType } : null })
      });
      let data: { error?: string; analysis?: Analysis; signals?: Signals; fallbackSignals?: { warnings: string[]; verifiedHelplines: typeof VERIFIED_HELPLINES } } = {};
      try { data = await response.json() as typeof data; } catch { data = {}; }
      if (!response.ok) {
        if (id === operation.current && data.fallbackSignals) setFallbackSignals(data.fallbackSignals);
        throw new Error(data.error || "The check could not be completed.");
      }
      if (!data.analysis) throw new Error("The check returned an incomplete result. Please try again.");
      if (id === operation.current) {
        setResult(data.analysis);
        setSignals(data.signals ? { ...data.signals, piiMaskedCount: Math.max(data.signals.piiMaskedCount, clientRedacted) } : { urls: [], piiMaskedCount: clientRedacted, verifiedHelplines: VERIFIED_HELPLINES });
        setFeedback(null);
        if (followUp) setContext("");
      }
    } catch (e) {
      if (id === operation.current) setError(e instanceof Error && e.name === "AbortError"
        ? "The check took too long. Please try again. No safety verdict was produced."
        : e instanceof Error ? e.message : "We couldn’t complete this check. Please try again.");
    } finally { clearTimeout(timeout); if (id === operation.current) setBusy(false); }
  }
  function loadExample(index: number) {
    invalidate(); setMode("message"); setUpload(null); setConsent(false);
    setText(examples[index].text); setDemo(true); setResult(examples[index].analysis);
    setSignals({ urls: inspectUrls(examples[index].text), piiMaskedCount: 0, verifiedHelplines: VERIFIED_HELPLINES });
  }
  async function sendFeedback(helpful: boolean) {
    setFeedback(helpful ? "yes" : "no");
    if (demo) { setNotice("Thanks for the feedback."); return; }
    try {
      await fetch("/api/feedback", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ helpful }) });
      setNotice("Thanks — your feedback helps measure clarity (no message content is saved).");
    } catch { setNotice("Thanks for the feedback."); }
  }
  async function copyResult() {
    if (!result) return;
    const output = [demo ? "PauseFirst — illustrative example (not live analysis)" : "PauseFirst — AI assessment, not identity verification",
      result.title, result.immediateAction, ...result.steps.map((s, i) => (i + 1) + ". " + s), result.uncertainty].join("\n\n");
    try { await navigator.clipboard.writeText(output); setNotice("Next steps copied. Share them with someone you trust."); }
    catch { setNotice("Copy is unavailable in this browser. You can select and copy the text."); }
  }

  return <div className="app-shell">
    <a className="skip-link" href="#checker">Skip to message checker</a>
    <header className="header">
      <Link href="/" className="brand" aria-label="PauseFirst home"><span className="brand-mark"><ShieldCheck size={25}/></span>Pause<span>First</span></Link>
      <nav aria-label="Main navigation"><a href="#checker" className="nav-active">Check a message</a><button type="button" onClick={() => setModal("how")}>How it works</button><button type="button" onClick={() => setModal("privacy")}>Your privacy</button></nav>
      <div className="header-actions">
        <button type="button" className="theme-toggle" onClick={toggleTheme} aria-pressed={darkMode} aria-label={darkMode ? "Switch to light mode" : "Switch to dark mode"} title={darkMode ? "Switch to light mode" : "Switch to dark mode"}>
          {darkMode ? <Sun size={18}/> : <Moon size={18}/>}
          <span className="theme-toggle-label">{darkMode ? "Light" : "Dark"}</span>
        </button>
        <button type="button" className="header-help" onClick={openPause}><HeartHandshake size={18}/> Get help now</button>
      </div>
    </header>

    <main>
      <section className="hero">
        <div className="eyebrow"><span className="little-shield"><ShieldCheck size={14}/></span> A LITTLE PAUSE. A LOT OF PROTECTION.</div>
        <h1>A second look.<br/><span>A safer next step.</span></h1>
        <p>A message feels off? Let’s make sense of it together.<br className="desktop-break"/> Spot the warning signs before you send money or share information.</p>
        <div className="hero-trust"><span><Check size={15}/> No sign-up</span><span><Check size={15}/> Clear explanations</span><span><Check size={15}/> You stay in control</span></div>
      </section>

      <div className="workspace">
        <div className="main-column">
          <section className="checker card" id="checker" aria-labelledby="checker-heading">
            <div className="card-heading"><span className="section-icon"><ScanLine size={22}/></span><div><h2 id="checker-heading">Let’s check it together</h2><p>You don’t need to know what kind of scam it might be.</p></div></div>
            <div className="input-tabs" role="tablist" aria-label="How would you like to share?">
              {([{ id: "message", label: "Paste a message", icon: MessageSquareText }, { id: "screenshot", label: "Screenshot", icon: ImagePlus }, { id: "describe", label: "Describe it", icon: FileText }] as const).map(({ id, label, icon: Icon }) =>
                <button key={id} id={"tab-" + id} role="tab" aria-selected={mode === id} aria-controls="input-panel" tabIndex={mode === id ? 0 : -1}
                  onKeyDown={e => { if (["ArrowRight", "ArrowLeft"].includes(e.key)) { e.preventDefault(); const modes: Mode[] = ["message", "screenshot", "describe"]; const next = modes[(modes.indexOf(mode) + (e.key === "ArrowRight" ? 1 : 2)) % 3]; selectMode(next); document.getElementById("tab-" + next)?.focus(); } }}
                  className={mode === id ? "active" : ""} onClick={() => selectMode(id)}><Icon size={17}/>{label}</button>)}
            </div>
            <form onSubmit={e => { e.preventDefault(); void analyze(); }}>
              <div id="input-panel" role="tabpanel" aria-labelledby={"tab-" + mode}>
                {mode === "screenshot" && <div className="upload-area" onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); if (!busy) void readFile(e.dataTransfer.files[0]); }}>
                  {upload ? <div className="image-preview">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img src={upload.preview} alt="Your selected screenshot"/>
                    <div><strong>{upload.name}</strong><button type="button" className="text-button" onClick={() => { invalidate(); setUpload(null); if (fileRef.current) fileRef.current.value = ""; }}>Remove screenshot</button></div></div> :
                    <button type="button" className="upload-button" disabled={busy} onClick={() => fileRef.current?.click()}><Upload size={27}/><strong>Choose a screenshot</strong><span>or drop it here · PNG, JPG, WebP · up to 4 MB</span></button>}
                  <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/webp" className="sr-only" aria-label="Choose screenshot" onChange={e => void readFile(e.target.files?.[0])}/>
                  <p className="upload-note">Screenshots bypass text masking—crop or blur private info first. EXIF metadata is stripped automatically.</p>
                </div>}
                <label htmlFor="message" className="field-label">{mode === "describe" ? "What happened?" : mode === "screenshot" ? "Anything else we should know? (optional)" : "The message you received"}</label>
                <div className="textarea-wrap"><textarea id="message" ref={inputRef} value={text} maxLength={12000} disabled={busy}
                  rows={mode === "screenshot" ? 3 : 6}
                  placeholder={mode === "describe" ? "Tell us who contacted you, what they said, and what they’re asking you to do. You can describe a phone call too…" : mode === "screenshot" ? "For example: I wasn’t expecting this message…" : "Paste a suspicious SMS, WhatsApp message, email, or conversation here…"}
                  onChange={e => { invalidate(); setText(e.target.value); }}/>
                  {speechSupported && <button type="button" className={"mic-button" + (listening ? " active" : "")} onClick={toggleDictation} disabled={busy} aria-label={listening ? "Stop voice input" : "Speak instead of typing"} title={listening ? "Stop voice input" : "Speak instead of typing"}>{listening ? <MicOff size={15}/> : <Mic size={15}/>}{listening ? "Listening…" : "Speak"}</button>}
                  <span className="character-count">{text.length.toLocaleString()} / 12,000</span></div>
                <p className="input-tip"><LockKeyhole size={14}/> Remove passwords, OTPs and unnecessary personal details first.</p>
                <div className="privacy-options">
                  <label className="mask-toggle"><input type="checkbox" checked={autoMask} onChange={e => setAutoMask(e.target.checked)} disabled={busy}/><span>Auto-mask card numbers, PAN, Aadhaar &amp; secret values before sending</span></label>
                  <label className="lang-select"><span><Globe size={14}/> Explain in</span><select value={language} onChange={e => setLanguage(e.target.value)} disabled={busy}>{SUPPORTED_LANGUAGES.map(lang => <option key={lang} value={lang}>{lang}</option>)}</select></label>
                </div>
              </div>
              <label className="consent"><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)} disabled={busy}/><span>Send this content to Google Gemini for this check. <button type="button" onClick={() => setModal("privacy")}>Privacy details</button></span></label>
              {configured === false && <p className="setup-note"><CircleHelp size={16}/><span>Live AI isn’t connected yet. Explore an example below, or use “Help me pause” anytime.</span></p>}
              {statusFailed && <p className="setup-note">Connection status is unavailable. You can try a check or use Help me pause.</p>}
              {error && <div className="error-box" role="alert"><AlertTriangle size={18}/><div><span>{error}</span>
                {fallbackSignals && <div className="fallback-box">
                  {fallbackSignals.warnings.length > 0
                    ? <><strong>Rule-based signals detected offline:</strong><ul>{fallbackSignals.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul></>
                    : <p>Basic offline checks found nothing specific. That does not mean it is safe. Try again, or call <strong>1930</strong> if you feel pressured.</p>}
                  <p>Verified help: Call <strong>1930</strong> or visit <a href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">cybercrime.gov.in</a>.</p>
                </div>}
              </div></div>}
              <div className="form-actions"><button type="submit" className="primary-button" disabled={busy}>{busy ? <Loader2 className="spin" size={19}/> : <ShieldCheck size={19}/>} {busy ? "Looking for warning signs…" : "Check for warning signs"}</button>
                {(text || upload || result || busy) && <button type="button" className="clear-button" onClick={busy ? invalidate : reset}>{busy ? "Cancel" : "Clear"}</button>}</div>
              <p className="form-footnote">A thoughtful second opinion. Never a guarantee of safety.</p>
            </form>
          </section>

          {result && <section className={"result card " + result.level} ref={resultRef} tabIndex={-1} aria-labelledby="result-heading">
            <div className="result-topline"><span className="result-label">{demo ? "ILLUSTRATIVE EXAMPLE" : "YOUR CHECK"}</span><span className="risk-pill">{result.level === "high" ? "Strong warning signs" : result.level === "caution" ? "Needs verification" : "Limited evidence"}</span></div>
            {demo && <p className="demo-banner">This is a prepared walkthrough, not live AI analysis. Checking your own content requires a connected Gemini API key.</p>}
            {signals && signals.piiMaskedCount > 0 && <p className="masked-banner"><LockKeyhole size={14}/> Masked {signals.piiMaskedCount} sensitive detail{signals.piiMaskedCount > 1 ? "s" : ""} before AI analysis.</p>}
            <h2 id="result-heading">{result.title}</h2><p className="result-summary">{result.summary}</p>
            <div className="next-action"><Hand size={23}/><div><h3>Your next safe step</h3><p>{result.immediateAction}</p></div></div>
            {signals && signals.urls.length > 0 && <div className="signal-box"><h3><Link2 size={16}/> Link safety check (never clicked or fetched)</h3>{signals.urls.map((item, i) => <div className={"url-finding " + item.risk} key={i}><strong>{item.host || item.url}</strong>{item.flags.length > 0 ? <ul>{item.flags.map((f, j) => <li key={j}>{f}</li>)}</ul> : <p>No structural link tricks spotted, though an unfamiliar domain still needs independent verification.</p>}</div>)}</div>}
            {result.evidence.length > 0 && <div className="evidence-section"><h3>What stands out</h3>{result.evidence.map((item, i) => <article className="evidence-item" key={i}><span className="evidence-marker"><AlertTriangle size={16}/></span><div><h4>{item.tactic}</h4><blockquote>“{item.quote}”</blockquote><p>{item.explanation}</p></div></article>)}</div>}
            {result.timeline.length > 1 && <div className="timeline"><h3>How the pressure builds</h3>{result.timeline.map((item, i) => <div key={i}><span>{i + 1}</span><p><strong>{item.label}</strong><br/>“{item.quote}”</p></div>)}</div>}
            <div className="steps-section"><h3>Take it one step at a time</h3><ol>{result.steps.map((step, i) => <li key={i}>{step}</li>)}</ol></div>
            {result.question && !demo && <form className="followup" onSubmit={e => { e.preventDefault(); void analyze(true); }}><label htmlFor="context"><CircleHelp size={17}/>{result.question}</label><textarea id="context" maxLength={2000} rows={2} value={context} onChange={e => setContext(e.target.value)} placeholder="Add context, without sharing sensitive information…"/><button className="secondary-button" disabled={busy || !context.trim()}>Update my check</button></form>}
            {result.extractedText && <details className="extracted"><summary>Text read from your screenshot <ChevronDown size={16}/></summary><p>{result.extractedText}</p><span>Check this transcription for mistakes before relying on the result.</span></details>}
            <div className="helplines-box"><h3><PhoneCall size={15}/> Verified reporting &amp; help channels</h3><ul>{(signals?.verifiedHelplines ?? VERIFIED_HELPLINES).map(h => <li key={h.name}><a href={h.url} target="_blank" rel="noreferrer">{h.name}</a> — <span>{h.contact}</span></li>)}</ul></div>
            <div className="uncertainty"><CircleHelp size={17}/><p>{result.uncertainty}</p></div>
            <div className="result-actions">
              <button type="button" className="secondary-button" onClick={copyResult}><Copy size={16}/>Copy next steps</button>
              {ttsSupported && <button type="button" className="secondary-button" onClick={() => speakText([result.title, result.immediateAction, ...result.steps].join(". "))}>{speaking ? <VolumeX size={16}/> : <Volume2 size={16}/>}{speaking ? "Stop reading" : "Read aloud"}</button>}
              <button type="button" className="text-button" onClick={reset}>Start a new check</button>
            </div>
            <div className="feedback-row">
              <span>Was this check clear and helpful?</span>
              <div>
                <button type="button" className={"feedback-btn" + (feedback === "yes" ? " selected" : "")} onClick={() => void sendFeedback(true)} aria-pressed={feedback === "yes"}><ThumbsUp size={14}/> Yes</button>
                <button type="button" className={"feedback-btn" + (feedback === "no" ? " selected" : "")} onClick={() => void sendFeedback(false)} aria-pressed={feedback === "no"}><ThumbsDown size={14}/> Needs work</button>
              </div>
            </div>
          </section>}
        </div>

        <aside className="side-column">
          <section className="pause-card"><span className="pause-icon"><Hand size={27}/></span><span className="small-label">FEELING RUSHED?</span><h2>You’re allowed<br/>to take a moment.</h2><p>If someone is threatening you, asking for money, or telling you to keep a secret, you don’t have to decide right now.</p><button className="pause-button" onClick={openPause}>Help me pause</button><span className="pause-footnote">Practical guidance. No upload needed.</span></section>
          <section className="reassurance"><div><span className="reassurance-icon"><LockKeyhole size={19}/></span><div><h3>Your story stays yours</h3><p>No account or saved check history. You choose what to share.</p><button className="text-button" onClick={() => setModal("privacy")}>How we handle your data</button></div></div><div><span className="reassurance-icon"><HeartHandshake size={20}/></span><div><h3>For you. For your people.</h3><p>Check a message for yourself, a parent, a friend, or anyone who needs a second look.</p></div></div></section>
          <div className="quiet-note"><ShieldCheck size={33}/><p>Scams can happen to anyone.<br/><strong>Asking for a second look is a smart move.</strong></p></div>
        </aside>
      </div>

      <section className="examples-section" aria-labelledby="examples-heading"><div className="examples-heading"><div><span className="small-label">A SAFE PLACE TO START</span><h2 id="examples-heading">See what a check looks like</h2></div><p>Prepared examples. No personal information needed.</p></div>
        <div className="examples-grid">{examples.map((example, i) => <button className="example-card" key={example.name} onClick={() => loadExample(i)}><span className={"example-symbol example-" + i}>{i === 0 ? <ShieldCheck size={21}/> : i === 1 ? <HeartHandshake size={21}/> : i === 2 ? <FileText size={21}/> : <MessageSquareText size={21}/>}</span><span className="example-category">{example.category}</span><strong>{example.name}</strong><span className="example-link">Explore example <span aria-hidden="true">+</span></span></button>)}</div>
      </section>

      <section className="bottom-strip"><ShieldCheck size={22}/><p><strong>Pause. Check. Choose.</strong> A little clarity before your next move.</p></section>
    </main>
    <footer><Link href="/" className="footer-brand">PauseFirst</Link><p>Built for people, not just suspicious messages.</p><button type="button" onClick={() => setModal("privacy")}>Privacy</button><a href="https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2024-0050&pageid=PUBVLNOTES02" target="_blank" rel="noreferrer">Scam awareness · CERT-In</a></footer>
    {notice && <div className="toast" role="status">{notice}</div>}
    <dialog ref={dialog} onCancel={() => setModal(null)} onClick={e => { if (e.target === dialog.current) setModal(null); }}>
      <div className="modal-body"><button className="close-modal" onClick={() => setModal(null)} aria-label="Close dialog"><X size={21}/></button>
        {modal === "pause" && <><span className="modal-icon"><Hand size={27}/></span><span className="small-label">LET’S SLOW THINGS DOWN</span><h2>You can take a pause.</h2><p className="modal-intro">You don’t need to prove anything or make a payment while someone is pressuring you.</p>
          {situation === null ? <><h3>What is happening right now?</h3><div className="situation-options">{situations.map((s, i) => <button key={s.name} onClick={() => setSituation(i)}>{s.name}<span aria-hidden="true">+</span></button>)}</div></> :
          <><div className="pause-advice"><h3>{situations[situation].advice}</h3></div><ol className="pause-steps">{situations[situation].steps.map(s => <li key={s}>{s}</li>)}</ol>
            {ttsSupported && <button type="button" className="secondary-button pause-read" onClick={() => speakText([situations[situation].advice, ...situations[situation].steps].join(". "), "en-IN")}>{speaking ? <VolumeX size={15}/> : <Volume2 size={15}/>}{speaking ? "Stop reading" : "Read guidance aloud"}</button>}
            {situation === 3 && <p className="report-note">In India, call <strong>1930</strong> or report at the <a href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">National Cyber Crime Reporting Portal</a>, or report scam calls/SMS at <a href="https://sancharsaathi.gov.in/" target="_blank" rel="noreferrer">Chakshu (Sanchar Saathi)</a>.</p>}
            <button type="button" className="text-button" onClick={() => { stopSpeaking(); setSituation(null); }}>Choose a different situation</button></>}
          <div className="modal-bottom"><HeartHandshake size={19}/><span>Reach out to someone you trust. You don’t have to handle this alone.</span></div></>}
        {modal === "privacy" && <><span className="modal-icon"><LockKeyhole size={27}/></span><h2>You choose what to share.</h2><p className="modal-intro">Here’s what happens when you use PauseFirst.</p><div className="info-list"><section><h3>When you run a check</h3><p>Your message, screenshot (with EXIF metadata stripped on your device), and follow-up context are sent through our server to Google Gemini. Note: under Google’s Gemini API terms, free-tier keys may allow Google to review/improve products using submitted data, whereas paid API billing excludes training.</p></section><section><h3>No saved check history</h3><p>This app does not store submissions in a database, browser storage, or application logs. Shared URLs from mobile Share Target are cleared from the browser address bar immediately on load.</p></section><section><h3>Voice &amp; screenshot limits</h3><p>Optional voice dictation uses your browser’s built-in speech service (which in Chrome sends audio to Google). Text auto-masking does not mask text inside screenshots—crop or blur private details first.</p></section><section><h3>Examples and pause guidance</h3><p>Prepared examples, link safety inspection, and Help me pause run locally without sending content to an AI provider.</p></section></div><a className="policy-link" href="https://ai.google.dev/gemini-api/terms" target="_blank" rel="noreferrer">Read Google’s Gemini API terms</a></>}
        {modal === "how" && <><span className="modal-icon"><ScanLine size={27}/></span><h2>A second look, in three steps.</h2><div className="info-list"><section><h3>1. Share what happened</h3><p>Paste a message, upload a screenshot, or describe a call. Remove sensitive details first.</p></section><section><h3>2. Understand the warning signs</h3><p>When connected, Gemini examines the content for pressure, impersonation, secrecy, and risky requests. We show the phrases behind the assessment.</p></section><section><h3>3. Choose your next step</h3><p>Get practical guidance and, when useful, a follow-up question. You stay in control of what happens next.</p></section></div><div className="modal-bottom"><CircleHelp size={19}/><span>AI can make mistakes. PauseFirst cannot verify identities, inspect accounts, detect cloned voices, or block payments.</span></div><button className="primary-button" onClick={() => { setModal(null); document.getElementById("checker")?.scrollIntoView({ behavior: "smooth" }); }}>Check a message</button></>}
      </div>
    </dialog>
  </div>;
}


