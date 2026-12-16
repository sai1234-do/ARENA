import { API_BASE_URL } from "../../config/api.js";
import { useMemo, useState } from "react";
import {
  ArrowLeft, ArrowRight, Bot, Check, ChevronRight, CircleHelp,
  LockKeyhole, MessageSquareText, ShieldCheck, Sparkles,
} from "lucide-react";
import "./arenaWelcome.css";

const API_URL = API_BASE_URL;
const INITIAL_MESSAGES = [
  { from: "arena", text: "Welcome to ARENA Engineering Intelligence.", sub: "I’ll help you set up your workspace. A few quick details, one step at a time." },
];
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const WORKSPACE_INVITE_TOKEN = new URLSearchParams(window.location.search).get("invite");

async function authRequest(path, body) {
  let response;
  try {
    response = await fetch(`${API_URL}/arena/auth/${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("ARENA could not reach the account service. Check that the API is running and try again.");
  }
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = payload.detail;
    if (Array.isArray(detail)) throw new Error(detail.map((item) => item.msg).join(" "));
    throw new Error(detail || `Account request failed (${response.status}).`);
  }
  return payload;
}

export default function ArenaWelcome({ onComplete }) {
  const [mode, setMode] = useState("welcome");
  const [step, setStep] = useState(0);
  const [values, setValues] = useState({ name: "", email: "", workspace: "", password: "", confirmPassword: "" });
  const [draft, setDraft] = useState("");
  const [messages, setMessages] = useState(INITIAL_MESSAGES);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [signin, setSignin] = useState({ email: "", password: "" });
  const [authResult, setAuthResult] = useState(null);

  const questions = useMemo(() => [
    { key: "name", title: "What should I call you?", hint: "Your name", placeholder: "e.g. Sai", type: "text", validate: (v) => v.trim().length >= 2 ? "" : "Please enter at least 2 characters." },
    { key: "email", title: "What’s your work email?", hint: "Work email", placeholder: "you@company.com", type: "email", validate: (v) => EMAIL_PATTERN.test(v.trim()) ? "" : "Enter a valid email address." },
    { key: "workspace", title: "What should we call your workspace?", hint: "Workspace name", placeholder: "e.g. Acme Engineering", type: "text", validate: (v) => v.trim().length >= 2 ? "" : "Please enter a workspace name." },
    { key: "password", title: "Create a password for your ARENA account.", hint: "Create password", placeholder: "At least 12 characters", type: "password", validate: (v) => v.length >= 12 && /[a-z]/.test(v) && /[A-Z]/.test(v) && /\d/.test(v) ? "" : "Use 12+ characters with uppercase, lowercase and a number." },
    { key: "confirmPassword", title: "Confirm your password to finish account setup.", hint: "Confirm password", placeholder: "Re-enter your password", type: "password", validate: (v, current) => v === current.password ? "" : "Those passwords don't match. Try again." },
  ], []);

  const addMessage = (next) => setMessages((current) => [...current, ...next]);
  const startOnboarding = () => {
    setMode("onboarding"); setStep(0); setDraft(""); setError(""); setBusy(false);
    setValues({ name: "", email: "", workspace: "", password: "", confirmPassword: "" });
    setMessages([...INITIAL_MESSAGES, { from: "arena", text: "Let’s create your workspace.", sub: questions[0].title }]);
  };

  const submitAnswer = async (event) => {
    event.preventDefault();
    const question = questions[step];
    const value = question.type === "password" ? draft : draft.trim();
    const validation = question.validate(value, values);
    if (validation) { setError(validation); return; }
    setError("");
    const nextValues = { ...values, [question.key]: value };
    setValues(nextValues);
    addMessage([{ from: "you", text: question.type === "password" ? "••••••••••••" : value }]);
    setDraft("");

    if (step < questions.length - 1) {
      const nextStep = step + 1;
      setStep(nextStep);
      addMessage([{ from: "arena", text: ["Nice to meet you.", "Got it.", "Your workspace is taking shape.", "Strong start." ][step], sub: questions[nextStep].title }]);
      return;
    }

    await completeRegistration(nextValues);
  };

  const completeRegistration = async (accountValues = values) => {
    setBusy(true);
    setError("");
    try {
      const result = await authRequest("register", {
        full_name: accountValues.name,
        email: accountValues.email,
        workspace_name: accountValues.workspace,
        password: accountValues.password,
        ...(WORKSPACE_INVITE_TOKEN ? { invite_token: WORKSPACE_INVITE_TOKEN } : {}),
      });
      setAuthResult(result);
      if (WORKSPACE_INVITE_TOKEN) window.history.replaceState({}, document.title, window.location.pathname);
      setMode("complete");
      addMessage([{ from: "arena", text: "Your ARENA account is ready.", sub: "Your account and workspace have been created successfully." }]);
    } catch (requestError) {
      // Keep all answers in component state and restore the masked confirmation
      // value so the user can edit it if needed. Never add passwords to chat.
      setDraft(accountValues.confirmPassword || "");
      setError(requestError.message || "We couldn't create your account. Please try again.");
      addMessage([{ from: "arena", text: "I couldn't complete account creation.", sub: "Your details are saved. You can retry or review them below." }]);
    } finally {
      setBusy(false);
    }
  };

  const goBack = () => {
    if (step === 0) { setMode("welcome"); setMessages(INITIAL_MESSAGES); return; }
    setStep((current) => current - 1);
    setDraft(values[questions[step - 1].key]);
    setMessages((current) => current.slice(0, -2));
    setError("");
  };

  const submitSignin = async (event) => {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const result = await authRequest("login", signin);
      onComplete(result);
    } catch (requestError) { setError(requestError.message); }
    finally { setBusy(false); }
  };

  return (
    <main className="arena-welcome-page">
      <div className="arena-welcome-noise" aria-hidden="true" />
      <header className="arena-welcome-header">
        <a className="arena-welcome-brand" href="#top" onClick={(e) => e.preventDefault()} aria-label="ARENA home">
          <span className="arena-brand-symbol"><ShieldCheck size={21} strokeWidth={2.1} /></span>
          <span><strong>ARENA</strong><small>ENGINEERING INTELLIGENCE</small></span>
        </a>
        <div className="arena-header-trust"><span className="arena-trust-dot" /> ENGINEERING, WITH EVIDENCE</div>
      </header>

      <section className="arena-welcome-layout" id="top">
        <div className="arena-welcome-copy">
          <div className="arena-welcome-kicker"><span /> AUTONOMOUS SECURITY INTELLIGENCE</div>
          <h1>Know your risks.<br /><span>Own your resilience.</span></h1>
          <p className="arena-welcome-description">ARENA helps engineering teams investigate security risks, understand their impact, and move from findings to evidence-backed action.</p>
          <div className="arena-welcome-capabilities">
            <div><span className="arena-cap-icon"><MessageSquareText size={17} /></span><span><strong>Understand the why</strong><small>Clear reasoning behind every finding.</small></span></div>
            <div><span className="arena-cap-icon"><ShieldCheck size={17} /></span><span><strong>Validate what matters</strong><small>Evidence before confidence.</small></span></div>
            <div><span className="arena-cap-icon"><Sparkles size={17} /></span><span><strong>Move toward resolution</strong><small>Actionable guidance, with human control.</small></span></div>
          </div>
          <div className="arena-welcome-footnote"><LockKeyhole size={13} /> Your engineering workflow, designed around control and clarity.</div>
        </div>

        <div className="arena-phone-stage">
          <div className="arena-phone-glow" aria-hidden="true" />
          <div className="arena-phone" aria-label="ARENA interactive onboarding">
            <div className="arena-phone-island" />
            <div className="arena-phone-topbar"><span>9:41</span><span className="arena-phone-status"><i /><i /><i /></span></div>
            <div className="arena-chat-header">
              <span className="arena-chat-avatar"><Bot size={20} /></span>
              <span><strong>ARENA assistant</strong><small><i /> Here to help you get started</small></span>
              <span className="arena-chat-help"><CircleHelp size={17} /></span>
            </div>

            {mode === "welcome" && <div className="arena-chat-welcome">
              <div className="arena-chat-orb"><ShieldCheck size={31} /></div>
              <span className="arena-chat-overline">ENGINEERING INTELLIGENCE</span>
              <h2>Welcome to<br />ARENA.</h2>
              <p>Your engineering security workspace starts with a conversation.</p>
              <button className="arena-chat-primary" onClick={startOnboarding}>Get started <ArrowRight size={16} /></button>
              <button className="arena-chat-secondary" onClick={() => { setMode("signin"); setError(""); }}>I already have an account <ChevronRight size={15} /></button>
              <div className="arena-chat-safe"><LockKeyhole size={12} /> Secure workspace experience</div>
            </div>}

            {mode === "signin" && <div className="arena-chat-form-view">
              <button className="arena-chat-back" onClick={() => { setMode("welcome"); setError(""); }}><ArrowLeft size={14} /> Back</button>
              <span className="arena-chat-overline">WELCOME BACK</span><h2>Sign in to<br />your workspace.</h2>
              <form onSubmit={submitSignin}>
                <label>Email address<input type="email" placeholder="you@company.com" autoComplete="email" value={signin.email} onChange={(e) => setSignin((v) => ({ ...v, email: e.target.value }))} required /></label>
                <label>Password<input type="password" placeholder="Enter your password" autoComplete="current-password" value={signin.password} onChange={(e) => setSignin((v) => ({ ...v, password: e.target.value }))} required /></label>
                {error && <p className="arena-chat-error" role="alert">{error}</p>}
                <button className="arena-chat-primary" type="submit" disabled={busy}>{busy ? "Signing in…" : "Continue"} {!busy && <ArrowRight size={16} />}</button>
              </form>
              <button className="arena-chat-secondary" onClick={startOnboarding}>New to ARENA? Get started <ChevronRight size={15} /></button>
            </div>}

            {mode === "onboarding" && <div className="arena-chat-flow">
              <div className="arena-chat-progress"><span style={{ width: `${((step + 1) / questions.length) * 100}%` }} /></div>
              <div className="arena-chat-step-label">ACCOUNT SETUP <span>{step + 1} / {questions.length}</span></div>
              <div className="arena-chat-messages" aria-live="polite">
                {messages.map((message, index) => <div className={`arena-message ${message.from}`} key={`${index}-${message.text}`}>
                  {message.from === "arena" && <span className="arena-message-avatar"><Bot size={14} /></span>}
                  <div className="arena-message-bubble"><p>{message.text}</p>{message.sub && <small>{message.sub}</small>}</div>
                </div>)}
              </div>
              <form className="arena-chat-input-form" onSubmit={submitAnswer}>
                <label className="arena-chat-input-label" htmlFor="arena-onboarding-answer">{questions[step].hint}</label>
                <div className="arena-chat-input-wrap"><input id="arena-onboarding-answer" type={questions[step].type} value={draft} onChange={(e) => { setDraft(e.target.value); setError(""); }} placeholder={questions[step].placeholder} autoComplete={questions[step].key === "email" ? "email" : questions[step].type === "password" ? "new-password" : "off"} autoFocus disabled={busy} /><button type="submit" aria-label="Send answer" disabled={busy}>{busy ? "…" : <ArrowRight size={17} />}</button></div>
                {error && <p className="arena-chat-error" role="alert">{error}</p>}
                {error && step === questions.length - 1 && <div className="arena-chat-recovery-actions">
                  <button className="arena-chat-primary" type="button" onClick={() => completeRegistration()} disabled={busy}>{busy ? "Retrying…" : "Retry account creation"} {!busy && <ArrowRight size={16} />}</button>
                  <button className="arena-chat-secondary" type="button" onClick={() => { setStep(3); setDraft(values.password); setError(""); }} disabled={busy}><ArrowLeft size={14} /> Edit password</button>
                  <button className="arena-chat-secondary" type="button" onClick={() => { setSignin((current) => ({ ...current, email: values.email })); setMode("signin"); setError(""); }} disabled={busy}>Already have an account? Sign in <ChevronRight size={15} /></button>
                </div>}
                <div className="arena-chat-form-bottom"><button type="button" onClick={goBack} disabled={busy}><ArrowLeft size={13} /> Back</button><span>Passwords are never displayed in the conversation.</span></div>
              </form>
            </div>}

            {mode === "complete" && <div className="arena-chat-complete">
              <span className="arena-complete-icon"><Check size={28} /></span><span className="arena-chat-overline">ACCOUNT CREATED</span><h2>Welcome to<br />ARENA, {values.name.split(" ")[0]}.</h2>
              <div className="arena-profile-summary"><div><small>EMAIL</small><strong>{authResult?.user?.email || values.email}</strong></div><div><small>WORKSPACE</small><strong>{authResult?.user?.workspace_name || values.workspace}</strong></div></div>
              <p className="arena-complete-note">Your account is ready. Your session is active for this browser tab.</p>
              <button className="arena-chat-primary" onClick={() => onComplete(authResult)}>Enter ARENA <ArrowRight size={16} /></button>
              <button className="arena-chat-secondary" onClick={() => { setMode("welcome"); setMessages(INITIAL_MESSAGES); setStep(0); }}>Back to welcome</button>
            </div>}
            <div className="arena-phone-bottom"><span /><span /><span /></div>
          </div>
          <div className="arena-phone-caption"><span className="arena-caption-pulse" /> INTERACTIVE ACCOUNT SETUP <span>·</span> CONNECTED TO ARENA</div>
        </div>
      </section>
      <footer className="arena-welcome-footer"><span>© {new Date().getFullYear()} ARENA</span><span>ENGINEERING INTELLIGENCE</span><span>BUILT FOR TEAMS THAT SHIP WITH CONFIDENCE</span></footer>
    </main>
  );
}
