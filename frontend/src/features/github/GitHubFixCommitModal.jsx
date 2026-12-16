import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, ExternalLink, GitBranch, GitCommit, Loader2, LockKeyhole, ShieldCheck, X } from "lucide-react";
import { githubApi } from "./githubApi";
import "./githubIntegration.css";

export default function GitHubFixCommitModal({ assessmentId, proposal, source, onClose, onCommitted }) {
  const [submitting, setSubmitting] = useState(false);
  const [statusLoading, setStatusLoading] = useState(true);
  const [commitStatus, setCommitStatus] = useState("UNKNOWN");
  const [confirmedInspection, setConfirmedInspection] = useState(false);
  const [reconciling, setReconciling] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [showCommitCelebration, setShowCommitCelebration] = useState(false);
  const celebrationTimerRef = useRef(null);
  const onCommittedRef = useRef(onCommitted);

  useEffect(() => { onCommittedRef.current = onCommitted; }, [onCommitted]);

  useEffect(() => () => {
    if (celebrationTimerRef.current) window.clearTimeout(celebrationTimerRef.current);
  }, []);

  const refreshCommitStatus = useCallback(async (celebrate = false) => {
    if (!assessmentId || !proposal?.proposal_id) return;
    setStatusLoading(true);
    setError("");
    try {
      const payload = await githubApi(`/arena/github/assessments/${encodeURIComponent(assessmentId)}/fix-proposals/${encodeURIComponent(proposal.proposal_id)}/commit-status`);
      setCommitStatus(payload.status || "UNKNOWN");
      if (payload.status === "COMMITTED") {
        const completed = { ...payload, repository: source?.full_name || `${source?.owner || ""}/${source?.repo || ""}`, status: "COMMITTED_TO_BRANCH", default_branch_modified: false, verification_status: "NOT_VERIFIED" };
        setResult(completed);
        if (typeof onCommittedRef.current === "function") onCommittedRef.current(completed);
        if (celebrate) {
          setShowCommitCelebration(true);
          if (celebrationTimerRef.current) window.clearTimeout(celebrationTimerRef.current);
          celebrationTimerRef.current = window.setTimeout(() => {
            setShowCommitCelebration(false);
            celebrationTimerRef.current = null;
          }, 2600);
        }
      }
      return payload;
    } catch (err) {
      setError(err.message || "Could not retrieve the prior commit status. Reconnect GitHub if authorization expired.");
    } finally {
      setStatusLoading(false);
    }
  }, [assessmentId, proposal?.proposal_id, source?.full_name, source?.owner, source?.repo]);

  useEffect(() => { refreshCommitStatus(); }, [refreshCommitStatus]);

  const allowRetryAfterInspection = async () => {
    if (!confirmedInspection || reconciling) return;
    setReconciling(true);
    setError("");
    try {
      await githubApi(`/arena/github/assessments/${encodeURIComponent(assessmentId)}/fix-proposals/${encodeURIComponent(proposal.proposal_id)}/retry-after-inspection`, {
        method: "POST",
        body: JSON.stringify({ confirmed_no_commit: true }),
      });
      setCommitStatus("FAILED");
      setConfirmedInspection(false);
      setError("");
    } catch (err) {
      setError(err.message || "Could not safely reset the ambiguous commit attempt.");
    } finally {
      setReconciling(false);
    }
  };

  const commitFix = async () => {
    if (!assessmentId || !proposal?.proposal_id || submitting || result || statusLoading || commitStatus === "IN_PROGRESS" || commitStatus === "NEEDS_RECONCILIATION") return;
    setSubmitting(true);
    setError("");
    try {
      const payload = await githubApi(`/arena/github/assessments/${encodeURIComponent(assessmentId)}/fix-proposals/${encodeURIComponent(proposal.proposal_id)}/commit`, {
        method: "POST",
        body: JSON.stringify({ accepted: true }),
      });
      // Only celebrate after the API has returned a real commit SHA.
      if (!payload?.commit_sha || !payload?.branch) {
        throw new Error("GitHub did not return a confirmed branch and commit SHA. Refresh commit status before retrying.");
      }
      setResult(payload);
      setCommitStatus("COMMITTED");
      setShowCommitCelebration(true);
      if (typeof onCommittedRef.current === "function") onCommittedRef.current(payload);
      if (celebrationTimerRef.current) window.clearTimeout(celebrationTimerRef.current);
      celebrationTimerRef.current = window.setTimeout(() => {
        setShowCommitCelebration(false);
        celebrationTimerRef.current = null;
      }, 2600);
    } catch (err) {
      const latestStatus = await refreshCommitStatus(true);
      if (latestStatus?.status === "COMMITTED") {
        setError("");
      } else {
        setError(err.message || "GitHub did not confirm the commit. Check the branch list before retrying.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <>
    <style>{`
      .arena-gh-commit-celebration{position:fixed;inset:0;z-index:10050;display:grid;place-items:center;overflow:hidden;background:rgba(5,10,20,.58);backdrop-filter:blur(9px);-webkit-backdrop-filter:blur(9px);animation:arenaGhFadeIn .22s ease-out both}
      .arena-gh-celebration-grid{position:absolute;inset:-30%;opacity:.24;background-image:linear-gradient(rgba(95,220,190,.12) 1px,transparent 1px),linear-gradient(90deg,rgba(95,220,190,.12) 1px,transparent 1px);background-size:42px 42px;transform:perspective(500px) rotateX(58deg) scale(1.4);animation:arenaGhGridMove 2.6s linear infinite}
      .arena-gh-celebration-card{position:relative;width:min(480px,calc(100vw - 36px));padding:38px 34px 30px;border:1px solid rgba(129,239,210,.36);border-radius:24px;text-align:center;color:#eafff8;background:linear-gradient(145deg,rgba(15,35,43,.94),rgba(9,18,31,.94));box-shadow:0 28px 100px rgba(0,0,0,.48),0 0 70px rgba(69,220,177,.13);animation:arenaGhCardIn .42s cubic-bezier(.2,.85,.2,1) both}
      .arena-gh-celebration-check{width:82px;height:82px;margin:0 auto 18px;display:grid;place-items:center;border:1px solid rgba(114,244,203,.5);border-radius:50%;color:#75f0c5;background:rgba(70,220,177,.1);box-shadow:0 0 0 10px rgba(70,220,177,.045),0 0 45px rgba(70,220,177,.22);animation:arenaGhCheckPop .55s .12s cubic-bezier(.16,1,.3,1) both}
      .arena-gh-celebration-kicker{font-size:10px;letter-spacing:.22em;font-weight:800;color:#7ee9c7}.arena-gh-celebration-card h2{margin:9px 0 10px;font-size:clamp(22px,4vw,30px);letter-spacing:.06em;color:#f3fffb}.arena-gh-celebration-card p{max-width:350px;margin:0 auto 20px;color:rgba(225,245,239,.72);font-size:13px;line-height:1.65}
      .arena-gh-celebration-meta{display:inline-flex;align-items:center;gap:9px;max-width:100%;padding:10px 14px;border:1px solid rgba(126,233,199,.22);border-radius:12px;background:rgba(255,255,255,.045);color:#c8f9e9;font-size:12px}.arena-gh-celebration-meta span{overflow-wrap:anywhere}
      .arena-gh-celebration-progress{height:2px;margin:28px auto 0;max-width:250px;overflow:hidden;background:rgba(255,255,255,.12);border-radius:10px}.arena-gh-celebration-progress span{display:block;height:100%;width:100%;transform-origin:left;background:#76eac4;animation:arenaGhProgress 2.6s linear both}
      .arena-gh-celebration-orbit{position:absolute;inset:-34px;pointer-events:none}.arena-gh-celebration-orbit span{position:absolute;width:6px;height:6px;border-radius:50%;background:#78e9c5;box-shadow:0 0 15px #78e9c5;animation:arenaGhOrbit 2.4s linear infinite}.arena-gh-celebration-orbit span:nth-child(1){left:10%;top:25%}.arena-gh-celebration-orbit span:nth-child(2){right:8%;top:58%;animation-delay:-.8s}.arena-gh-celebration-orbit span:nth-child(3){left:52%;bottom:2%;animation-delay:-1.5s}
      @keyframes arenaGhFadeIn{from{opacity:0}to{opacity:1}}@keyframes arenaGhCardIn{from{opacity:0;transform:translateY(16px) scale(.97)}to{opacity:1;transform:translateY(0) scale(1)}}@keyframes arenaGhCheckPop{from{opacity:0;transform:scale(.45) rotate(-20deg)}to{opacity:1;transform:scale(1) rotate(0)}}@keyframes arenaGhProgress{from{transform:scaleX(1)}to{transform:scaleX(0)}}@keyframes arenaGhGridMove{from{background-position:0 0}to{background-position:0 42px}}@keyframes arenaGhOrbit{0%{transform:rotate(0) translateX(16px)}100%{transform:rotate(360deg) translateX(16px)}}
      @media(prefers-reduced-motion:reduce){.arena-gh-commit-celebration,.arena-gh-celebration-card,.arena-gh-celebration-check,.arena-gh-celebration-progress span,.arena-gh-celebration-grid,.arena-gh-celebration-orbit span{animation:none!important}}
    `}</style>
    <div className="arena-gh-modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !submitting && !showCommitCelebration) onClose(); }}>
      {showCommitCelebration && result && (
        <div className="arena-gh-commit-celebration" role="status" aria-live="assertive">
          <div className="arena-gh-celebration-grid" aria-hidden="true" />
          <div className="arena-gh-celebration-card">
            <div className="arena-gh-celebration-orbit" aria-hidden="true"><span /><span /><span /></div>
            <div className="arena-gh-celebration-check"><CheckCircle2 size={42} strokeWidth={1.8} /></div>
            <div className="arena-gh-celebration-kicker">GITHUB WRITE CONFIRMED</div>
            <h2>COMMITTED TO GITHUB</h2>
            <p>Your approved fix is now on its own branch. The default branch remains untouched.</p>
            <div className="arena-gh-celebration-meta"><GitBranch size={15}/><span>{result.branch}</span></div>
            <div className="arena-gh-celebration-progress"><span /></div>
          </div>
        </div>
      )}
      <section className="arena-gh-modal" role="dialog" aria-modal="true" aria-labelledby="arena-gh-commit-title">
        <div className="arena-gh-modal-top"><span className="arena-gh-modal-icon"><GitBranch size={22}/></span><button type="button" className="arena-gh-modal-close" disabled={submitting || showCommitCelebration} onClick={onClose} aria-label="Close commit consent"><X size={17}/></button></div>
        {result ? <>
          <div className="arena-gh-modal-eyebrow">COMMIT CREATED · REVIEW REQUIRED</div>
          <h2 id="arena-gh-commit-title">Your fix is on a new branch</h2>
          <p className="arena-gh-modal-intro">ARENA committed the proposed change to GitHub. The default branch was not modified, and the change is not verified.</p>
          <div className="arena-gh-commit-result"><CheckCircle2 size={20}/><div><strong>{result.repository}</strong><span><GitBranch size={13}/> {result.branch}</span><code>{result.commit_sha}</code></div></div>
          <div className="arena-gh-modal-actions"><button type="button" className="arena-gh-modal-secondary" onClick={onClose}>Done</button>{result.commit_url && <a className="arena-gh-modal-primary" href={result.commit_url} target="_blank" rel="noreferrer">Review commit on GitHub <ExternalLink size={15}/></a>}</div>
          <p className="arena-gh-modal-footnote">Create a pull request from this branch in GitHub after reviewing the diff and running your normal checks.</p>
        </> : <>
          <div className="arena-gh-modal-eyebrow">EXPLICIT APPROVAL REQUIRED</div>
          <h2 id="arena-gh-commit-title">Commit this controlled fix?</h2>
          <p className="arena-gh-modal-intro">Review the exact change and authorize ARENA to create a new Git branch and commit in the selected repository. ARENA uses the latest default-branch revision, while refusing to overwrite a file that changed since assessment.</p>
          <div className="arena-gh-modal-summary"><strong>{proposal?.title || "Controlled source fix"}</strong><span>{source?.full_name || `${source?.owner || ""}/${source?.repo || ""}`} · {proposal?.file}:{proposal?.line}</span><p>{proposal?.summary}</p></div>
          <div className="arena-gh-modal-diff"><div className="arena-gh-modal-diff-heading"><span>PROPOSED CHANGE</span><span>ONE LINE</span></div><div className="arena-gh-diff-line removed"><span>−</span><code>{proposal?.original_line}</code></div><div className="arena-gh-diff-line added"><span>+</span><code>{proposal?.proposed_line}</code></div></div>
          <div className="arena-gh-modal-terms"><strong><LockKeyhole size={15}/> What you are authorizing</strong><ul>
            <li>Create a new branch from the repository's latest default-branch HEAD at the moment you approve. The original assessment revision is retained for evidence, not used as the commit base.</li>
            <li>Commit only the displayed change to <code>{proposal?.file}</code>; do not write to the default branch.</li>
            <li>Do not merge, open a pull request, deploy, execute uploaded code, install dependencies, or run tests.</li>
            <li>Confirm the original uploaded snapshot and assessment evidence remain unchanged.</li>
            <li>Mark the commit as <strong>not verified</strong> until you review it and run your own checks.</li>
          </ul><div className="arena-gh-risk"><AlertTriangle size={16}/><span>{proposal?.risk_note || "Review the surrounding code and validate the proposed change before merging."}</span></div></div>
          {statusLoading && <div className="arena-gh-modal-status"><Loader2 className="arena-gh-spin" size={15}/> Checking whether this proposal has already been committed…</div>}
          {!statusLoading && commitStatus === "IN_PROGRESS" && <div className="arena-gh-modal-status is-warning"><AlertTriangle size={15}/><span>A previous commit attempt is still in progress. Do not start another commit until the status is refreshed.</span><button type="button" onClick={refreshCommitStatus}>Refresh status</button></div>}
          {!statusLoading && commitStatus === "NEEDS_RECONCILIATION" && <div className="arena-gh-reconcile"><div><AlertTriangle size={16}/><span>The previous GitHub response was ambiguous. Inspect the repository's branches and commits before retrying; a commit may already exist.</span></div><label><input type="checkbox" checked={confirmedInspection} onChange={(event) => setConfirmedInspection(event.target.checked)}/> I inspected GitHub and confirmed this proposal did not create a commit.</label><button type="button" disabled={!confirmedInspection || reconciling} onClick={allowRetryAfterInspection}>{reconciling ? <><Loader2 className="arena-gh-spin" size={14}/> Confirming…</> : "Confirm inspection & allow retry"}</button><button type="button" className="arena-gh-status-refresh" onClick={refreshCommitStatus}>Refresh status</button></div>}
          {error && <div className="arena-gh-modal-error"><AlertTriangle size={15}/>{error}</div>}
          <div className="arena-gh-modal-actions"><button type="button" className="arena-gh-modal-secondary" disabled={submitting} onClick={onClose}>Deny — do not commit</button><button type="button" className="arena-gh-modal-primary" disabled={submitting || statusLoading || commitStatus === "IN_PROGRESS" || commitStatus === "NEEDS_RECONCILIATION"} onClick={commitFix}>{submitting ? <><Loader2 className="arena-gh-spin" size={15}/> Creating branch & commit…</> : <><GitCommit size={16}/> Accept & commit to new branch</>}</button></div>
          <p className="arena-gh-modal-footnote">Nothing is committed until you press Accept. Closing or denying this dialog makes no repository changes.</p>
        </>}
      </section>
    </div>
    </>
  );
}