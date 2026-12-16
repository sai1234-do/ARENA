
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ExternalLink,
  GitBranch,
  GitCommit,
  Loader2,
  LockKeyhole,
  LogOut,
  RefreshCw,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import { beginGitHubAuthorization, githubApi } from "./githubApi";
import UploadExperience from "../../UploadExperience";
import "./githubIntegration.css";

const PAGE_SIZE = 50;

export default function GitHubSourcePanel({
  center,
  onAssessmentStarted,
  workspaceUsage,
  disabled = false,
}) {
  const [connection, setConnection] = useState({
    configured: true,
    connected: false,
  });
  const [connectionLoading, setConnectionLoading] = useState(true);
  const [repositories, setRepositories] = useState([]);
  const [search, setSearch] = useState("");
  const [repositoryPage, setRepositoryPage] = useState(1);
  const [repositoriesMore, setRepositoriesMore] = useState(false);
  const [selectedRepo, setSelectedRepo] = useState("");
  const [branches, setBranches] = useState([]);
  const [selectedBranch, setSelectedBranch] = useState("");
  const [branchesMore, setBranchesMore] = useState(false);
  const [branchPage, setBranchPage] = useState(1);
  const [commits, setCommits] = useState([]);
  const [selectedCommit, setSelectedCommit] = useState("");
  const [commitsMore, setCommitsMore] = useState(false);
  const [commitPage, setCommitPage] = useState(1);
  const [loading, setLoading] = useState({
    repositories: false,
    branches: false,
    commits: false,
    start: false,
  });
  const [error, setError] = useState("");
  const [notice, setNotice] = useState(() => {
    const result = new URLSearchParams(window.location.search).get("github");
    if (result === "connected") return "GitHub authorization connected successfully.";
    if (result) return "GitHub authorization did not complete. Try connecting again.";
    return "";
  });

  const chosenRepo = useMemo(
    () => repositories.find((repo) => repo.full_name === selectedRepo),
    [repositories, selectedRepo]
  );
  const repoSizeBytes =
    chosenRepo?.size !== undefined && chosenRepo?.size !== null &&
    Number.isFinite(Number(chosenRepo.size))
      ? Number(chosenRepo.size) * 1024
      : null;
  const repoExceedsQuota = Boolean(
    workspaceUsage &&
    repoSizeBytes !== null &&
    !workspaceUsage.loading &&
    repoSizeBytes > workspaceUsage.remainingBytes
  );

  const visibleRepositories = useMemo(() => {
    const query = search.trim().toLowerCase();

    const filtered = repositories.filter((repo) =>
      `${repo.full_name} ${repo.description || ""}`
        .toLowerCase()
        .includes(query)
    );

    return chosenRepo &&
      !filtered.some((repo) => repo.full_name === chosenRepo.full_name)
      ? [chosenRepo, ...filtered]
      : filtered;
  }, [repositories, search, chosenRepo]);

  const selectedCommitObject = useMemo(
    () => commits.find((commit) => commit.sha === selectedCommit),
    [commits, selectedCommit]
  );

  const loadRepositories = useCallback(
    async ({ page = 1, query = "", append = false } = {}) => {
      setLoading((value) => ({ ...value, repositories: true }));
      setError("");

      try {
        const params = new URLSearchParams({
          page: String(page),
          per_page: String(PAGE_SIZE),
        });

        if (query.trim()) {
          params.set("q", query.trim());
        }

        const payload = await githubApi(
          `/arena/github/repos?${params.toString()}`
        );

        const incoming = Array.isArray(payload.repositories)
          ? payload.repositories
          : [];

        setRepositories((previous) => {
          const merged = append ? [...previous, ...incoming] : incoming;

          return Array.from(
            new Map(merged.map((item) => [item.full_name, item])).values()
          );
        });

        setRepositoryPage(page);
        setRepositoriesMore(Boolean(payload.has_more));
      } catch (err) {
        setError(
          err.message ||
            "Could not load repositories accessible to this GitHub authorization."
        );
      } finally {
        setLoading((value) => ({ ...value, repositories: false }));
      }
    },
    []
  );

  const refreshConnection = useCallback(async () => {
    setConnectionLoading(true);

    try {
      const payload = await githubApi("/arena/github/status");
      setConnection(payload);

      if (payload.connected) {
        await loadRepositories({ page: 1, query: "", append: false });
      } else {
        setRepositories([]);
        setSelectedRepo("");
        setBranches([]);
        setSelectedBranch("");
        setCommits([]);
        setSelectedCommit("");
      }
    } catch (err) {
      setError(err.message || "Could not check GitHub authorization.");
    } finally {
      setConnectionLoading(false);
    }
  }, [loadRepositories]);

  useEffect(() => {
    let cancelled = false;
    const params = new URLSearchParams(window.location.search);

    if (params.has("github")) {
      params.delete("github");
      const query = params.toString();
      window.history.replaceState(
        {},
        "",
        `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`
      );
    }

    const initializeConnection = async () => {
      try {
        const payload = await githubApi("/arena/github/status");
        if (cancelled) return;
        setConnection(payload);
        if (payload.connected) {
          await loadRepositories({ page: 1, query: "", append: false });
        } else {
          setRepositories([]);
          setSelectedRepo("");
          setBranches([]);
          setSelectedBranch("");
          setCommits([]);
          setSelectedCommit("");
        }
      } catch (err) {
        if (!cancelled) setError(err.message || "Could not check GitHub authorization.");
      } finally {
        if (!cancelled) setConnectionLoading(false);
      }
    };

    void initializeConnection();
    return () => {
      cancelled = true;
    };
  }, [loadRepositories]);

  useEffect(() => {
    if (!connection.connected || !selectedRepo) return undefined;

    let cancelled = false;

    const load = async () => {
      setLoading((value) => ({ ...value, branches: true }));
      setError("");
      setBranches([]);
      setSelectedBranch("");
      setBranchesMore(false);
      setBranchPage(1);
      setCommits([]);
      setSelectedCommit("");
      setCommitsMore(false);
      setCommitPage(1);

      const [owner, repo] = selectedRepo.split("/");

      try {
        const payload = await githubApi(
          `/arena/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/branches?per_page=100&page=1`
        );

        if (cancelled) return;

        const items = Array.isArray(payload.branches)
          ? payload.branches
          : [];

        setBranches(items);
        setBranchPage(1);
        setBranchesMore(Boolean(payload.has_more));

        const defaultBranch = chosenRepo?.default_branch;
        const preferred =
          items.find((item) => item.name === defaultBranch) || items[0];

        if (preferred) {
          setSelectedBranch(preferred.name);
        }

        if (payload.has_more) {
          setNotice(
            "This repository has more than 100 branches. Use Load more branches to browse additional entries."
          );
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "Could not load repository branches.");
        }
      } finally {
        if (!cancelled) {
          setLoading((value) => ({ ...value, branches: false }));
        }
      }
    };

    load();

    return () => {
      cancelled = true;
    };
  }, [connection.connected, selectedRepo, chosenRepo?.default_branch]);

  useEffect(() => {
    if (!connection.connected || !selectedRepo || !selectedBranch) {
      return undefined;
    }

    let cancelled = false;

    const load = async () => {
      setLoading((value) => ({ ...value, commits: true }));
      setCommits([]);
      setSelectedCommit("");
      setCommitsMore(false);
      setCommitPage(1);
      setError("");

      const [owner, repo] = selectedRepo.split("/");

      try {
        const params = new URLSearchParams({
          branch: selectedBranch,
          page: "1",
          per_page: "20",
        });

        const payload = await githubApi(
          `/arena/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits?${params.toString()}`
        );

        if (cancelled) return;

        const items = Array.isArray(payload.commits)
          ? payload.commits
          : [];

        setCommits(items);
        setCommitPage(1);
        setCommitsMore(Boolean(payload.has_more));

        if (items.length) {
          setSelectedCommit(items[0].sha);
        } else {
          setError(
            "No commits were returned for this branch. Refresh the branch list or choose another branch."
          );
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err.message || "Could not load commits for this branch."
          );
        }
      } finally {
        if (!cancelled) {
          setLoading((value) => ({ ...value, commits: false }));
        }
      }
    };

    load();

    return () => {
      cancelled = true;
    };
  }, [connection.connected, selectedRepo, selectedBranch]);

  const loadMoreBranches = async () => {
    if (!selectedRepo || loading.branches || !branchesMore) return;

    const [owner, repo] = selectedRepo.split("/");

    setLoading((value) => ({ ...value, branches: true }));
    setError("");

    try {
      const nextPage = branchPage + 1;

      const payload = await githubApi(
        `/arena/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/branches?per_page=100&page=${nextPage}`
      );

      const incoming = Array.isArray(payload.branches)
        ? payload.branches
        : [];

      setBranches((previous) =>
        Array.from(
          new Map(
            [...previous, ...incoming].map((item) => [item.name, item])
          ).values()
        )
      );

      setBranchPage(nextPage);
      setBranchesMore(Boolean(payload.has_more));
    } catch (err) {
      setError(err.message || "Could not load more branches.");
    } finally {
      setLoading((value) => ({ ...value, branches: false }));
    }
  };

  const loadOlderCommits = async () => {
    if (
      !selectedRepo ||
      !selectedBranch ||
      loading.commits ||
      !commitsMore
    ) {
      return;
    }

    const [owner, repo] = selectedRepo.split("/");

    setLoading((value) => ({ ...value, commits: true }));
    setError("");

    try {
      const nextPage = commitPage + 1;

      const params = new URLSearchParams({
        branch: selectedBranch,
        page: String(nextPage),
        per_page: "20",
      });

      const payload = await githubApi(
        `/arena/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits?${params.toString()}`
      );

      const incoming = Array.isArray(payload.commits)
        ? payload.commits
        : [];

      setCommits((previous) =>
        Array.from(
          new Map(
            [...previous, ...incoming].map((item) => [item.sha, item])
          ).values()
        )
      );

      setCommitPage(nextPage);
      setCommitsMore(Boolean(payload.has_more));
    } catch (err) {
      setError(err.message || "Could not load older commits.");
    } finally {
      setLoading((value) => ({ ...value, commits: false }));
    }
  };

  const disconnect = async () => {
    setError("");

    try {
      await githubApi("/arena/github/disconnect", { method: "POST" });

      setConnection((previous) => ({
        ...previous,
        connected: false,
        login: null,
      }));

      setRepositories([]);
      setSelectedRepo("");
      setBranches([]);
      setSelectedBranch("");
      setBranchesMore(false);
      setCommits([]);
      setSelectedCommit("");
      setCommitsMore(false);

      setNotice(
        "GitHub was disconnected from this browser session. Saved assessment snapshots remain available."
      );
    } catch (err) {
      setError(err.message || "Could not disconnect GitHub.");
    }
  };

  const startAssessment = async () => {
    if (
      !chosenRepo ||
      !selectedBranch ||
      !selectedCommit ||
      loading.start ||
      disabled
    ) {
      return;
    }

    setLoading((value) => ({ ...value, start: true }));
    setError("");
    setNotice("");

    try {
      const payload = await githubApi("/arena/github/assess", {
        method: "POST",
        timeoutMs: 120_000,
        body: JSON.stringify({
          center,
          owner: chosenRepo.owner,
          repo: chosenRepo.name,
          branch: selectedBranch,
          commit_sha: selectedCommit,
        }),
      });

      if (!payload.assessment_id) {
        throw new Error(
          "ARENA did not return a saved assessment ID. Check the backend logs before retrying."
        );
      }

      setNotice(
        `Assessment queued for ${chosenRepo.full_name} at ${selectedCommit.slice(0, 12)}. The selected commit is pinned; later branch changes won't alter this snapshot.`
      );

      if (typeof onAssessmentStarted === "function") {
        await onAssessmentStarted(payload, {
          type: "github",
          center,
          owner: chosenRepo.owner,
          repo: chosenRepo.name,
          full_name: chosenRepo.full_name,
          repo_url: chosenRepo.html_url,
          branch: selectedBranch,
          commit_sha: selectedCommit,
        });
      }
    } catch (err) {
      setError(
        err.message ||
          "Could not start the GitHub assessment. The repository was not changed."
      );
    } finally {
      setLoading((value) => ({ ...value, start: false }));
    }
  };

  const busy =
    disabled ||
    loading.start ||
    loading.repositories ||
    loading.branches ||
    loading.commits;

  return (
    <section
      className="arena-gh-card"
      aria-label="Assess a GitHub repository"
    >
      <div className="arena-gh-heading">
        <span className="arena-gh-logo">
          <GitBranch size={21} />
        </span>

        <div className="arena-gh-heading-copy">
          <div className="arena-gh-eyebrow">GITHUB SOURCE CONTROL</div>
          <h3>Assess from GitHub</h3>
          <p>
            Authorize access, choose a repository, then pin an exact commit
            before scanning.
          </p>
        </div>

        <span className="arena-gh-zero-cost">NO DEPLOYMENT</span>
      </div>

      {connectionLoading ? (
        <div className="arena-gh-state">
          <Loader2 className="arena-gh-spin" size={18} />
          Checking GitHub connection…
        </div>
      ) : !connection.configured ? (
        <div className="arena-gh-callout is-warning">
          <AlertCircle size={17} />
          <div>
            <strong>GitHub integration needs setup</strong>
            <span>
              Configure the GitHub App client ID, client secret, and
              encryption key in the backend environment. ZIP upload is still
              available.
            </span>
          </div>
        </div>
      ) : !connection.connected ? (
        <div className="arena-gh-connect-row">
          <div className="arena-gh-callout">
            <LockKeyhole size={17} />
            <div>
              <strong>Private by design</strong>
              <span>
                ARENA lists only repositories available to the GitHub App
                installation. Your access token stays on the backend.
              </span>
            </div>
          </div>

          <button
            type="button"
            className="arena-gh-connect"
            onClick={beginGitHubAuthorization}
          >
            <GitBranch size={16} />
            Connect GitHub
            <ArrowRight size={15} />
          </button>
        </div>
      ) : (
        <>
          <div className="arena-gh-account-row">
            <div className="arena-gh-account">
              <span className="arena-gh-online-dot" />
              <strong>
                {connection.login
                  ? `@${connection.login}`
                  : "GitHub connected"}
              </strong>
              <span>Authorized session</span>
            </div>

            <button
              type="button"
              className="arena-gh-quiet-button"
              onClick={refreshConnection}
              disabled={connectionLoading}
            >
              <RefreshCw size={13} />
              Refresh
            </button>

            <button
              type="button"
              className="arena-gh-quiet-button"
              onClick={beginGitHubAuthorization}
            >
              <GitBranch size={13} />
              Reauthorize
            </button>

            <button
              type="button"
              className="arena-gh-quiet-button"
              onClick={disconnect}
            >
              <LogOut size={13} />
              Disconnect
            </button>
          </div>

          <div className="arena-gh-form-grid">
            <label className="arena-gh-field arena-gh-field-wide">
              <span>SEARCH ACCESSIBLE REPOSITORIES</span>
              <input
                className="arena-gh-search"
                type="search"
                placeholder="Search loaded repository names or descriptions…"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                disabled={loading.repositories || busy}
              />
            </label>

            <label className="arena-gh-field arena-gh-field-wide">
              <span>REPOSITORY</span>
              <div className="arena-gh-select-wrap">
                <select
                  value={selectedRepo}
                  onChange={(event) => setSelectedRepo(event.target.value)}
                  disabled={loading.repositories || busy}
                >
                  <option value="">Choose an accessible repository…</option>
                  {visibleRepositories.map((repo) => (
                    <option
                      key={repo.id || repo.full_name}
                      value={repo.full_name}
                      disabled={repo.archived || repo.disabled}
                    >
                      {repo.full_name}
                      {repo.private ? " · Private" : " · Public"}
                      {repo.archived ? " · Archived" : ""}
                      {repo.disabled ? " · Disabled" : ""}
                    </option>
                  ))}
                </select>
                <ChevronDown size={15} />
              </div>
            </label>

            {chosenRepo && workspaceUsage && (
              <div className="arena-gh-storage-preview" style={{ gridColumn: "1 / -1" }}>
                <UploadExperience
                  usage={workspaceUsage}
                  sizeBytes={repoSizeBytes}
                  sourceType="github"
                  sourceName={chosenRepo.full_name}
                />
              </div>
            )}

            <label className="arena-gh-field">
              <span>BRANCH CONTEXT</span>
              <div className="arena-gh-select-wrap">
                <select
                  value={selectedBranch}
                  onChange={(event) => setSelectedBranch(event.target.value)}
                  disabled={!selectedRepo || loading.branches || busy}
                >
                  <option value="">Choose branch…</option>
                  {branches.map((branch) => (
                    <option key={branch.name} value={branch.name}>
                      {branch.name}
                      {branch.protected ? " · Protected" : ""}
                    </option>
                  ))}
                </select>
                <ChevronDown size={15} />
              </div>
            </label>

            <label className="arena-gh-field">
              <span>PINNED COMMIT · LATEST 20</span>
              <div className="arena-gh-select-wrap">
                <select
                  value={selectedCommit}
                  onChange={(event) => setSelectedCommit(event.target.value)}
                  disabled={!selectedBranch || loading.commits || busy}
                >
                  <option value="">Choose commit…</option>
                  {commits.map((commit) => (
                    <option key={commit.sha} value={commit.sha}>
                      {commit.short_sha} · {commit.message}
                    </option>
                  ))}
                </select>
                <ChevronDown size={15} />
              </div>
            </label>
          </div>

          {branchesMore && (
            <button
              type="button"
              className="arena-gh-load-more arena-gh-pagination"
              disabled={busy}
              onClick={loadMoreBranches}
            >
              Load more branches <ArrowRight size={13} />
            </button>
          )}

          {loading.repositories || loading.branches || loading.commits ? (
            <div className="arena-gh-state">
              <Loader2 className="arena-gh-spin" size={16} />
              Loading repository metadata…
            </div>
          ) : null}

          {!loading.repositories && repositories.length === 0 && (
            <div className="arena-gh-empty">
              No repositories are available to this authorization. Confirm the
              GitHub App is installed on the repository, or continue with ZIP
              upload.
            </div>
          )}

          {!loading.repositories &&
            repositories.length > 0 &&
            visibleRepositories.length === 0 && (
              <div className="arena-gh-empty">
                No loaded repositories match this search. Load more repositories
                or clear the search.
              </div>
            )}

          {repositoriesMore && (
            <button
              type="button"
              className="arena-gh-load-more"
              disabled={busy}
              onClick={() =>
                loadRepositories({
                  page: repositoryPage + 1,
                  query: "",
                  append: true,
                })
              }
            >
              Load more repositories <ArrowRight size={13} />
            </button>
          )}

          {selectedCommitObject && (
            <div className="arena-gh-pinned-card">
              <GitCommit size={16} />
              <div>
                <strong>{selectedCommitObject.sha}</strong>
                <span>{selectedCommitObject.message}</span>
                <small>
                  {selectedCommitObject.date
                    ? new Date(selectedCommitObject.date).toLocaleString()
                    : "Commit date unavailable"}{" "}
                  · This exact revision will be assessed
                </small>
              </div>

              {selectedCommitObject.html_url && (
                <a
                  href={selectedCommitObject.html_url}
                  target="_blank"
                  rel="noreferrer"
                  aria-label="Open commit on GitHub"
                >
                  <ExternalLink size={14} />
                </a>
              )}
            </div>
          )}

          {commitsMore && (
            <button
              type="button"
              className="arena-gh-load-more arena-gh-pagination"
              disabled={busy}
              onClick={loadOlderCommits}
            >
              Load older commits <ArrowRight size={13} />
            </button>
          )}

          <div className="arena-gh-footer">
            <div>
              <ShieldCheck size={15} />
              <span>
                Read-only assessment snapshot · no code is pushed during
                scanning
              </span>
            </div>

            <button
              type="button"
              className="arena-gh-run"
              onClick={startAssessment}
              disabled={
                !chosenRepo ||
                !selectedBranch ||
                !selectedCommit ||
                repoExceedsQuota ||
                busy
              }
            >
              {loading.start ? (
                <>
                  <Loader2 className="arena-gh-spin" size={16} />
                  Queuing…
                </>
              ) : (
                <>
                  Run{" "}
                  {center === "security"
                    ? "security assessment"
                    : "readiness review"}
                  <ArrowRight size={16} />
                </>
              )}
            </button>
          </div>
        </>
      )}

      {notice && (
        <div className="arena-gh-notice">
          <CheckCircle2 size={15} />
          <span>{notice}</span>
        </div>
      )}

      {error && (
        <div className="arena-gh-error">
          <AlertCircle size={15} />
          <span>{error}</span>
        </div>
      )}

      <div className="arena-gh-zip-note">
        <UploadCloud size={13} />
        ZIP upload remains available above. GitHub is an additional source,
        not a replacement.
      </div>
    </section>
  );
}
