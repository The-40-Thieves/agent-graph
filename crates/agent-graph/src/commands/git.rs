//! Git provenance: commit anchoring, the commits view, git hooks, blame and `verify-pr`.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct AnchorCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long = "repo")]
    pub(crate) repos: Vec<PathBuf>,
    #[arg(long, default_value = "200")]
    pub(crate) limit: usize,
    #[arg(long)]
    pub(crate) write_notes: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CommitsCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) session_id: Option<String>,
    #[arg(long)]
    pub(crate) repo: Option<PathBuf>,
    #[arg(long)]
    pub(crate) file: Option<String>,
    #[arg(long)]
    pub(crate) diffs: bool,
    #[arg(long, default_value = "30")]
    pub(crate) limit: usize,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct GitHooksCliArgs {
    #[command(subcommand)]
    pub(crate) cmd: GitHookCommands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum GitHookCommands {
    /// Install fail-open `post-commit` and `post-rewrite` hooks in a repository.
    Install {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove only agent-graph sentinel blocks from Git hooks.
    Uninstall {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Internal/live `post-commit` handler writing `refs/notes/agent-graph`.
    PostCommit {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        commit: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        json: bool,
    },
    /// Internal/live `post-rewrite` handler carrying & remapping notes across amend/rebase/squash.
    PostRewrite {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign: bool,
        #[arg(long = "mapping")]
        mappings: Vec<String>,
        #[arg(long)]
        json: bool,
        #[arg(hide = true)]
        rewrite_kind: Option<String>,
    },
    /// Print or initialize the local Ed25519 provenance signing key's public key.
    Pubkey {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub(crate) struct BlameCliArgs {
    /// Path to file inside the repository.
    pub(crate) file: String,
    #[arg(long)]
    pub(crate) repo: Option<PathBuf>,
    /// Optional line or range (`42`, `10:40`, `10-40`, `10,40`).
    #[arg(long)]
    pub(crate) lines: Option<String>,
    /// Trusted Ed25519 public key (base64); repeat for several. A note counts as verified only
    /// when signed by one of these keys; with none, every signed note reports as untrusted.
    #[arg(long = "pubkey")]
    pub(crate) pubkeys: Vec<String>,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct VerifyPrCliArgs {
    #[arg(long)]
    pub(crate) repo: Option<PathBuf>,
    #[arg(long, default_value = "origin/main")]
    pub(crate) base: String,
    #[arg(long, default_value = "HEAD")]
    pub(crate) head: String,
    /// Trusted Ed25519 public key (base64); repeat for several. A note counts as verified only
    /// when signed by one of these keys; with none, every signed note reports as untrusted.
    #[arg(long = "pubkey")]
    pub(crate) pubkeys: Vec<String>,
    #[arg(long = "require-signed-path")]
    pub(crate) require_signed_paths: Vec<String>,
    #[arg(long)]
    pub(crate) strict: bool,
    /// Optional file path to write the JSON verification report.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn run_anchor_cmd(args: AnchorCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let repos = if args.repos.is_empty() {
        discover_repos_from_db(&db_path)
    } else {
        args.repos
    };
    let report = anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos,
            limit_commits: args.limit,
            write_notes: args.write_notes,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "Git anchoring: repos={}, commits={}, links={}, file_links={}, reverted={}, notes_written={}",
        report.repos_scanned,
        report.commits_inspected,
        report.links_created,
        report.file_links_created,
        report.reverted_commits,
        report.notes_written
    );
    for l in report.links.iter().take(20) {
        let ratio = l
            .attribution_ratio
            .map_or_else(|| "n/a".to_string(), |r| format!("{:.1}%", r * 100.0));
        println!(
            "  {} [{}] {} sess={} conf={:.2} lines=+{}(agent:{}/human:{}, ratio={}) {}",
            &l.commit_sha[..l.commit_sha.len().min(8)],
            l.status,
            l.agent,
            l.session_id,
            l.confidence,
            l.total_added_lines,
            l.agent_lines,
            l.human_lines,
            ratio,
            l.subject
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_commits_cmd(args: CommitsCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let groups = query_commits_view(
        &db_path,
        &CommitsViewQuery {
            session_id: args.session_id,
            repo: args.repo,
            file: args.file,
            include_diffs: args.diffs,
            limit: args.limit,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&groups)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("Anchored commits ({}):", groups.len());
    for g in &groups {
        let l = &g.link;
        let ratio = l
            .attribution_ratio
            .map_or_else(|| "n/a".to_string(), |r| format!("{:.1}%", r * 100.0));
        println!(
            "  {} [{}] sess={} ({}) agent={} human={} ratio={} — {}",
            &l.commit_sha[..l.commit_sha.len().min(8)],
            l.status,
            l.session_id,
            l.agent,
            l.agent_lines,
            l.human_lines,
            ratio,
            l.subject
        );
        for f in &g.files {
            println!(
                "    {} (+{}, -{}, agent:{}, human:{})",
                f.path, f.added_lines, f.deleted_lines, f.agent_lines, f.human_lines
            );
            if args.diffs
                && let Some(ref d) = f.diff_preview
            {
                println!("{d}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn parse_line_range_arg(
    spec: Option<&str>,
) -> anyhow::Result<(Option<u32>, Option<u32>)> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    let parts: Vec<&str> = raw
        .split([':', ',', '-'])
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        [single] => {
            let line: u32 = single
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid line number '{single}' in --lines"))?;
            Ok((Some(line), Some(line)))
        }
        [start, end] => {
            let s: u32 = start
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid start line '{start}' in --lines"))?;
            let e: u32 = end
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid end line '{end}' in --lines"))?;
            anyhow::ensure!(s >= 1 && e >= s, "invalid --lines range '{raw}'");
            Ok((Some(s), Some(e)))
        }
        _ => anyhow::bail!("invalid --lines format '{raw}'; expected N or START:END"),
    }
}

pub(crate) fn sig_status_tag(status: NoteSignatureStatus) -> &'static str {
    match status {
        NoteSignatureStatus::Verified => "signed:ok",
        NoteSignatureStatus::InvalidSignature => "signed:INVALID",
        NoteSignatureStatus::UntrustedKey => "signed:untrusted",
        NoteSignatureStatus::Unsigned => "unsigned",
    }
}

pub(crate) fn run_git_hooks_cmd(args: GitHooksCliArgs) -> anyhow::Result<ExitCode> {
    match args.cmd {
        GitHookCommands::Install {
            repo,
            out,
            sign,
            json,
        } => {
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let out_dir = out.unwrap_or_else(default_out_dir);
            let report = install_git_hooks(&repo_path, Some(&out_dir), None, sign)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Installed git hooks [{}] in {} (hooks_dir={}, signed={})",
                    report.installed_hooks.join(", "),
                    report.repo_root,
                    report.hooks_dir,
                    report.signed
                );
                if sign && let Ok(signer) = load_or_create_signing_key(&out_dir) {
                    println!("Signing public key: {}", signer.public_key_b64());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::Uninstall { repo, json } => {
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let report = uninstall_git_hooks(&repo_path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Removed agent-graph hooks [{}] in {}",
                    report.removed_hooks.join(", "),
                    report.repo_root
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::PostCommit {
            repo,
            commit,
            out,
            sign,
            json,
        } => {
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let out_dir = out.unwrap_or_else(default_out_dir);
            let db_path = out_dir.join("agentgraph.duckdb");
            let report =
                handle_post_commit(&repo_path, &db_path, &out_dir, commit.as_deref(), sign)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "post-commit {}: sessions={}, agent_lines={}, human_lines={}, ranges={}, signed={}, note_written={}",
                    &report.commit_sha[..report.commit_sha.len().min(8)],
                    report.sessions_matched,
                    report.agent_lines,
                    report.human_lines,
                    report.line_ranges,
                    report.signed,
                    report.note_written
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::PostRewrite {
            repo,
            out,
            sign,
            mappings,
            json,
            rewrite_kind: _,
        } => {
            use std::io::Read as _;
            let repo_path = repo.unwrap_or_else(|| PathBuf::from("."));
            let out_dir = out.unwrap_or_else(default_out_dir);
            let mut pairs: Vec<(String, String)> = Vec::new();
            for m in &mappings {
                if let Some((old_sha, new_sha)) = m.split_once(':') {
                    pairs.push((old_sha.trim().to_string(), new_sha.trim().to_string()));
                }
            }
            if pairs.is_empty() {
                let mut stdin_buf = String::new();
                std::io::stdin().read_to_string(&mut stdin_buf)?;
                for line in stdin_buf.lines() {
                    let mut parts = line.split_whitespace();
                    if let (Some(old_sha), Some(new_sha)) = (parts.next(), parts.next()) {
                        pairs.push((old_sha.to_string(), new_sha.to_string()));
                    }
                }
            }
            let report = handle_post_rewrite(&repo_path, &pairs, Some(&out_dir), sign)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "post-rewrite {}: mappings={}, commits_updated={}, sessions_carried={}, signed={}",
                    report.repo_root,
                    report.mappings_processed,
                    report.target_commits_updated,
                    report.sessions_carried,
                    report.signed
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        GitHookCommands::Pubkey { out, json } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let signer = load_or_create_signing_key(&out_dir)?;
            let pubkey = signer.public_key_b64();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "public_key_b64": pubkey,
                        "out_dir": out_dir.display().to_string()
                    }))?
                );
            } else {
                println!("{pubkey}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub(crate) fn run_blame_cmd(args: BlameCliArgs) -> anyhow::Result<ExitCode> {
    let repo_path = args.repo.unwrap_or_else(|| PathBuf::from("."));
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let (start_line, end_line) = parse_line_range_arg(args.lines.as_deref())?;
    let db_opt = if db_path.is_file() {
        Some(db_path.as_path())
    } else {
        None
    };
    let report = blame_file(
        &repo_path,
        &args.file,
        start_line,
        end_line,
        db_opt,
        &args.pubkeys,
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "AI Blame {} ({} lines: agent={}, human={}, unknown={}):",
        report.file,
        report.total_lines,
        report.agent_lines,
        report.human_lines,
        report.unknown_lines
    );
    for entry in &report.lines {
        let short_sha = &entry.commit_sha[..entry.commit_sha.len().min(8)];
        let who = match (&entry.agent, &entry.session_id) {
            (Some(agent), Some(sess)) => format!(
                "{}:{agent}:{}",
                entry.author_kind,
                &sess[..sess.len().min(10)]
            ),
            (Some(agent), None) => format!("{}:{agent}", entry.author_kind),
            _ => format!("{}:{}", entry.author_kind, entry.git_author),
        };
        let model_tag = entry
            .model
            .as_deref()
            .map(|m| format!(" [{m}]"))
            .unwrap_or_default();
        println!(
            "{:>5} {} {:<24}{} [{}] | {}",
            entry.line_number,
            short_sha,
            who,
            model_tag,
            sig_status_tag(entry.signature_status),
            entry.text
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_verify_pr_cmd(args: VerifyPrCliArgs) -> anyhow::Result<ExitCode> {
    let repo_path = args.repo.unwrap_or_else(|| PathBuf::from("."));
    let report = verify_pr_range(
        &repo_path,
        &args.base,
        &args.head,
        &VerifyPrOptions {
            trusted_pubkeys_b64: args.pubkeys,
            require_signed_paths: args.require_signed_paths,
            strict: args.strict,
        },
    )?;
    if let Some(ref out_file) = args.out {
        if let Some(parent) = out_file.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_file, serde_json::to_string_pretty(&report)?)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let ratio = report
            .ai_ratio
            .map_or_else(|| "n/a".to_string(), |r| format!("{:.1}%", r * 100.0));
        println!(
            "verify-pr {}..{}: passed={}, commits={}, verified={}, unsigned={}, invalid={}, untrusted={}, agent={}, human={} ({})",
            report.base_ref,
            report.head_ref,
            report.passed,
            report.total_commits,
            report.verified_commits,
            report.unsigned_commits,
            report.invalid_signatures,
            report.untrusted_keys,
            report.agent_lines,
            report.human_lines,
            ratio
        );
        for c in &report.commits {
            println!(
                "  {} [{}] sessions={} agent={} human={} — {}",
                &c.commit_sha[..c.commit_sha.len().min(8)],
                sig_status_tag(c.signature_status),
                c.sessions,
                c.agent_lines,
                c.human_lines,
                c.subject
            );
        }
        for v in &report.policy_violations {
            eprintln!("  POLICY VIOLATION: {v}");
        }
    }
    if report.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}
