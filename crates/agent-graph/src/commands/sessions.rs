//! Working with one session: resume, transfer, export, bookmarks, tags and context expansion.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct ResumeArgs {
    #[arg(long)]
    pub(crate) session_id: String,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) cwd: Option<PathBuf>,
    #[arg(long)]
    pub(crate) dry_run: bool,
    #[arg(long)]
    pub(crate) skip_file_check: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct TransferArgs {
    #[arg(long)]
    pub(crate) session_id: String,
    #[arg(long = "to")]
    pub(crate) target: String,
    /// Transfer format: `compact`, `strict`, or `packet` (structured JSON + Markdown handoff v2).
    #[arg(long, default_value = "compact")]
    pub(crate) mode: String,
    #[arg(long)]
    pub(crate) dry_run: bool,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    #[arg(long, default_value = "full")]
    pub(crate) redaction: String,
    #[arg(long)]
    pub(crate) keep_home_paths: bool,
    #[arg(long, default_value = "200")]
    pub(crate) max_steps: usize,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ExportArgs {
    #[arg(long)]
    pub(crate) session_id: Option<String>,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long, default_value = "markdown")]
    pub(crate) format: String,
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    #[arg(long, default_value = "full")]
    pub(crate) redaction: String,
    #[arg(long)]
    pub(crate) keep_home_paths: bool,
    /// Encryption password. It shows in process listings and shell history: prefer
    /// AGENT_GRAPH_EXPORT_PASSWORD with --encrypt, --password-stdin, or the prompt.
    #[arg(long)]
    pub(crate) password: Option<String>,
    /// Read the password from the first line of stdin.
    #[arg(long, conflicts_with = "password")]
    pub(crate) password_stdin: bool,
    /// Encrypt the export, with the password from AGENT_GRAPH_EXPORT_PASSWORD or a prompt.
    #[arg(long)]
    pub(crate) encrypt: bool,
    #[arg(long)]
    pub(crate) decrypt: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BookmarkArgs {
    #[command(subcommand)]
    pub(crate) command: BookmarkCommands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum BookmarkCommands {
    /// Add a durable bookmark with note & tags.
    Add {
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        step_id: Option<String>,
        #[arg(long)]
        seq: Option<i64>,
        #[arg(long)]
        note: String,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List bookmarks filtered by session or tag.
    List {
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a bookmark by id.
    Remove {
        #[arg(long)]
        id: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub(crate) struct TagArgs {
    #[arg(long)]
    pub(crate) session_id: Option<String>,
    #[arg(long = "add")]
    pub(crate) add_tags: Vec<String>,
    #[arg(long = "remove")]
    pub(crate) remove_tags: Vec<String>,
    #[arg(long)]
    pub(crate) project: Option<String>,
    #[arg(long)]
    pub(crate) note: Option<String>,
    #[arg(long)]
    pub(crate) tag: Option<String>,
    #[arg(long)]
    pub(crate) list: bool,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ExpandArgs {
    #[arg(long)]
    pub(crate) session_id: String,
    #[arg(long)]
    pub(crate) step_id: Option<String>,
    #[arg(long)]
    pub(crate) seq: Option<i64>,
    #[arg(long, default_value = "5")]
    pub(crate) before: i64,
    #[arg(long, default_value = "5")]
    pub(crate) after: i64,
    #[arg(long, default_value = "full")]
    pub(crate) redaction: String,
    #[arg(long)]
    pub(crate) keep_home_paths: bool,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn run_resume_cmd(args: ResumeArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let opts = ResumeOptions {
        verify_local_file: !args.skip_file_check,
        cwd_override: args.cwd,
    };
    let plan = build_resume_plan(&db_path, Some(&out_dir), &args.session_id, &opts)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    }
    if !plan.resumable {
        if !args.json {
            eprintln!(
                "Cannot resume '{}': {}",
                plan.session_id,
                plan.pruned_reason
                    .as_deref()
                    .unwrap_or("session is not resumable")
            );
            if let Some(ref hint) = plan.fallback_hint {
                eprintln!("Hint: {hint}");
            }
        }
        return Ok(ExitCode::from(2));
    }
    if args.dry_run {
        if !args.json {
            println!("Resume command: {}", plan.display_command);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let code = execute_resume(&plan)?;
    Ok(ExitCode::from((code & 0xff) as u8))
}

pub(crate) fn run_transfer_cmd(args: TransferArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let mode = TransferMode::parse(&args.mode).map_err(|e| anyhow::anyhow!(e))?;
    let red_mode = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let opts = TransferOptions {
        target_agent: args.target,
        mode,
        dry_run: args.dry_run,
        redact_secrets: red_mode == RedactionMode::Full,
        redact_home_paths: !args.keep_home_paths,
        output_path: args.output,
        max_steps: args.max_steps,
    };
    let res = transfer_session(&db_path, &out_dir, &args.session_id, &opts)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "Transfer [{}] {} -> {} (dry_run={}, steps={}, tool_notes={}) => {}",
            res.mode.as_str(),
            res.source_agent,
            res.target_agent,
            res.dry_run,
            res.steps_included,
            res.tool_notes_included,
            res.transcript_path
        );
        if let Some(ref pkt_path) = res.packet_path {
            println!("  packet_json: {pkt_path}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Environment variable `export` reads its password from, with `--encrypt` or `--decrypt`.
pub(crate) const EXPORT_PASSWORD_ENV: &str = "AGENT_GRAPH_EXPORT_PASSWORD";

/// The password for `export`, from the first of: `--password-stdin`, `--password` (which
/// warns: it shows in process listings and shell history), and, when one is `needed`
/// (decrypting, or `--encrypt`), AGENT_GRAPH_EXPORT_PASSWORD or a prompt on a terminal.
/// `confirm` asks for a prompted password twice. Without `needed`, only an explicit
/// password turns encryption on, so the variable alone never encrypts an export.
pub(crate) fn resolve_export_password(
    password: Option<String>,
    from_stdin: bool,
    needed: bool,
    confirm: bool,
) -> anyhow::Result<Option<String>> {
    use std::io::IsTerminal as _;
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("reading the password from stdin")?;
        let pwd = line.trim_end_matches(['\r', '\n']).to_string();
        if pwd.is_empty() {
            bail!("--password-stdin read an empty password");
        }
        return Ok(Some(pwd));
    }
    if let Some(pwd) = password {
        eprintln!(
            "warning: --password shows in process listings and stays in shell history; prefer \
             {EXPORT_PASSWORD_ENV} with --encrypt, --password-stdin, or the prompt"
        );
        return Ok(Some(pwd));
    }
    if !needed {
        return Ok(None);
    }
    if let Ok(pwd) = std::env::var(EXPORT_PASSWORD_ENV)
        && !pwd.is_empty()
    {
        return Ok(Some(pwd));
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "a password is needed: set {EXPORT_PASSWORD_ENV}, pass --password-stdin, or run in \
             a terminal to be prompted"
        );
    }
    let pwd = rpassword::prompt_password("Export password: ").context("reading the password")?;
    if pwd.is_empty() {
        bail!("the password must not be empty");
    }
    if confirm {
        let again = rpassword::prompt_password("Repeat it: ").context("reading the password")?;
        if again != pwd {
            bail!("the passwords do not match");
        }
    }
    Ok(Some(pwd))
}

pub(crate) fn run_export_cmd(args: ExportArgs) -> anyhow::Result<ExitCode> {
    if let Some(enc_path) = args.decrypt {
        let pwd = resolve_export_password(args.password, args.password_stdin, true, false)?
            .context("a password is required with --decrypt")?;
        let plaintext = decrypt_export_file(&enc_path, &pwd)?;
        if let Some(out_file) = args.output {
            if let Some(parent) = out_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out_file, plaintext)?;
            println!("Decrypted {} -> {}", enc_path.display(), out_file.display());
        } else {
            print!("{plaintext}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let session_id = args
        .session_id
        .context("--session-id is required unless --decrypt is passed")?;
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let format = ExportFormat::parse(&args.format).map_err(|e| anyhow::anyhow!(e))?;
    let red_mode = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let opts = ExportOptions {
        format,
        redact_secrets: red_mode == RedactionMode::Full,
        redact_home_paths: !args.keep_home_paths,
        password: resolve_export_password(args.password, args.password_stdin, args.encrypt, true)?,
        output_path: args.output,
    };
    let res = export_session(&db_path, &out_dir, &session_id, &opts)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "Exported {} ({}, encrypted={}, steps={}, bookmarks={}) => {}",
            res.session_id,
            res.format.as_str(),
            res.encrypted,
            res.steps_exported,
            res.bookmarks_included,
            res.output_path
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_bookmark_cmd(args: BookmarkArgs) -> anyhow::Result<ExitCode> {
    match args.command {
        BookmarkCommands::Add {
            session_id,
            step_id,
            seq,
            note,
            tags,
            out,
            json,
        } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let entry = add_bookmark(
                &out_dir,
                AddBookmarkRequest {
                    session_id,
                    step_id,
                    seq,
                    note,
                    tags,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!(
                    "Bookmark {} saved for {}: {}",
                    entry.id, entry.session_id, entry.note
                );
            }
        }
        BookmarkCommands::List {
            session_id,
            tag,
            out,
            json,
        } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let rows = list_bookmarks(&out_dir, session_id.as_deref(), tag.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else if rows.is_empty() {
                println!("No bookmarks found.");
            } else {
                for b in rows {
                    println!(
                        "{} sess={} seq={:?} tags={:?} — {}",
                        b.id, b.session_id, b.seq, b.tags, b.note
                    );
                }
            }
        }
        BookmarkCommands::Remove { id, out } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let removed = remove_bookmark(&out_dir, &id)?;
            println!("Bookmark {id} removed={removed}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_tag_cmd(args: TagArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    if args.list || args.session_id.is_none() {
        let rows =
            list_session_annotations(&out_dir, args.tag.as_deref(), args.project.as_deref())?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&rows)?);
        } else {
            for r in rows {
                println!(
                    "{} project={} tags={:?} note={}",
                    r.session_id,
                    r.manual_project.as_deref().unwrap_or("-"),
                    r.tags,
                    r.note.as_deref().unwrap_or("-")
                );
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    let sid = args.session_id.context("--session-id is required")?;
    let updated = update_session_annotation(
        &out_dir,
        &sid,
        &args.add_tags,
        &args.remove_tags,
        args.project.as_deref().map(Some),
        args.note.as_deref().map(Some),
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&updated)?);
    } else {
        println!(
            "Updated {}: project={} tags={:?}",
            updated.session_id,
            updated.manual_project.as_deref().unwrap_or("-"),
            updated.tags
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_expand_cmd(args: ExpandArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = out_dir.join("agentgraph.duckdb");
    let red_mode = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let res = expand_context(
        &db_path,
        &out_dir,
        &args.session_id,
        &ExpandContextOptions {
            step_id: args.step_id,
            seq: args.seq,
            before: args.before,
            after: args.after,
            redact_secrets: red_mode == RedactionMode::Full,
            redact_home_paths: !args.keep_home_paths,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "Expanded {} [{}..={}] (anchor={}, steps={}, bookmarks={}):",
            res.session_id,
            res.start_seq,
            res.end_seq,
            res.anchor_seq,
            res.steps.len(),
            res.bookmarks.len()
        );
        for st in &res.steps {
            let preview = st
                .text
                .as_deref()
                .map(|t| agent_graph_core::model::take_chars(t, 140).replace('\n', " "))
                .unwrap_or_default();
            println!("  [{}] {}/{}: {}", st.seq, st.role, st.kind, preview);
        }
    }
    Ok(ExitCode::SUCCESS)
}
