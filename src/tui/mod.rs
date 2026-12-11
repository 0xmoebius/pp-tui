pub mod state;
pub mod theme;
pub mod ui;

use crate::chain::asp::fetch_and_verify_asp;
use crate::chain::contracts::{build_public_provider, validate_proxy_url};
use crate::chain::deposit::{
    execute_deposit, fetch_eoa_balances_and_configs, preview_net_deposit, EoaPoolBalance,
};
use crate::chain::sync::{recover_notes_from_chain, RecoverySummary, SyncProgress};
use crate::config::{format_units, parse_units, pool_by_scope, PoolConfig, MAINNET_POOLS};
use crate::crypto::keys::{generate_new_mnemonic, validate_mnemonic};
use crate::db::ChainCacheDb;
use crate::prover::WithdrawProver;
use crate::relayer::{execute_withdrawal, fetch_relayer_quote, QuoteResponse, WithdrawalResult};
use crate::tui::state::{AppMode, AppState, Popup, WorkspaceTab};
use alloy::primitives::{Address, U256};
use alloy::providers::Provider;
use anyhow::Result;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use zeroize::Zeroize;

use crate::vault::{vault_exists, NoteView, UnlockedVault, VaultSettings};

enum BgEvent {
    UnlockFinished(Result<(UnlockedVault, ChainCacheDb), String>),
    OnboardingFinished {
        result: Result<(UnlockedVault, ChainCacheDb), String>,
        run_scan: bool,
    },
    ProverWarmed(Result<(), String>),
    BalancesLoaded {
        balances: Result<Vec<EoaPoolBalance>, String>,
        block_number: Option<u64>,
    },
    AspLoaded(Result<(u64, HashSet<U256>), String>),
    QuoteLoaded(Result<QuoteResponse, String>),
    BusyLog {
        line: String,
        pct: Option<u16>,
    },
    RecoveryFinished {
        vault: UnlockedVault,
        result: Result<RecoverySummary, String>,
    },
    DepositFinished {
        vault: UnlockedVault,
        result: Result<crate::chain::deposit::DepositReceiptInfo, String>,
    },
    WithdrawFinished {
        vault: UnlockedVault,
        result: Result<WithdrawalResult, String>,
    },
}

pub async fn run_tui(data_dir: PathBuf) -> Result<()> {
    let vault_path = data_dir.join("vault.enc");
    let exists = vault_exists(&vault_path);

    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableBracketedPaste);
        ratatui::restore();
        orig_hook(info);
    }));

    let mut terminal = ratatui::init();
    let _ = ratatui::crossterm::execute!(std::io::stdout(), EnableBracketedPaste);
    let mut app = AppState::new(data_dir, exists);
    let (tx, mut rx) = mpsc::unbounded_channel::<BgEvent>();

    let res = event_loop(&mut terminal, &mut app, &tx, &mut rx).await;
    let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    app.lock_vault();
    res
}

async fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut AppState,
    tx: &mpsc::UnboundedSender<BgEvent>,
    rx: &mut mpsc::UnboundedReceiver<BgEvent>,
) -> Result<()> {
    loop {
        while let Ok(ev) = rx.try_recv() {
            handle_bg_event(app, ev, tx);
        }

        terminal.draw(|f| ui::render(f, app))?;

        if app.should_quit {
            break;
        }

        if event::poll(Duration::from_millis(60))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    handle_key(app, key, tx);
                }
                Event::Paste(pasted) => {
                    handle_paste(app, &pasted);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn handle_bg_event(app: &mut AppState, ev: BgEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    match ev {
        BgEvent::UnlockFinished(res) => {
            app.unlock.unlocking = false;
            app.unlock.password.zeroize();
            app.unlock.password.clear();
            match res {
                Ok((v, db)) => {
                    app.status_banner =
                        format!("Unlocked ({} spendable)", v.data.spendable_notes().len());
                    app.withdraw.relayer_idx = v.data.settings.active_relayer_idx;
                    app.vault = Some(v);
                    app.db = Some(db);
                    app.mode = AppMode::Workspace;
                    app.tab = WorkspaceTab::Vault;
                    spawn_post_unlock_tasks(app, tx);
                }
                Err(e) => {
                    app.unlock.error = Some(e);
                }
            }
        }
        BgEvent::OnboardingFinished { result, run_scan } => {
            app.onboarding.creating = false;
            match result {
                Ok((v, db)) => {
                    app.onboarding.mnemonic.zeroize();
                    app.onboarding.mnemonic.clear();
                    app.onboarding.password.zeroize();
                    app.onboarding.password.clear();
                    app.onboarding.confirm_password.zeroize();
                    app.onboarding.confirm_password.clear();
                    app.withdraw.relayer_idx = v.data.settings.active_relayer_idx;
                    app.vault = Some(v);
                    app.db = Some(db);
                    app.mode = AppMode::Workspace;
                    app.tab = WorkspaceTab::Vault;
                    app.status_banner = "Vault created".to_string();
                    spawn_post_unlock_tasks(app, tx);
                    if run_scan {
                        trigger_recovery_scan(app, false, tx);
                    }
                }
                Err(e) => {
                    app.onboarding.error = Some(e);
                }
            }
        }
        BgEvent::ProverWarmed(res) => {
            app.prover_warming = false;
            match res {
                Ok(()) => {
                    app.prover_ready = true;
                }
                Err(e) => {
                    app.status_banner = format!("Prover init failed: {e}");
                }
            }
        }
        BgEvent::BalancesLoaded {
            balances,
            block_number,
        } => {
            app.balances_loading = false;
            if let Some(blk) = block_number {
                app.rpc_block_number = Some(blk);
            }
            match balances {
                Ok(b) => {
                    app.eoa_balances = b;
                    app.status_banner = "Balances updated".to_string();
                }
                Err(e) => {
                    app.status_banner = format!("Balance refresh failed: {e}");
                }
            }
        }
        BgEvent::AspLoaded(res) => {
            app.asp_loading = false;
            match res {
                Ok((idx, labels)) => {
                    app.asp_set_index = Some(idx);
                    app.asp_approved_labels = Some(labels);
                    app.status_banner = format!("ASP Set #{idx} verified");
                }
                Err(e) => {
                    app.status_banner = format!("ASP fetch error: {e}");
                }
            }
        }
        BgEvent::QuoteLoaded(res) => {
            app.withdraw.quote_loading = false;
            match res {
                Ok(q) => {
                    app.withdraw.live_quote = Some(q);
                    app.withdraw.error = None;
                    app.status_banner = "Quote updated".to_string();
                }
                Err(e) => {
                    app.withdraw.live_quote = None;
                    app.withdraw.error = Some(e);
                }
            }
        }
        BgEvent::BusyLog { line, pct } => {
            if let Popup::BusyOverlay {
                lines,
                progress_pct,
                ..
            } = &mut app.popup
            {
                lines.push(line);
                if let Some(p) = pct {
                    *progress_pct = Some(p);
                }
            }
        }
        BgEvent::RecoveryFinished { vault, result } => {
            app.recovery_cancel = None;
            app.vault = Some(vault);
            if let Popup::BusyOverlay {
                lines,
                progress_pct,
                done_message,
                is_error,
                ..
            } = &mut app.popup
            {
                *progress_pct = Some(100);
                match result {
                    Ok(summary) => {
                        *is_error = false;
                        lines.push(format!(
                            "Scanned {} pools up to block #{}. Found {} account(s) ({} spendable).",
                            summary.pools_scanned,
                            summary.latest_block,
                            summary.accounts_found,
                            summary.spendable_notes
                        ));
                        if summary.cancelled {
                            *done_message = Some(format!(
                                "Scan paused ({} spendable notes)",
                                summary.spendable_notes
                            ));
                            app.status_banner = format!(
                                "Scan paused ({} spendable)",
                                summary.spendable_notes
                            );
                        } else {
                            *done_message = Some("Scan complete".to_string());
                            app.status_banner = format!(
                                "Recovered {} spendable note(s)",
                                summary.spendable_notes
                            );
                        }
                    }
                    Err(e) => {
                        *is_error = true;
                        lines.push(format!("ERROR: {e}"));
                        *done_message = Some("Scan failed (partial progress saved)".to_string());
                    }
                }
            }
        }
        BgEvent::DepositFinished { vault, result } => {
            app.vault = Some(vault);
            if let Popup::BusyOverlay {
                lines,
                progress_pct,
                done_message,
                is_error,
                ..
            } = &mut app.popup
            {
                *progress_pct = Some(100);
                match result {
                    Ok(info) => {
                        *is_error = false;
                        lines.push(format!(
                            "Deposited into {} | tx: {} | deposit #{}",
                            info.pool_name, info.tx_hash, info.deposit_index
                        ));
                        *done_message = Some("Deposit confirmed".to_string());
                        app.deposit.amount_input.clear();
                        app.status_banner = format!("Deposit confirmed: {}", info.tx_hash);
                    }
                    Err(e) => {
                        *is_error = true;
                        lines.push(format!("ERROR: {e}"));
                        *done_message = Some("Deposit failed".to_string());
                    }
                }
            }
        }
        BgEvent::WithdrawFinished { vault, result } => {
            app.vault = Some(vault);
            if let Popup::BusyOverlay {
                lines,
                progress_pct,
                done_message,
                is_error,
                ..
            } = &mut app.popup
            {
                *progress_pct = Some(100);
                match result {
                    Ok(w) => {
                        *is_error = false;
                        lines.push(format!(
                            "Relayed withdrawal tx: {} (proof generated in {} ms)",
                            w.tx_hash, w.prove_ms
                        ));
                        if let Some(swap) = w.tx_swap {
                            lines.push(format!("extraGas swap tx: {swap}"));
                        }
                        *done_message = Some("Withdrawal relayed".to_string());
                        app.withdraw.amount_input.zeroize();
                        app.withdraw.amount_input.clear();
                        app.withdraw.recipient_input.zeroize();
                        app.withdraw.recipient_input.clear();
                        app.withdraw.note = None;
                        app.withdraw.live_quote = None;
                        app.status_banner = format!("Withdrawal relayed: {}", w.tx_hash);
                    }
                    Err(e) => {
                        *is_error = true;
                        lines.push(format!("ERROR: {e}"));
                        *done_message = Some("Withdrawal failed".to_string());
                    }
                }
            }
        }
    }
}

fn spawn_post_unlock_tasks(app: &mut AppState, tx: &mpsc::UnboundedSender<BgEvent>) {
    if !app.prover_ready && !app.prover_warming {
        app.prover_warming = true;
        let tx_p = tx.clone();
        tokio::task::spawn_blocking(move || {
            let res = WithdrawProver::global()
                .map(|_| ())
                .map_err(|e| format!("{e:#}"));
            let _ = tx_p.send(BgEvent::ProverWarmed(res));
        });
    }
    trigger_refresh_asp(app, tx);
}

fn trigger_refresh_balances(app: &mut AppState, tx: &mpsc::UnboundedSender<BgEvent>) {
    let Some(ref v) = app.vault else {
        return;
    };
    app.balances_loading = true;
    let rpc = v.data.settings.rpc_url.clone();
    let socks = v.data.settings.socks5_proxy.clone();
    let eoa = v.eoa.address;
    let tx_b = tx.clone();
    tokio::spawn(async move {
        let blk = match build_public_provider(&rpc, socks.as_deref()) {
            Ok(p) => p.get_block_number().await.ok(),
            Err(_) => None,
        };
        let balances = fetch_eoa_balances_and_configs(&rpc, eoa, socks.as_deref())
            .await
            .map_err(|e| format!("{e:#}"));
        let _ = tx_b.send(BgEvent::BalancesLoaded {
            balances,
            block_number: blk,
        });
    });
}

fn trigger_refresh_asp(app: &mut AppState, tx: &mpsc::UnboundedSender<BgEvent>) {
    let (Some(ref v), Some(ref db)) = (&app.vault, &app.db) else {
        return;
    };
    app.asp_loading = true;
    let rpc = v.data.settings.effective_withdraw_rpc().to_string();
    let gateways = v.data.settings.ipfs_gateways.clone();
    let socks = v.data.settings.socks5_proxy.clone();
    let db_c = db.clone();
    let tx_a = tx.clone();
    tokio::spawn(async move {
        let res = fetch_and_verify_asp(&rpc, &db_c, &gateways, socks.as_deref())
            .await
            .map(|st| (st.set_index, st.approved_labels))
            .map_err(|e| format!("{e:#}"));
        let _ = tx_a.send(BgEvent::AspLoaded(res));
    });
}

fn trigger_recovery_scan(app: &mut AppState, force_full: bool, tx: &mpsc::UnboundedSender<BgEvent>) {
    let (Some(mut vault), Some(db)) = (app.vault.take(), app.db.clone()) else {
        return;
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    app.recovery_cancel = Some(cancel_flag.clone());
    app.popup = Popup::BusyOverlay {
        title: "CHAIN SCAN".to_string(),
        lines: vec!["Syncing mainnet pools...".to_string()],
        progress_pct: Some(5),
        done_message: None,
        is_error: false,
        refresh_balances_on_close: false,
    };

    let rpc = vault.data.settings.rpc_url.clone();
    let tx_done = tx.clone();
    let (ptx, mut prx) = mpsc::unbounded_channel::<SyncProgress>();

    let tx_log = tx.clone();
    tokio::spawn(async move {
        while let Some(p) = prx.recv().await {
            let pct = if p.target_block > p.from_block {
                let span = (p.target_block - p.from_block) as f64;
                let done = p.current_block.saturating_sub(p.from_block) as f64;
                ((done / span).clamp(0.0, 1.0) * 95.0) as u16
            } else {
                95
            };
            let _ = tx_log.send(BgEvent::BusyLog {
                line: format!(
                    "[{}] {} blk {}/{} ({} logs)",
                    p.pool_name, p.stage, p.current_block, p.target_block, p.events_found
                ),
                pct: Some(pct.max(5)),
            });
        }
    });

    tokio::spawn(async move {
        let res = recover_notes_from_chain(
            &rpc,
            &mut vault,
            &db,
            force_full,
            Some(cancel_flag),
            Some(ptx),
        )
        .await
        .map_err(|e| format!("{e:#}"));
        let _ = tx_done.send(BgEvent::RecoveryFinished { vault, result: res });
    });
}

fn handle_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    if !matches!(app.popup, Popup::None) {
        handle_popup_key(app, key, tx);
        return;
    }

    match app.mode {
        AppMode::Unlock => handle_unlock_key(app, key, tx),
        AppMode::Onboarding => handle_onboarding_key(app, key, tx),
        AppMode::Workspace => handle_workspace_key(app, key, tx),
    }
}

fn spawn_step_log_forwarder(
    tx: &mpsc::UnboundedSender<BgEvent>,
    start: u16,
    step_inc: u16,
    cap: u16,
) -> mpsc::UnboundedSender<String> {
    let (stx, mut srx) = mpsc::unbounded_channel::<String>();
    let tx_log = tx.clone();
    tokio::spawn(async move {
        let mut step = start;
        while let Some(msg) = srx.recv().await {
            step = (step + step_inc).min(cap);
            let _ = tx_log.send(BgEvent::BusyLog {
                line: msg,
                pct: Some(step),
            });
        }
    });
    stx
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 0x3f] as char);
        out.push(TABLE[(n >> 12) & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn copy_to_clipboard(text: &str) -> Result<()> {
    let encoded = base64_encode(text.as_bytes());
    let mut stdout = std::io::stdout();
    write!(stdout, "\x1b]52;c;{encoded}\x07")?;
    stdout.flush()?;

    #[cfg(target_os = "macos")]
    {
        if let Ok(mut child) = std::process::Command::new("pbcopy")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }
    Ok(())
}

fn handle_paste(app: &mut AppState, raw: &str) {
    let no_nl: String = raw.chars().filter(|&c| c != '\r' && c != '\n').collect();
    if no_nl.is_empty() {
        return;
    }

    match &mut app.popup {
        Popup::ExportKeyPrompt {
            password,
            revealed_hex: None,
            ..
        } => {
            password.push_str(&no_nl);
            return;
        }
        Popup::Deposit => {
            for c in no_nl.chars() {
                if c.is_ascii_digit() || c == '.' {
                    app.deposit.amount_input.push(c);
                }
            }
            app.deposit.error = None;
            return;
        }
        Popup::Withdraw => {
            match app.withdraw.focused {
                0 => {
                    for c in no_nl.chars() {
                        if c.is_ascii_digit() || c == '.' {
                            app.withdraw.amount_input.push(c);
                        }
                    }
                    app.withdraw.live_quote = None;
                    app.withdraw.error = None;
                }
                1 => {
                    for c in no_nl.trim().chars() {
                        if c.is_ascii_hexdigit() || c == 'x' || c == 'X' {
                            app.withdraw.recipient_input.push(c);
                        }
                    }
                    app.withdraw.live_quote = None;
                    app.withdraw.error = None;
                }
                _ => {}
            }
            return;
        }
        Popup::None => {}
        _ => return,
    }

    match app.mode {
        AppMode::Unlock if !app.unlock.unlocking => {
            app.unlock.password.push_str(&no_nl);
        }
        AppMode::Onboarding if !app.onboarding.creating => {
            let ob = &mut app.onboarding;
            match ob.focused_field {
                0 => {
                    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !normalized.is_empty() {
                        if !ob.mnemonic.is_empty() && !ob.mnemonic.ends_with(' ') {
                            ob.mnemonic.push(' ');
                        }
                        ob.mnemonic.push_str(&normalized);
                    }
                }
                1 => ob.rpc_url.push_str(no_nl.trim()),
                2 => ob.password.push_str(&no_nl),
                3 => ob.confirm_password.push_str(&no_nl),
                _ => {}
            }
        }
        AppMode::Workspace if app.tab == WorkspaceTab::Settings && app.settings.editing => {
            app.settings.edit_buf.push_str(no_nl.trim());
        }
        _ => {}
    }
}

fn handle_popup_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    match &app.popup {
        Popup::None => {}
        Popup::BusyOverlay { .. } => {
            let mut close_and_refresh: Option<bool> = None;
            if let Popup::BusyOverlay {
                done_message,
                lines,
                refresh_balances_on_close,
                ..
            } = &mut app.popup
            {
                if done_message.is_some()
                    && matches!(key.code, KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q'))
                {
                    close_and_refresh = Some(*refresh_balances_on_close);
                } else if done_message.is_none() && key.code == KeyCode::Esc {
                    if let Some(ref flag) = app.recovery_cancel {
                        if !flag.swap(true, Ordering::Relaxed) {
                            lines.push("Cancelling after current window...".to_string());
                        }
                    }
                }
            }
            if let Some(refresh) = close_and_refresh {
                app.popup = Popup::None;
                if refresh {
                    trigger_refresh_balances(app, tx);
                }
            }
        }
        Popup::NoteDetail { note_idx } => {
            let idx = *note_idx;
            match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                    app.popup = Popup::None;
                }
                KeyCode::Char('h') => {
                    toggle_note_hidden_at(app, idx);
                    app.popup = Popup::None;
                }
                KeyCode::Char('c') => {
                    if let Some(n) = app.visible_notes().get(idx) {
                        if copy_to_clipboard(&n.tx_hash).is_ok() {
                            app.status_banner = "Tx hash copied".to_string();
                        }
                    }
                }
                KeyCode::Char('w') => {
                    let target = app.visible_notes().get(idx).cloned();
                    if let Some(n) = target {
                        if n.is_spendable {
                            open_withdraw_modal(app, n);
                        } else {
                            app.popup = Popup::None;
                        }
                    } else {
                        app.popup = Popup::None;
                    }
                }
                _ => {}
            }
        }
        Popup::Deposit => handle_deposit_modal_key(app, key, tx),
        Popup::ConfirmDeposit {
            pool_idx,
            gross_amount,
            ..
        } => {
            let p_idx = *pool_idx;
            let amt = *gross_amount;
            match key.code {
                KeyCode::Esc | KeyCode::Char('n') => app.popup = Popup::Deposit,
                KeyCode::Enter | KeyCode::Char('y') => {
                    let (Some(mut vault), Some(db)) = (app.vault.take(), app.db.clone()) else {
                        return;
                    };
                    let pool = MAINNET_POOLS[p_idx];
                    let rpc = vault.data.settings.rpc_url.clone();
                    app.popup = Popup::BusyOverlay {
                        title: format!("DEPOSITING {}", pool.symbol),
                        lines: vec!["Preparing deposit transaction...".to_string()],
                        progress_pct: Some(15),
                        done_message: None,
                        is_error: false,
                        refresh_balances_on_close: true,
                    };

                    let stx = spawn_step_log_forwarder(tx, 20, 15, 90);
                    let tx_done = tx.clone();
                    tokio::spawn(async move {
                        let res = execute_deposit(&rpc, &mut vault, &db, &pool, amt, Some(stx))
                            .await
                            .map_err(|e| format!("{e:#}"));
                        let _ = tx_done.send(BgEvent::DepositFinished { vault, result: res });
                    });
                }
                _ => {}
            }
        }
        Popup::Withdraw => handle_withdraw_modal_key(app, key, tx),
        Popup::ConfirmWithdraw {
            note,
            amount,
            recipient,
            relayer_url,
            extra_gas,
            quote,
        } => {
            let note_c = (**note).clone();
            let amt = *amount;
            let recip = *recipient;
            let rel = relayer_url.clone();
            let eg = *extra_gas;
            let quote_c = (**quote).clone();

            match key.code {
                KeyCode::Esc | KeyCode::Char('n') => app.popup = Popup::Withdraw,
                KeyCode::Enter | KeyCode::Char('y') => {
                    let (Some(mut vault), Some(db)) = (app.vault.take(), app.db.clone()) else {
                        return;
                    };
                    let Some(pool) = pool_by_scope(note_c.scope).copied() else {
                        app.vault = Some(vault);
                        app.popup = Popup::None;
                        return;
                    };
                    let cached_max_bps = app
                        .eoa_balances
                        .iter()
                        .find(|b| b.pool.address == pool.address)
                        .map(|b| b.max_relay_fee_bps);
                    app.popup = Popup::BusyOverlay {
                        title: format!("PROVING & RELAYING {}", pool.symbol),
                        lines: vec!["Preparing withdrawal...".to_string()],
                        progress_pct: Some(10),
                        done_message: None,
                        is_error: false,
                        refresh_balances_on_close: false,
                    };

                    let stx = spawn_step_log_forwarder(tx, 20, 14, 92);
                    let tx_done = tx.clone();
                    tokio::spawn(async move {
                        let res = execute_withdrawal(
                            &rel,
                            &mut vault,
                            &db,
                            &pool,
                            &note_c,
                            amt,
                            recip,
                            eg,
                            quote_c,
                            cached_max_bps,
                            Some(stx),
                        )
                        .await
                        .map_err(|e| format!("{e:#}"));
                        let _ = tx_done.send(BgEvent::WithdrawFinished { vault, result: res });
                    });
                }
                _ => {}
            }
        }
        Popup::ExportKeyPrompt { .. } => {
            let vault_verify = app.vault.as_ref().map(|v| {
                if let Popup::ExportKeyPrompt { password, .. } = &app.popup {
                    (v.verify_password(password), v.eoa.export_hex())
                } else {
                    (false, String::new())
                }
            });
            enum ExportAction {
                None,
                Close,
                Copied,
            }
            let mut action = ExportAction::None;
            if let Popup::ExportKeyPrompt {
                password,
                revealed_hex,
                error,
            } = &mut app.popup
            {
                if let Some(ref hex_key) = revealed_hex {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter => action = ExportAction::Close,
                        KeyCode::Char('c') => {
                            if copy_to_clipboard(hex_key).is_ok() {
                                action = ExportAction::Copied;
                            }
                        }
                        _ => {}
                    }
                } else {
                    match key.code {
                        KeyCode::Esc => action = ExportAction::Close,
                        KeyCode::Backspace => {
                            password.pop();
                        }
                        KeyCode::Char(c) => {
                            password.push(c);
                        }
                        KeyCode::Enter => {
                            if let Some((ok, hex_key)) = vault_verify {
                                password.zeroize();
                                password.clear();
                                if ok {
                                    *revealed_hex = Some(hex_key);
                                    *error = None;
                                } else {
                                    *error = Some("Invalid vault password".to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            match action {
                ExportAction::Close => app.clear_popup_zeroizing(),
                ExportAction::Copied => app.status_banner = "Private key copied".to_string(),
                ExportAction::None => {}
            }
        }
    }
}

fn handle_unlock_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    if app.unlock.unlocking {
        return;
    }
    match key.code {
        KeyCode::Esc => app.should_quit = true,
        KeyCode::Char('q') if app.unlock.password.is_empty() => app.should_quit = true,
        KeyCode::Backspace => {
            app.unlock.password.pop();
        }
        KeyCode::Char(c) => {
            app.unlock.password.push(c);
        }
        KeyCode::Enter => {
            app.unlock.error = None;
            app.unlock.unlocking = true;
            let vault_path = app.vault_path.clone();
            let db_path = app.db_path.clone();
            let mut pw = app.unlock.password.clone();
            app.unlock.password.zeroize();
            app.unlock.password.clear();
            let tx_u = tx.clone();
            tokio::task::spawn_blocking(move || {
                let res = UnlockedVault::unlock(vault_path, &pw)
                    .and_then(|v| {
                        let db = ChainCacheDb::open(&db_path)?;
                        Ok((v, db))
                    })
                    .map_err(|e| format!("{e:#}"));
                pw.zeroize();
                let _ = tx_u.send(BgEvent::UnlockFinished(res));
            });
        }
        _ => {}
    }
}

fn handle_onboarding_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    if app.onboarding.creating {
        return;
    }
    let ob = &mut app.onboarding;
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('g') => {
                if let Ok(m) = generate_new_mnemonic() {
                    ob.mnemonic = m;
                    ob.show_mnemonic = true;
                    ob.error = None;
                }
                return;
            }
            KeyCode::Char('s') => {
                ob.show_mnemonic = !ob.show_mnemonic;
                return;
            }
            _ => {}
        }
    }

    match key.code {
        KeyCode::Tab | KeyCode::Down => {
            ob.focused_field = (ob.focused_field + 1) % 5;
        }
        KeyCode::BackTab | KeyCode::Up => {
            ob.focused_field = (ob.focused_field + 4) % 5;
        }
        KeyCode::Char(' ') if ob.focused_field == 4 => {
            ob.run_initial_scan = !ob.run_initial_scan;
        }
        KeyCode::Backspace => match ob.focused_field {
            0 => {
                ob.mnemonic.pop();
            }
            1 => {
                ob.rpc_url.pop();
            }
            2 => {
                ob.password.pop();
            }
            3 => {
                ob.confirm_password.pop();
            }
            _ => {}
        },
        KeyCode::Char(c) => match ob.focused_field {
            0 => ob.mnemonic.push(c),
            1 => ob.rpc_url.push(c),
            2 => ob.password.push(c),
            3 => ob.confirm_password.push(c),
            _ => {}
        },
        KeyCode::Enter => {
            ob.error = None;
            if validate_mnemonic(&ob.mnemonic).is_err() {
                ob.error = Some("Invalid BIP-39 English mnemonic phrase".to_string());
                return;
            }
            if ob.rpc_url.trim().is_empty() || reqwest::Url::parse(ob.rpc_url.trim()).is_err() {
                ob.error = Some("Invalid Mainnet RPC URL".to_string());
                return;
            }
            if ob.password.is_empty() {
                ob.error = Some("Password cannot be empty".to_string());
                return;
            }
            if ob.password != ob.confirm_password {
                ob.error = Some("Passwords do not match".to_string());
                return;
            }

            let settings = VaultSettings {
                rpc_url: ob.rpc_url.trim().to_string(),
                ..Default::default()
            };
            let do_scan = ob.run_initial_scan;
            let mut pw = ob.password.clone();
            let mut mnemonic = ob.mnemonic.clone();
            let vault_path = app.vault_path.clone();
            let db_path = app.db_path.clone();
            ob.creating = true;

            let tx_o = tx.clone();
            tokio::task::spawn_blocking(move || {
                let res = UnlockedVault::create_and_save(vault_path, &pw, &mnemonic, settings)
                    .and_then(|v| {
                        let db = ChainCacheDb::open(&db_path)?;
                        Ok((v, db))
                    })
                    .map_err(|e| format!("{e:#}"));
                pw.zeroize();
                mnemonic.zeroize();
                let _ = tx_o.send(BgEvent::OnboardingFinished {
                    result: res,
                    run_scan: do_scan,
                });
            });
        }
        _ => {}
    }
}

fn handle_workspace_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    // Allow quick tab switch when NOT typing into an active text field
    if !app.is_text_input_focused() {
        match key.code {
            KeyCode::Char('1') => {
                app.tab = WorkspaceTab::Vault;
                return;
            }
            KeyCode::Char('2') => {
                app.tab = WorkspaceTab::Settings;
                return;
            }
            KeyCode::Esc if app.tab == WorkspaceTab::Settings => {
                app.tab = WorkspaceTab::Vault;
                return;
            }
            KeyCode::Char('q') => {
                app.should_quit = true;
                return;
            }
            _ => {}
        }
    }

    match app.tab {
        WorkspaceTab::Vault => handle_vault_key(app, key, tx),
        WorkspaceTab::Settings => handle_settings_key(app, key, tx),
    }
}

fn clamp_selected_note_row(app: &mut AppState) {
    let len = app.visible_notes().len();
    if len == 0 {
        app.selected_note_row = 0;
    } else if app.selected_note_row >= len {
        app.selected_note_row = len - 1;
    }
}

fn toggle_note_hidden_at(app: &mut AppState, idx: usize) {
    let target = app.visible_notes().get(idx).cloned();
    let Some(target) = target else {
        return;
    };
    let hidden_now = if let Some(ref mut v) = app.vault {
        let res = v.data.toggle_hide_note(target.scope, target.label);
        let _ = v.save();
        res
    } else {
        None
    };
    clamp_selected_note_row(app);
    if let Some(h) = hidden_now {
        app.status_banner = if h {
            "Note hidden".to_string()
        } else {
            "Note unhidden".to_string()
        };
    }
}

fn open_deposit_modal(
    app: &mut AppState,
    pool_idx: usize,
    tx: &mpsc::UnboundedSender<BgEvent>,
) {
    app.deposit.selected_pool_idx = pool_idx.min(MAINNET_POOLS.len().saturating_sub(1));
    app.deposit.amount_input.clear();
    app.deposit.error = None;
    app.popup = Popup::Deposit;
    if app.eoa_balances.is_empty() && !app.balances_loading {
        trigger_refresh_balances(app, tx);
    }
}

fn open_withdraw_modal(app: &mut AppState, note: NoteView) {
    app.withdraw.relayer_idx = app
        .vault
        .as_ref()
        .map(|v| v.data.settings.active_relayer_idx)
        .unwrap_or(0);
    app.withdraw.note = Some(note);
    app.withdraw.amount_input.zeroize();
    app.withdraw.amount_input.clear();
    app.withdraw.recipient_input.zeroize();
    app.withdraw.recipient_input.clear();
    app.withdraw.focused = 0;
    app.withdraw.live_quote = None;
    app.withdraw.quote_loading = false;
    app.withdraw.error = None;
    app.popup = Popup::Withdraw;
}

fn handle_vault_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    let note_count = app.visible_notes().len();

    match key.code {
        KeyCode::Tab => app.tab = app.tab.next(),
        KeyCode::BackTab => app.tab = app.tab.prev(),
        KeyCode::Char('j') | KeyCode::Down => {
            if note_count > 0 {
                app.selected_note_row = (app.selected_note_row + 1) % note_count;
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            if note_count > 0 {
                app.selected_note_row = (app.selected_note_row + note_count - 1) % note_count;
            }
        }
        KeyCode::Enter => {
            if app.selected_note_row < note_count {
                app.popup = Popup::NoteDetail {
                    note_idx: app.selected_note_row,
                };
            }
        }
        KeyCode::Char('d') => {
            let pool_idx = (0..MAINNET_POOLS.len())
                .find(|&i| app.balance_for_pool(i).is_some_and(|b| !b.eoa_balance.is_zero()))
                .or_else(|| {
                    app.visible_notes()
                        .get(app.selected_note_row)
                        .and_then(|n| MAINNET_POOLS.iter().position(|p| p.scope == n.scope))
                })
                .unwrap_or(0);
            open_deposit_modal(app, pool_idx, tx);
        }
        KeyCode::Char('w') => {
            if let Some(target) = app.visible_notes().get(app.selected_note_row).cloned() {
                if target.is_spendable {
                    open_withdraw_modal(app, target);
                } else {
                    app.status_banner = "Selected note is spent".to_string();
                }
            }
        }
        KeyCode::Char('c') => {
            if let Some(ref v) = app.vault {
                let addr = format!("{:#x}", v.eoa.address);
                if copy_to_clipboard(&addr).is_ok() {
                    app.status_banner = "Deposit EOA copied".to_string();
                }
            }
        }
        KeyCode::Char('h') => toggle_note_hidden_at(app, app.selected_note_row),
        KeyCode::Char('H') => {
            app.show_hidden_notes = !app.show_hidden_notes;
            clamp_selected_note_row(app);
        }
        KeyCode::Char('s') => {
            app.show_spent_notes = !app.show_spent_notes;
            clamp_selected_note_row(app);
        }
        KeyCode::Char('b') => trigger_refresh_balances(app, tx),
        KeyCode::Char('a') => trigger_refresh_asp(app, tx),
        KeyCode::Char('l') => app.lock_vault(),
        _ => {}
    }
}

fn handle_deposit_modal_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('b') => {
                trigger_refresh_balances(app, tx);
                return;
            }
            KeyCode::Char('m') => {
                fill_max_deposit(app);
                return;
            }
            _ => {}
        }
    }

    let pool_count = MAINNET_POOLS.len();
    match key.code {
        KeyCode::Esc => app.popup = Popup::None,
        KeyCode::Left | KeyCode::Up => {
            app.deposit.selected_pool_idx =
                (app.deposit.selected_pool_idx + pool_count - 1) % pool_count;
            app.deposit.error = None;
        }
        KeyCode::Right | KeyCode::Down => {
            app.deposit.selected_pool_idx = (app.deposit.selected_pool_idx + 1) % pool_count;
            app.deposit.error = None;
        }
        KeyCode::Backspace => {
            app.deposit.amount_input.pop();
            app.deposit.error = None;
        }
        KeyCode::Char(c) => {
            if c.is_ascii_digit() || c == '.' {
                app.deposit.amount_input.push(c);
                app.deposit.error = None;
            }
        }
        KeyCode::Enter => {
            let pool = MAINNET_POOLS[app.deposit.selected_pool_idx];
            let gross = match parse_units(&app.deposit.amount_input, pool.decimals) {
                Ok(v) if !v.is_zero() => v,
                Ok(_) => {
                    app.deposit.error = Some("Amount must be greater than zero".to_string());
                    return;
                }
                Err(e) => {
                    app.deposit.error = Some(e.to_string());
                    return;
                }
            };

            let info = app.balance_for_pool(app.deposit.selected_pool_idx);
            if let Some(b) = info {
                if gross < b.minimum_deposit {
                    app.deposit.error = Some(format!(
                        "Below pool min deposit ({} {})",
                        format_units(b.minimum_deposit, pool.decimals),
                        pool.symbol
                    ));
                    return;
                }
                if (pool.is_native && b.eoa_balance <= gross)
                    || (!pool.is_native && b.eoa_balance < gross)
                {
                    app.deposit.error = Some("Insufficient EOA balance".to_string());
                    return;
                }
            }

            let fee_bps = info.map(|b| b.vetting_fee_bps).unwrap_or(0);
            let net = preview_net_deposit(gross, fee_bps);
            let needs_approval =
                !pool.is_native && info.map(|b| b.allowance < gross).unwrap_or(true);
            let usdt_reset =
                pool.is_usdt && needs_approval && info.is_some_and(|b| !b.allowance.is_zero());

            app.popup = Popup::ConfirmDeposit {
                pool_idx: app.deposit.selected_pool_idx,
                gross_amount: gross,
                net_amount: net,
                needs_approval,
                usdt_reset,
            };
        }
        _ => {}
    }
}

fn fill_max_deposit(app: &mut AppState) {
    let pool = MAINNET_POOLS[app.deposit.selected_pool_idx];
    if let Some(b) = app.balance_for_pool(app.deposit.selected_pool_idx) {
        let usable = if pool.is_native {
            let reserve = U256::from(5_000_000_000_000_000u64); // 0.005 ETH gas reserve
            b.eoa_balance.saturating_sub(reserve)
        } else {
            b.eoa_balance
        };
        app.deposit.amount_input = format_units(usable, pool.decimals);
    }
}

struct ValidatedWithdraw {
    note: NoteView,
    pool: &'static PoolConfig,
    amount: U256,
    recipient: Address,
    relayer_url: String,
    extra_gas: bool,
}

fn validate_withdraw_inputs(app: &AppState) -> Result<ValidatedWithdraw, String> {
    let Some(ref v) = app.vault else {
        return Err("Vault locked".to_string());
    };
    let Some(note) = app.withdraw.note.clone() else {
        return Err("No note selected".to_string());
    };
    let Some(pool) = pool_by_scope(note.scope) else {
        return Err("Unknown note pool".to_string());
    };
    let amount = match parse_units(&app.withdraw.amount_input, pool.decimals) {
        Ok(val) if !val.is_zero() && val <= note.value => val,
        Ok(_) => return Err("Amount must be > 0 and <= note value".to_string()),
        Err(e) => return Err(e.to_string()),
    };
    let recipient: Address = match app.withdraw.recipient_input.trim().parse() {
        Ok(a) if a != Address::ZERO => a,
        _ => return Err("Invalid non-zero recipient address".to_string()),
    };
    if recipient == v.eoa.address {
        return Err("Recipient cannot be your embedded Deposit EOA".to_string());
    }
    let Some(relayer_url) = v
        .data
        .settings
        .relayers
        .get(app.withdraw.relayer_idx)
        .cloned()
    else {
        return Err("No relayer configured".to_string());
    };
    let extra_gas = if pool.is_native {
        false
    } else {
        app.withdraw.extra_gas
    };
    Ok(ValidatedWithdraw {
        note,
        pool,
        amount,
        recipient,
        relayer_url,
        extra_gas,
    })
}

fn handle_withdraw_modal_key(
    app: &mut AppState,
    key: KeyEvent,
    tx: &mpsc::UnboundedSender<BgEvent>,
) {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('f') => {
                fill_full_withdraw(app);
                return;
            }
            KeyCode::Char('q') => {
                trigger_fetch_quote(app, tx);
                return;
            }
            _ => {}
        }
    }

    let is_native = app
        .withdraw
        .note
        .as_ref()
        .and_then(|n| pool_by_scope(n.scope))
        .is_some_and(|p| p.is_native);
    let field_count = if is_native { 3 } else { 4 };
    if app.withdraw.focused >= field_count {
        app.withdraw.focused = 0;
    }

    let relayer_count = app
        .vault
        .as_ref()
        .map(|v| v.data.settings.relayers.len())
        .unwrap_or(0);

    match key.code {
        KeyCode::Esc => app.popup = Popup::None,
        KeyCode::Tab | KeyCode::Down => {
            app.withdraw.focused = (app.withdraw.focused + 1) % field_count;
        }
        KeyCode::BackTab | KeyCode::Up => {
            app.withdraw.focused = (app.withdraw.focused + field_count - 1) % field_count;
        }
        KeyCode::Left if app.withdraw.focused == 2 && relayer_count > 0 => {
            app.withdraw.relayer_idx =
                (app.withdraw.relayer_idx + relayer_count - 1) % relayer_count;
            app.withdraw.live_quote = None;
        }
        KeyCode::Right | KeyCode::Char(' ') if app.withdraw.focused == 2 && relayer_count > 0 => {
            app.withdraw.relayer_idx = (app.withdraw.relayer_idx + 1) % relayer_count;
            app.withdraw.live_quote = None;
        }
        KeyCode::Char(' ') if app.withdraw.focused == 3 && !is_native => {
            app.withdraw.extra_gas = !app.withdraw.extra_gas;
            app.withdraw.live_quote = None;
        }
        KeyCode::Backspace if app.withdraw.focused == 0 => {
            app.withdraw.amount_input.pop();
            app.withdraw.live_quote = None;
            app.withdraw.error = None;
        }
        KeyCode::Backspace if app.withdraw.focused == 1 => {
            app.withdraw.recipient_input.pop();
            app.withdraw.live_quote = None;
            app.withdraw.error = None;
        }
        KeyCode::Char(c) if app.withdraw.focused == 0 => {
            if c.is_ascii_digit() || c == '.' {
                app.withdraw.amount_input.push(c);
                app.withdraw.live_quote = None;
                app.withdraw.error = None;
            }
        }
        KeyCode::Char(c) if app.withdraw.focused == 1 => {
            if c.is_ascii_hexdigit() || c == 'x' || c == 'X' {
                app.withdraw.recipient_input.push(c);
                app.withdraw.live_quote = None;
                app.withdraw.error = None;
            }
        }
        KeyCode::Enter => {
            let now_ms = chrono::Utc::now().timestamp_millis() as u64;
            let quote_fresh = app
                .withdraw
                .live_quote
                .as_ref()
                .is_some_and(|q| q.fee_commitment.expiration > now_ms.saturating_add(5_000));
            if !quote_fresh {
                trigger_fetch_quote(app, tx);
                return;
            }
            let validated = match validate_withdraw_inputs(app) {
                Ok(v) => v,
                Err(e) => {
                    app.withdraw.error = Some(e);
                    return;
                }
            };
            let Some(quote) = app.withdraw.live_quote.clone() else {
                return;
            };
            app.popup = Popup::ConfirmWithdraw {
                note: Box::new(validated.note),
                amount: validated.amount,
                recipient: validated.recipient,
                relayer_url: validated.relayer_url,
                extra_gas: validated.extra_gas,
                quote: Box::new(quote),
            };
        }
        _ => {}
    }
}

fn fill_full_withdraw(app: &mut AppState) {
    if let Some(ref n) = app.withdraw.note {
        if let Some(pool) = pool_by_scope(n.scope) {
            app.withdraw.amount_input = format_units(n.value, pool.decimals);
            app.withdraw.live_quote = None;
            app.withdraw.error = None;
        }
    }
}

fn trigger_fetch_quote(app: &mut AppState, tx: &mpsc::UnboundedSender<BgEvent>) {
    let validated = match validate_withdraw_inputs(app) {
        Ok(v) => v,
        Err(e) => {
            app.withdraw.error = Some(e);
            return;
        }
    };
    let Some(ref v) = app.vault else {
        return;
    };
    let max_bps = app
        .eoa_balances
        .iter()
        .find(|b| b.pool.address == validated.pool.address)
        .map(|b| b.max_relay_fee_bps);
    let socks = v.data.settings.socks5_proxy.clone();

    app.withdraw.quote_loading = true;
    app.withdraw.error = None;
    let tx_q = tx.clone();
    tokio::spawn(async move {
        let res = fetch_relayer_quote(
            &validated.relayer_url,
            validated.pool,
            validated.amount,
            validated.recipient,
            validated.extra_gas,
            max_bps,
            socks.as_deref(),
        )
        .await
        .map_err(|e| format!("{e:#}"));
        let _ = tx_q.send(BgEvent::QuoteLoaded(res));
    });
}

fn handle_settings_key(app: &mut AppState, key: KeyEvent, tx: &mpsc::UnboundedSender<BgEvent>) {
    if app.settings.editing {
        match key.code {
            KeyCode::Esc => {
                app.settings.editing = false;
                app.settings.edit_buf.clear();
            }
            KeyCode::Backspace => {
                app.settings.edit_buf.pop();
            }
            KeyCode::Char(c) => {
                app.settings.edit_buf.push(c);
            }
            KeyCode::Enter => {
                let val = app.settings.edit_buf.trim().to_string();
                let idx = app.settings.selected_field;
                let mut clear_balances = false;
                let mut refresh_asp = false;
                let mut sync_relayer_idx = None;
                if let Some(ref mut v) = app.vault {
                    match idx {
                        0 => {
                            if reqwest::Url::parse(&val).is_ok() {
                                v.data.settings.rpc_url = val;
                                clear_balances = true;
                                refresh_asp = true;
                                app.settings.status = Some("Saved RPC URL".to_string());
                            } else {
                                app.settings.status = Some("Invalid URL".to_string());
                            }
                        }
                        1 => {
                            if val.is_empty() {
                                v.data.settings.withdraw_rpc_url = None;
                                refresh_asp = true;
                                app.settings.status =
                                    Some("Withdraw RPC cleared (uses RPC URL)".to_string());
                            } else if reqwest::Url::parse(&val).is_ok() {
                                v.data.settings.withdraw_rpc_url = Some(val);
                                refresh_asp = true;
                                app.settings.status = Some("Saved Withdraw RPC".to_string());
                            } else {
                                app.settings.status = Some("Invalid URL".to_string());
                            }
                        }
                        3 => {
                            if reqwest::Url::parse(&val).is_ok() {
                                if !v.data.settings.relayers.contains(&val) {
                                    v.data.settings.relayers.push(val.clone());
                                }
                                if let Some(pos) =
                                    v.data.settings.relayers.iter().position(|r| r == &val)
                                {
                                    v.data.settings.active_relayer_idx = pos;
                                    sync_relayer_idx = Some(pos);
                                }
                                app.settings.status = Some("Added & activated relayer".to_string());
                            } else {
                                app.settings.status = Some("Invalid relayer URL".to_string());
                            }
                        }
                        4 => {
                            if reqwest::Url::parse(&val).is_ok() {
                                v.data.settings.ipfs_gateways.retain(|g| g != &val);
                                v.data.settings.ipfs_gateways.insert(0, val);
                                app.settings.status = Some("Updated primary IPFS gateway".to_string());
                            } else {
                                app.settings.status = Some("Invalid gateway URL".to_string());
                            }
                        }
                        5 => {
                            if val.is_empty() {
                                v.data.settings.socks5_proxy = None;
                                refresh_asp = true;
                                app.settings.status = Some("Cleared SOCKS5 proxy".to_string());
                            } else {
                                match validate_proxy_url(&val) {
                                    Ok(norm) => {
                                        v.data.settings.socks5_proxy = Some(norm.clone());
                                        refresh_asp = true;
                                        app.settings.status =
                                            Some(format!("Saved proxy ({norm})"));
                                    }
                                    Err(e) => {
                                        app.settings.status = Some(format!("{e}"));
                                    }
                                }
                            }
                        }
                        6 => {
                            if let Ok(n) = val.parse::<u64>() {
                                v.data.settings.log_chunk_size = n.clamp(2_000, 500_000);
                                app.settings.status = Some("Updated log chunk size".to_string());
                            } else {
                                app.settings.status = Some("Invalid integer".to_string());
                            }
                        }
                        _ => {}
                    }
                    let _ = v.save();
                }
                if let Some(pos) = sync_relayer_idx {
                    app.withdraw.relayer_idx = pos;
                }
                if clear_balances {
                    app.eoa_balances.clear();
                    app.rpc_block_number = None;
                }
                if refresh_asp {
                    trigger_refresh_asp(app, tx);
                }
                app.settings.editing = false;
                app.settings.edit_buf.clear();
            }
            _ => {}
        }
        return;
    }

    let cycle_relayer = |app: &mut AppState, forward: bool| {
        if let Some(ref mut v) = app.vault {
            let len = v.data.settings.relayers.len();
            if len > 0 {
                let cur = v.data.settings.active_relayer_idx;
                let next = if forward {
                    (cur + 1) % len
                } else {
                    (cur + len - 1) % len
                };
                v.data.settings.active_relayer_idx = next;
                app.withdraw.relayer_idx = next;
                let _ = v.save();
                app.settings.status = Some("Switched active relayer".to_string());
            }
        }
    };

    match key.code {
        KeyCode::Tab => app.tab = app.tab.next(),
        KeyCode::BackTab => app.tab = app.tab.prev(),
        KeyCode::Char('j') | KeyCode::Down => {
            app.settings.selected_field = (app.settings.selected_field + 1) % 7;
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.settings.selected_field = (app.settings.selected_field + 6) % 7;
        }
        KeyCode::Left if app.settings.selected_field == 2 => cycle_relayer(app, false),
        KeyCode::Right | KeyCode::Char(' ') if app.settings.selected_field == 2 => {
            cycle_relayer(app, true);
        }
        KeyCode::Char('d') | KeyCode::Backspace | KeyCode::Delete
            if app.settings.selected_field == 2 =>
        {
            if let Some(ref mut v) = app.vault {
                if v.data.settings.relayers.len() > 1 {
                    let rm_idx = v
                        .data
                        .settings
                        .active_relayer_idx
                        .min(v.data.settings.relayers.len() - 1);
                    v.data.settings.relayers.remove(rm_idx);
                    if v.data.settings.active_relayer_idx >= v.data.settings.relayers.len() {
                        v.data.settings.active_relayer_idx = v.data.settings.relayers.len() - 1;
                    }
                    app.withdraw.relayer_idx = v.data.settings.active_relayer_idx;
                    let _ = v.save();
                    app.settings.status = Some("Removed relayer".to_string());
                } else {
                    app.settings.status = Some("Cannot remove last relayer".to_string());
                }
            }
        }
        KeyCode::Enter => {
            let idx = app.settings.selected_field;
            if idx == 2 {
                cycle_relayer(app, true);
                return;
            }
            if let Some(ref v) = app.vault {
                let s = &v.data.settings;
                app.settings.edit_buf = match idx {
                    0 => s.rpc_url.clone(),
                    1 => s.withdraw_rpc_url.clone().unwrap_or_default(),
                    3 => String::new(),
                    4 => s.ipfs_gateways.first().cloned().unwrap_or_default(),
                    5 => s.socks5_proxy.clone().unwrap_or_default(),
                    6 => s.log_chunk_size.to_string(),
                    _ => String::new(),
                };
                app.settings.editing = true;
            }
        }
        KeyCode::Char('x') => {
            app.popup = Popup::ExportKeyPrompt {
                password: String::new(),
                revealed_hex: None,
                error: None,
            };
        }
        KeyCode::Char('r') => trigger_recovery_scan(app, false, tx),
        KeyCode::Char('l') => app.lock_vault(),
        _ => {}
    }
}
