use crate::config::{format_units, format_units_short, pool_by_scope, short_hex, MAINNET_POOLS};
use crate::tui::state::{AppMode, AppState, Popup, WorkspaceTab};
use crate::tui::theme::*;
use alloy::primitives::{Address, U256};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Cell, Clear, Gauge, List, ListItem, Padding, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;

pub fn render(frame: &mut Frame, app: &AppState) {
    let area = frame.area();
    frame.render_widget(
        ratatui::widgets::Block::default().style(base_style()),
        area,
    );

    let status_height = if app.mode == AppMode::Workspace { 1 } else { 0 };
    let footer_height = if app.status_banner.is_empty() { 1 } else { 2 };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),             // Header / Tabs
            Constraint::Length(status_height), // Status bar (workspace only)
            Constraint::Min(10),               // Main content
            Constraint::Length(footer_height), // Footer banner + keybinds
        ])
        .split(area);

    render_header(frame, chunks[0], app);
    if status_height > 0 {
        render_status_strip(frame, chunks[1], app);
    }

    match app.mode {
        AppMode::Unlock => render_unlock(frame, chunks[2], app),
        AppMode::Onboarding => render_onboarding(frame, chunks[2], app),
        AppMode::Workspace => match app.tab {
            WorkspaceTab::Vault => render_vault_tab(frame, chunks[2], app),
            WorkspaceTab::Settings => render_settings_tab(frame, chunks[2], app),
        },
    }

    render_footer(frame, chunks[3], app);
    render_popup(frame, area, app);
}

fn render_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let block = ratatui::widgets::Block::default()
        .borders(ratatui::widgets::Borders::BOTTOM)
        .border_style(Style::default().fg(BORDER))
        .style(surface_style());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut spans = vec![
        Span::styled(
            " ▓ PP-TUI ",
            Style::default().fg(BG).bg(GREEN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " PPv1 // MAINNET ",
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
    ];

    if app.mode == AppMode::Workspace {
        spans.push(Span::raw("   "));
        let tabs = [
            (WorkspaceTab::Vault, "1:VAULT"),
            (WorkspaceTab::Settings, "2:SETTINGS"),
        ];
        for (t, label) in tabs {
            if app.tab == t {
                spans.push(Span::styled(
                    format!(" [{label}] "),
                    Style::default()
                        .fg(BG)
                        .bg(GREEN)
                        .add_modifier(Modifier::BOLD),
                ));
            } else {
                spans.push(Span::styled(
                    format!("  {label}  "),
                    Style::default().fg(MUTED),
                ));
            }
        }
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), inner);
}

fn render_status_strip(frame: &mut Frame, area: Rect, app: &AppState) {
    let mut spans = Vec::new();
    if let Some(ref v) = app.vault {
        spans.push(Span::styled(" EOA ", Style::default().fg(MUTED)));
        spans.push(Span::styled(
            format!("{:#x}", v.eoa.address),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(" | ", Style::default().fg(BORDER)));

        if let Some(blk) = app.rpc_block_number {
            spans.push(Span::styled(
                format!("BLK #{blk}"),
                Style::default().fg(DIM_GREEN),
            ));
        } else {
            spans.push(Span::styled("BLK --", Style::default().fg(MUTED)));
        }

        spans.push(Span::styled(" | ", Style::default().fg(BORDER)));
        if app.asp_loading {
            spans.push(Span::styled("ASP SYNCING...", Style::default().fg(AMBER)));
        } else if let Some(idx) = app.asp_set_index {
            spans.push(Span::styled(
                format!("ASP #{idx}"),
                Style::default().fg(CYAN),
            ));
        } else {
            spans.push(Span::styled("ASP --", Style::default().fg(MUTED)));
        }

        if v.data
            .settings
            .socks5_proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            spans.push(Span::styled(" | ", Style::default().fg(BORDER)));
            spans.push(Span::styled(
                "SOCKS5",
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            ));
        }
    }

    frame.render_widget(Paragraph::new(Line::from(spans)).style(base_style()), area);
}

fn render_unlock(frame: &mut Frame, area: Rect, app: &AppState) {
    let box_area = centered_fixed(46, 8, area);
    let block = panel_block("UNLOCK VAULT", true).padding(Padding::horizontal(1));
    let inner = block.inner(box_area);
    frame.render_widget(block, box_area);

    let masked: String = "•".repeat(app.unlock.password.chars().count());
    let mut lines = vec![
        Line::from(Span::styled("Password:", Style::default().fg(TEXT))),
        Line::from(vec![
            Span::styled("> ", Style::default().fg(GREEN).add_modifier(Modifier::BOLD)),
            Span::styled(format!("{masked}_"), Style::default().fg(CYAN)),
        ]),
    ];

    if let Some(ref err) = app.unlock.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("ERR: {err}"),
            Style::default().fg(RED).add_modifier(Modifier::BOLD),
        )));
    } else if app.unlock.unlocking {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Unlocking...",
            Style::default().fg(AMBER),
        )));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_onboarding(frame: &mut Frame, area: Rect, app: &AppState) {
    let box_area = centered_fixed(74, 16, area);
    let block = panel_block("NEW VAULT", true).padding(Padding::horizontal(1));
    let inner = block.inner(box_area);
    frame.render_widget(block, box_area);

    let ob = &app.onboarding;
    let field_line = |idx: usize, label: &str, value: &str, masked: bool| {
        let active = ob.focused_field == idx;
        let prefix = if active { "▶ " } else { "  " };
        let shown = if masked {
            "•".repeat(value.chars().count())
        } else {
            value.to_string()
        };
        let cursor = if active { "_" } else { "" };
        Line::from(vec![
            Span::styled(
                prefix,
                Style::default().fg(if active { GREEN } else { MUTED }),
            ),
            Span::styled(
                format!("{label:<14}"),
                Style::default()
                    .fg(if active { CYAN } else { TEXT })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{shown}{cursor}"),
                Style::default().fg(if active { GREEN } else { TEXT }),
            ),
        ])
    };

    let seed_display = if ob.show_mnemonic || ob.mnemonic.is_empty() {
        ob.mnemonic.clone()
    } else {
        let wc = ob.mnemonic.split_whitespace().count();
        format!("[hidden: {wc} words]")
    };

    let scan_box = if ob.run_initial_scan { "[x]" } else { "[ ]" };
    let scan_active = ob.focused_field == 4;

    let mut lines = vec![
        Line::from(""),
        field_line(0, "Seedphrase:", &seed_display, false),
        Line::from(""),
        field_line(1, "RPC URL:", &ob.rpc_url, false),
        Line::from(""),
        field_line(2, "Password:", &ob.password, true),
        Line::from(""),
        field_line(3, "Confirm:", &ob.confirm_password, true),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                if scan_active { "▶ " } else { "  " },
                Style::default().fg(if scan_active { GREEN } else { MUTED }),
            ),
            Span::styled(
                format!("{scan_box} Scan chain for existing notes"),
                Style::default().fg(if scan_active { CYAN } else { TEXT }),
            ),
        ]),
    ];

    if let Some(ref err) = ob.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("ERR: {err}"),
            Style::default().fg(RED).add_modifier(Modifier::BOLD),
        )));
    } else if ob.creating {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Creating vault...",
            Style::default().fg(AMBER),
        )));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_vault_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let Some(ref v) = app.vault else {
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(8)])
        .split(area);

    // Top 1-line EOA balance strip
    let mut bal_spans = vec![Span::styled(" BAL ", Style::default().fg(MUTED))];
    if app.balances_loading {
        bal_spans.push(Span::styled("loading...", Style::default().fg(AMBER)));
    } else if app.eoa_balances.is_empty() {
        bal_spans.push(Span::styled("--", Style::default().fg(MUTED)));
    } else {
        for (i, pool) in MAINNET_POOLS.iter().enumerate() {
            if i > 0 {
                bal_spans.push(Span::raw("  "));
            }
            let bal = app
                .balance_for_pool(i)
                .map(|b| b.eoa_balance)
                .unwrap_or(U256::ZERO);
            let is_zero = bal.is_zero();
            bal_spans.push(Span::styled(
                pool.symbol,
                Style::default().fg(if is_zero { MUTED } else { CYAN }),
            ));
            bal_spans.push(Span::raw(" "));
            bal_spans.push(Span::styled(
                format_units_short(bal, pool.decimals, 6),
                Style::default().fg(if is_zero { MUTED } else { GREEN }),
            ));
        }
    }
    frame.render_widget(
        Paragraph::new(Line::from(bal_spans)).style(base_style()),
        chunks[0],
    );

    // Full-height Notes table
    let notes = app.visible_notes();
    let hidden_cnt = v.data.hidden_count(app.show_spent_notes);

    let mut tags = Vec::new();
    if app.show_spent_notes {
        tags.push("+spent".to_string());
    }
    if app.show_hidden_notes {
        tags.push("+hidden".to_string());
    } else if hidden_cnt > 0 {
        tags.push(format!("{hidden_cnt} hidden"));
    }
    let notes_title = if tags.is_empty() {
        format!("NOTES ({})", notes.len())
    } else {
        format!("NOTES ({} · {})", notes.len(), tags.join(", "))
    };

    if notes.is_empty() {
        let empty_msg = if !app.show_hidden_notes && hidden_cnt > 0 {
            format!("No visible notes ({hidden_cnt} hidden — press [H] to show).")
        } else {
            "No notes.".to_string()
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                empty_msg,
                Style::default().fg(MUTED),
            )))
            .block(panel_block(&notes_title, true).padding(Padding::horizontal(1)))
            .wrap(Wrap { trim: false }),
            chunks[1],
        );
        return;
    }

    let rows: Vec<Row> = notes
        .iter()
        .map(|n| {
            let decimals = pool_by_scope(n.scope).map(|p| p.decimals).unwrap_or(18);
            let val_str = format_units_short(n.value, decimals, 6);
            let (status_txt, status_style) = if n.is_ragequit {
                (" RAGEQUIT ", badge_ragequit())
            } else if !n.is_spendable {
                (" SPENT ", badge_spent())
            } else if n.is_hidden {
                (" HIDDEN ", badge_hidden())
            } else {
                match app.is_label_asp_approved(n.label) {
                    Some(true) => (" APPROVED ", badge_approved()),
                    Some(false) => (" PENDING ASP ", badge_pending()),
                    None => (" STORED ", Style::default().fg(CYAN)),
                }
            };

            Row::new(vec![
                Cell::from(n.pool_name.clone()).style(Style::default().fg(CYAN)),
                Cell::from(val_str).style(Style::default().fg(
                    if !n.is_spendable || n.is_hidden {
                        MUTED
                    } else {
                        GREEN
                    },
                )),
                Cell::from(short_hex(n.label)),
                Cell::from(status_txt).style(status_style),
                Cell::from(format!("c{}", n.change_count)).style(Style::default().fg(MUTED)),
                Cell::from(if n.block_number > 0 {
                    n.block_number.to_string()
                } else {
                    "-".to_string()
                }),
            ])
            .style(surface_style())
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(14),
            Constraint::Length(15),
            Constraint::Length(14),
            Constraint::Length(5),
            Constraint::Min(10),
        ],
    )
    .block(panel_block(&notes_title, true))
    .row_highlight_style(
        Style::default()
            .bg(ROW_HIGHLIGHT)
            .add_modifier(Modifier::BOLD),
    )
    .header(
        Row::new(["Pool", "Value", "Label", "Status", "Chg", "Block"])
            .style(Style::default().fg(MUTED).add_modifier(Modifier::BOLD)),
    );
    let selected = app.selected_note_row.min(notes.len().saturating_sub(1));
    let mut table_state = TableState::default().with_selected(Some(selected));
    frame.render_stateful_widget(table, chunks[1], &mut table_state);
}

fn render_settings_tab(frame: &mut Frame, area: Rect, app: &AppState) {
    let Some(ref v) = app.vault else {
        return;
    };
    let s = &v.data.settings;
    let sf = &app.settings;

    let items_data = [
        ("RPC URL", s.rpc_url.clone()),
        (
            "Withdraw RPC",
            s.withdraw_rpc_url
                .as_deref()
                .filter(|u| !u.trim().is_empty())
                .unwrap_or("(same as RPC URL)")
                .to_string(),
        ),
        (
            "Active Relayer",
            s.active_relayer().unwrap_or("(none)").to_string(),
        ),
        ("Add Relayer", "(Enter to add)".to_string()),
        (
            "IPFS Gateway",
            s.ipfs_gateways
                .first()
                .cloned()
                .unwrap_or_else(|| "https://gateway.pinata.cloud/ipfs/".to_string()),
        ),
        (
            "SOCKS5 Proxy",
            s.socks5_proxy
                .clone()
                .unwrap_or_else(|| "(none)".to_string()),
        ),
        ("Log Chunk Size", s.log_chunk_size.to_string()),
    ];

    let list_items: Vec<ListItem> = items_data
        .iter()
        .enumerate()
        .map(|(i, (label, val))| {
            let active = sf.selected_field == i;
            let prefix = if active { "▶ " } else { "  " };
            let shown_val = if active && sf.editing {
                format!("{}_", sf.edit_buf)
            } else {
                val.clone()
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    prefix,
                    Style::default().fg(if active { GREEN } else { MUTED }),
                ),
                Span::styled(
                    format!("{label:<24}"),
                    Style::default()
                        .fg(if active { CYAN } else { TEXT })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    shown_val,
                    Style::default().fg(if active && sf.editing { GREEN } else { TEXT }),
                ),
            ]))
        })
        .collect();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(9),
            Constraint::Length(5),
            Constraint::Min(0),
        ])
        .split(area);

    frame.render_widget(
        List::new(list_items).block(panel_block("SETTINGS", true)),
        chunks[0],
    );

    let mut storage_lines = vec![
        Line::from(Span::styled(
            format!("Vault: {}", app.vault_path.display()),
            Style::default().fg(MUTED),
        )),
        Line::from(Span::styled(
            format!("Cache: {}", app.db_path.display()),
            Style::default().fg(MUTED),
        )),
    ];
    if let Some(ref st) = sf.status {
        storage_lines.push(Line::from(Span::styled(
            st.clone(),
            Style::default().fg(GREEN),
        )));
    }
    frame.render_widget(
        Paragraph::new(storage_lines)
            .block(panel_block("STORAGE", false))
            .wrap(Wrap { trim: false }),
        chunks[1],
    );
}

fn render_footer(frame: &mut Frame, area: Rect, app: &AppState) {
    let hints = match app.mode {
        AppMode::Unlock => "[Enter] Unlock  [q / Ctrl+C] Quit",
        AppMode::Onboarding => "[Tab] Next field  [Ctrl+G] Gen Seed  [Ctrl+S] Toggle Seed  [Space] Toggle Scan  [Enter] Init  [Ctrl+C] Quit",
        AppMode::Workspace => match app.tab {
            WorkspaceTab::Vault => "[d] Deposit  [w] Withdraw  [h/H] Hide/Show  [s] Spent  [c] Copy EOA  [b] Bal  [a] ASP  [2] Settings  [l] Lock  [q] Quit",
            WorkspaceTab::Settings => "[j/k] Select  [Enter] Edit  [Left/Right] Relayer  [d] Del Relayer  [x] Export EOA  [r] Rescan  [l] Lock  [1] Vault",
        },
    };

    let mut lines = Vec::new();
    if !app.status_banner.is_empty() {
        lines.push(Line::from(Span::styled(
            format!(" STATUS: {}", app.status_banner),
            Style::default().fg(DIM_GREEN),
        )));
    }
    lines.push(Line::from(Span::styled(
        format!(" {hints}"),
        Style::default().fg(MUTED),
    )));
    frame.render_widget(Paragraph::new(lines).style(base_style()), area);
}

fn render_popup(frame: &mut Frame, area: Rect, app: &AppState) {
    match &app.popup {
        Popup::None => {}
        Popup::NoteDetail { note_idx } => {
            let notes = app.visible_notes();
            let Some(n) = notes.get(*note_idx) else {
                return;
            };
            let dec = pool_by_scope(n.scope).map(|p| p.decimals).unwrap_or(18);
            let pop = centered_fixed(74, 16, area);
            frame.render_widget(Clear, pop);
            let hide_action = if n.is_hidden { "[h] Unhide" } else { "[h] Hide" };
            let lines = vec![
                Line::from(vec![
                    Span::styled("Pool:           ", Style::default().fg(MUTED)),
                    Span::styled(n.pool_name.clone(), Style::default().fg(CYAN)),
                ]),
                Line::from(vec![
                    Span::styled("Value:          ", Style::default().fg(MUTED)),
                    Span::styled(
                        format!("{} {}", format_units(n.value, dec), n.pool_name),
                        Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Deposit Index:  ", Style::default().fg(MUTED)),
                    Span::raw(if n.change_count > 0 {
                        format!("{} (change #{})", n.deposit_index, n.change_count)
                    } else {
                        n.deposit_index.to_string()
                    }),
                ]),
                Line::from(vec![
                    Span::styled("Leaf Index:     ", Style::default().fg(MUTED)),
                    Span::raw(
                        n.leaf_index
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "synced on withdraw".to_string()),
                    ),
                ]),
                Line::from(""),
                Line::from(Span::styled("Label:", Style::default().fg(MUTED))),
                Line::from(Span::styled(format!("{:#066x}", n.label), Style::default().fg(TEXT))),
                Line::from(Span::styled("Commitment:", Style::default().fg(MUTED))),
                Line::from(Span::styled(format!("{:#066x}", n.commitment), Style::default().fg(TEXT))),
                Line::from(Span::styled("Tx Hash:", Style::default().fg(MUTED))),
                Line::from(Span::styled(n.tx_hash.clone(), Style::default().fg(CYAN))),
                Line::from(""),
                Line::from(Span::styled(
                    format!("[w] Withdraw  {hide_action}  [c] Copy Tx  [Esc] Close"),
                    Style::default().fg(AMBER),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .block(panel_block("NOTE DETAILS", true).padding(Padding::horizontal(1)))
                    .wrap(Wrap { trim: false }),
                pop,
            );
        }
        Popup::Deposit => {
            let pop = centered_fixed(58, 13, area);
            frame.render_widget(Clear, pop);
            let block = panel_block("DEPOSIT", true).padding(Padding::horizontal(1));
            let inner = block.inner(pop);
            frame.render_widget(block, pop);

            let parts = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(4), Constraint::Length(2)])
                .split(inner);

            let pool = MAINNET_POOLS[app.deposit.selected_pool_idx];
            let bal_info = app.balance_for_pool(app.deposit.selected_pool_idx);
            let mut lines = vec![Line::from(vec![
                Span::styled("Pool:          ", Style::default().fg(MUTED)),
                Span::styled(
                    format!("◀ {} ▶", pool.symbol),
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                ),
            ])];

            if let Some(info) = bal_info {
                lines.push(Line::from(vec![
                    Span::styled("EOA Bal:       ", Style::default().fg(MUTED)),
                    Span::styled(
                        format!(
                            "{} {}  (Min {}, Fee {} bps)",
                            format_units_short(info.eoa_balance, pool.decimals, 6),
                            pool.symbol,
                            format_units_short(info.minimum_deposit, pool.decimals, 4),
                            info.vetting_fee_bps
                        ),
                        Style::default().fg(TEXT),
                    ),
                ]));
            } else {
                lines.push(Line::from(Span::styled(
                    "Balances not loaded ([Ctrl+B])",
                    Style::default().fg(AMBER),
                )));
            }

            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("▶ ", Style::default().fg(GREEN)),
                Span::styled(
                    format!("Amount ({}): ", pool.symbol),
                    Style::default().fg(CYAN),
                ),
                Span::styled(
                    format!("{}_", app.deposit.amount_input),
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                ),
            ]));

            if let Some(info) = bal_info {
                if let Ok(parsed) =
                    crate::config::parse_units(&app.deposit.amount_input, pool.decimals)
                {
                    let net =
                        crate::chain::deposit::preview_net_deposit(parsed, info.vetting_fee_bps);
                    let needs_approve = !pool.is_native && info.allowance < parsed;
                    let net_text = if info.vetting_fee_bps > 0 {
                        format!(
                            "{} {} (after {} bps fee)",
                            format_units(net, pool.decimals),
                            pool.symbol,
                            info.vetting_fee_bps
                        )
                    } else {
                        format!("{} {}", format_units(net, pool.decimals), pool.symbol)
                    };
                    lines.push(Line::from(vec![
                        Span::styled("Net Shielded:  ", Style::default().fg(MUTED)),
                        Span::styled(net_text, Style::default().fg(GREEN)),
                    ]));
                    if needs_approve {
                        lines.push(Line::from(vec![
                            Span::styled("Approval:      ", Style::default().fg(MUTED)),
                            Span::styled(
                                if pool.is_usdt && !info.allowance.is_zero() {
                                    "Required (USDT reset + approve)"
                                } else {
                                    "Required (ERC20)"
                                },
                                Style::default().fg(AMBER),
                            ),
                        ]));
                    }
                }
            }

            if let Some(ref err) = app.deposit.error {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!("ERR: {err}"),
                    Style::default().fg(RED).add_modifier(Modifier::BOLD),
                )));
            }

            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), parts[0]);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    "[Left/Right] Pool  [Ctrl+M] Max  [Ctrl+B] Bal  [Enter] Next  [Esc] Cancel",
                    Style::default().fg(MUTED),
                )))
                .wrap(Wrap { trim: false }),
                parts[1],
            );
        }
        Popup::ConfirmDeposit {
            pool_idx,
            gross_amount,
            net_amount,
            needs_approval,
            usdt_reset,
        } => {
            let pool = MAINNET_POOLS[*pool_idx];
            let pop = centered_fixed(56, 10, area);
            frame.render_widget(Clear, pop);
            let lines = vec![
                Line::from(Span::styled(
                    format!(
                        "Deposit {} {}",
                        format_units(*gross_amount, pool.decimals),
                        pool.symbol
                    ),
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                )),
                Line::from(format!(
                    "Net Shielded Note: {} {}",
                    format_units(*net_amount, pool.decimals),
                    pool.symbol
                )),
                Line::from(""),
                Line::from(format!(
                    "Steps: {}{}Deposit",
                    if *usdt_reset { "USDT approve(0) -> " } else { "" },
                    if *needs_approval { "ERC20 approve -> " } else { "" }
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "[Enter / y] Confirm   [Esc / n] Cancel",
                    Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .block(panel_block("CONFIRM DEPOSIT", true).padding(Padding::horizontal(1)))
                    .wrap(Wrap { trim: false }),
                pop,
            );
        }
        Popup::Withdraw => {
            let pop = centered_fixed(68, 16, area);
            frame.render_widget(Clear, pop);
            let block = panel_block("WITHDRAW", true).padding(Padding::horizontal(1));
            let inner = block.inner(pop);
            frame.render_widget(block, pop);

            let parts = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(5), Constraint::Length(2)])
                .split(inner);

            let wf = &app.withdraw;
            let relayers = app
                .vault
                .as_ref()
                .map(|v| v.data.settings.relayers.clone())
                .unwrap_or_default();
            let active_relayer = relayers
                .get(wf.relayer_idx)
                .cloned()
                .unwrap_or_else(|| "(none)".to_string());

            let mut lines = Vec::new();
            if let Some(ref n) = wf.note {
                let dec = pool_by_scope(n.scope).map(|p| p.decimals).unwrap_or(18);
                lines.push(Line::from(vec![
                    Span::styled("Note:      ", Style::default().fg(MUTED)),
                    Span::styled(
                        format!(
                            "{} {} ({})",
                            format_units(n.value, dec),
                            n.pool_name,
                            short_hex(n.label)
                        ),
                        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                    ),
                ]));
                if app.is_label_asp_approved(n.label) == Some(false) {
                    lines.push(Line::from(Span::styled(
                        "WARN: Note not in latest ASP set (will fail until approved).",
                        Style::default().fg(AMBER),
                    )));
                }
            } else {
                lines.push(Line::from(Span::styled(
                    "No note selected.",
                    Style::default().fg(AMBER),
                )));
            }
            lines.push(Line::from(""));

            let row_line = |idx: usize, label: &str, val: &str| {
                let active = wf.focused == idx;
                Line::from(vec![
                    Span::styled(
                        if active { "▶ " } else { "  " },
                        Style::default().fg(if active { GREEN } else { MUTED }),
                    ),
                    Span::styled(
                        format!("{label:<12}"),
                        Style::default().fg(if active { CYAN } else { TEXT }),
                    ),
                    Span::styled(
                        format!(
                            "{val}{}",
                            if active && (idx == 0 || idx == 1) {
                                "_"
                            } else {
                                ""
                            }
                        ),
                        Style::default().fg(if active { GREEN } else { TEXT }),
                    ),
                ])
            };

            lines.push(row_line(0, "Amount:", &wf.amount_input));
            lines.push(row_line(1, "Recipient:", &wf.recipient_input));
            lines.push(row_line(2, "Relayer:", &format!("◀ {active_relayer} ▶")));

            let is_native = wf
                .note
                .as_ref()
                .and_then(|n| pool_by_scope(n.scope))
                .is_some_and(|p| p.is_native);
            if !is_native {
                let eg_str = if wf.extra_gas {
                    "[x] Enabled (fund recipient gas)"
                } else {
                    "[ ] Disabled"
                };
                lines.push(row_line(3, "extraGas:", eg_str));
            }
            lines.push(Line::from(""));

            if let (Some(ref v), Ok(addr)) =
                (&app.vault, wf.recipient_input.trim().parse::<Address>())
            {
                if addr == v.eoa.address {
                    lines.push(Line::from(Span::styled(
                        "BLOCKED: Recipient matches embedded Deposit EOA! Use a fresh address.",
                        Style::default().fg(RED).add_modifier(Modifier::BOLD),
                    )));
                }
            }

            if wf.quote_loading {
                lines.push(Line::from(Span::styled(
                    "Fetching quote...",
                    Style::default().fg(AMBER),
                )));
            } else if let Some(ref q) = wf.live_quote {
                let now_ms = chrono::Utc::now().timestamp_millis() as u64;
                let remaining_s = q.fee_commitment.expiration.saturating_sub(now_ms) / 1000;
                if remaining_s <= 5 {
                    lines.push(Line::from(Span::styled(
                        "Quote expired — press [Ctrl+Q] or [Enter] to refresh",
                        Style::default().fg(AMBER),
                    )));
                } else if let Some(ref n) = wf.note {
                    let dec = pool_by_scope(n.scope).map(|p| p.decimals).unwrap_or(18);
                    if let Ok(amt) = crate::config::parse_units(&wf.amount_input, dec) {
                        let fee = (amt * U256::from(q.fee_bps)) / U256::from(10_000u64);
                        let net = amt.saturating_sub(fee);
                        let change = n.value.saturating_sub(amt);
                        lines.push(Line::from(Span::styled(
                            format!(
                                "Quote ({remaining_s}s left): Fee {} bps | Net: {} {} | Change: {} {}",
                                q.fee_bps,
                                format_units(net, dec),
                                n.pool_name,
                                format_units(change, dec),
                                n.pool_name
                            ),
                            Style::default().fg(GREEN),
                        )));
                    }
                }
            }

            if let Some(ref err) = wf.error {
                lines.push(Line::from(Span::styled(
                    format!("ERR: {err}"),
                    Style::default().fg(RED).add_modifier(Modifier::BOLD),
                )));
            }

            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), parts[0]);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    "[Tab] Field  [Ctrl+F] Full  [Ctrl+Q] Quote  [Enter] Next  [Esc] Cancel",
                    Style::default().fg(MUTED),
                )))
                .wrap(Wrap { trim: false }),
                parts[1],
            );
        }
        Popup::ConfirmWithdraw {
            note,
            amount,
            recipient,
            relayer_url,
            extra_gas,
            quote,
        } => {
            let dec = pool_by_scope(note.scope).map(|p| p.decimals).unwrap_or(18);
            let fee = (*amount * U256::from(quote.fee_bps)) / U256::from(10_000u64);
            let net = amount.saturating_sub(fee);
            let change = note.value.saturating_sub(*amount);
            let pop = centered_fixed(68, 14, area);
            frame.render_widget(Clear, pop);
            let lines = vec![
                Line::from(vec![
                    Span::styled("Pool / Note:  ", Style::default().fg(MUTED)),
                    Span::styled(
                        format!("{} ({})", note.pool_name, short_hex(note.label)),
                        Style::default().fg(CYAN),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Withdraw Amt: ", Style::default().fg(MUTED)),
                    Span::styled(
                        format!("{} {}", format_units(*amount, dec), note.pool_name),
                        Style::default().fg(GREEN),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Relayer Fee:  ", Style::default().fg(MUTED)),
                    Span::raw(format!(
                        "{} {} ({} bps)",
                        format_units(fee, dec),
                        note.pool_name,
                        quote.fee_bps
                    )),
                ]),
                Line::from(vec![
                    Span::styled("Net Received: ", Style::default().fg(MUTED)),
                    Span::styled(
                        format!("{} {}", format_units(net, dec), note.pool_name),
                        Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("Change Note:  ", Style::default().fg(MUTED)),
                    Span::raw(format!("{} {}", format_units(change, dec), note.pool_name)),
                ]),
                Line::from(vec![
                    Span::styled("Recipient:    ", Style::default().fg(MUTED)),
                    Span::styled(format!("{recipient:#x}"), Style::default().fg(CYAN)),
                ]),
                Line::from(vec![
                    Span::styled("Relayer:      ", Style::default().fg(MUTED)),
                    Span::raw(if *extra_gas {
                        format!("{relayer_url} (+extraGas)")
                    } else {
                        relayer_url.clone()
                    }),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    "[Enter / y] Prove & Relay   [Esc / n] Cancel",
                    Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .block(panel_block("CONFIRM WITHDRAWAL", true).padding(Padding::horizontal(1)))
                    .wrap(Wrap { trim: false }),
                pop,
            );
        }
        Popup::ExportKeyPrompt {
            password,
            revealed_hex,
            error,
        } => {
            let pop = centered_fixed(72, 11, area);
            frame.render_widget(Clear, pop);
            let mut lines = vec![
                Line::from(Span::styled(
                    "Exports m/44'/60'/2'/0/0 only. Never paste your seedphrase into external wallets.",
                    Style::default().fg(AMBER),
                )),
                Line::from(""),
            ];
            if let Some(hex_key) = revealed_hex {
                lines.push(Line::from(Span::styled(
                    "Private Key:",
                    Style::default().fg(MUTED),
                )));
                lines.push(Line::from(Span::styled(
                    hex_key.clone(),
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "[c] Copy Key  [Esc / Enter] Close",
                    Style::default().fg(AMBER),
                )));
            } else {
                let masked: String = "•".repeat(password.chars().count());
                lines.push(Line::from(vec![
                    Span::styled("Password: ", Style::default().fg(TEXT)),
                    Span::styled(format!("{masked}_"), Style::default().fg(GREEN)),
                ]));
                if let Some(err_msg) = error {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        format!("ERR: {err_msg}"),
                        Style::default().fg(RED),
                    )));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "[Enter] Reveal Key   [Esc] Cancel",
                    Style::default().fg(MUTED),
                )));
            }
            frame.render_widget(
                Paragraph::new(lines)
                    .block(
                        panel_block("EXPORT DEPOSIT EOA KEY", true).padding(Padding::horizontal(1)),
                    )
                    .wrap(Wrap { trim: false }),
                pop,
            );
        }
        Popup::BusyOverlay {
            title,
            lines,
            progress_pct,
            done_message,
            is_error,
            ..
        } => {
            let pop = centered_fixed(76, 18, area);
            frame.render_widget(Clear, pop);
            let block = panel_block(title, true).padding(Padding::horizontal(1));
            let inner = block.inner(pop);
            frame.render_widget(block, pop);

            let parts = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(2),
                    Constraint::Min(5),
                    Constraint::Length(1),
                ])
                .split(inner);

            let pct = progress_pct.unwrap_or(0).min(100);
            let gauge = Gauge::default()
                .gauge_style(
                    Style::default()
                        .fg(if *is_error { RED } else { GREEN })
                        .bg(BG),
                )
                .percent(pct);
            frame.render_widget(gauge, parts[0]);

            let width = parts[1].width.max(1) as usize;
            let total_visual_lines: usize = lines
                .iter()
                .map(|l| l.chars().count().max(1).div_ceil(width))
                .sum();
            let scroll_y = total_visual_lines
                .saturating_sub(parts[1].height as usize)
                .min(u16::MAX as usize) as u16;
            let log_lines: Vec<Line> = lines
                .iter()
                .map(|l| Line::from(Span::styled(l.clone(), Style::default().fg(TEXT))))
                .collect();
            frame.render_widget(
                Paragraph::new(log_lines)
                    .wrap(Wrap { trim: false })
                    .scroll((scroll_y, 0)),
                parts[1],
            );

            let footer_line = if let Some(msg) = done_message {
                Line::from(Span::styled(
                    format!("{msg}  [Enter / Esc]"),
                    Style::default()
                        .fg(if *is_error { RED } else { GREEN })
                        .add_modifier(Modifier::BOLD),
                ))
            } else if app.recovery_cancel.is_some() {
                Line::from(Span::styled(
                    "Syncing... [Esc] Cancel",
                    Style::default().fg(AMBER),
                ))
            } else {
                Line::from(Span::styled("Working...", Style::default().fg(AMBER)))
            };
            frame.render_widget(
                Paragraph::new(footer_line).alignment(Alignment::Left),
                parts[2],
            );
        }
    }
}

fn centered_fixed(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{KdfParams, UnlockedVault, VaultSettings};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::path::PathBuf;

    #[test]
    fn test_render_all_screens_smoke() {
        for (w, h) in [(120, 40), (80, 24)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();

            // 1. Unlock screen
            let mut app = AppState::new(PathBuf::from("/tmp/pp-smoke"), true);
            terminal.draw(|f| render(f, &app)).unwrap();

            // 2. Onboarding screen
            app.mode = AppMode::Onboarding;
            terminal.draw(|f| render(f, &app)).unwrap();

            // 3. Vault tab (both focuses, visible + hidden note) and Settings tab
            let vault_path = std::env::temp_dir().join(format!("pp_tui_ui_smoke_{w}x{h}.enc"));
            let mut vault = UnlockedVault::create_and_save_with_kdf(
                vault_path.clone(),
                "pass",
                "test test test test test test test test test test test junk",
                VaultSettings::default(),
                KdfParams {
                    m_kib: 1024,
                    t_cost: 1,
                    p_cost: 1,
                },
            )
            .unwrap();
            let eth = MAINNET_POOLS[0];
            let usdt = MAINNET_POOLS[2];
            vault.data.record_deposit(
                eth.name,
                eth.scope,
                0,
                U256::from(11u64),
                U256::from(22u64),
                U256::from(1_000_000_000_000_000_000u128),
                U256::from(33u64),
                U256::from(44u64),
                22_200_000,
                "0xaa".to_string(),
                Some(1),
            );
            vault.data.record_deposit(
                usdt.name,
                usdt.scope,
                0,
                U256::from(55u64),
                U256::from(66u64),
                U256::from(100_000u64),
                U256::from(77u64),
                U256::from(88u64),
                22_200_010,
                "0xbb".to_string(),
                Some(2),
            );
            vault.data.toggle_hide_note(usdt.scope, U256::from(55u64));
            for extra in 1..=25u64 {
                vault.data.record_deposit(
                    eth.name,
                    eth.scope,
                    extra,
                    U256::from(1000 + extra),
                    U256::from(2000 + extra),
                    U256::from(100_000_000_000_000_000u128),
                    U256::from(3000 + extra),
                    U256::from(4000 + extra),
                    22_200_100 + extra,
                    format!("0x{extra:02x}"),
                    Some(extra + 2),
                );
            }
            app.vault = Some(vault);
            app.mode = AppMode::Workspace;
            app.tab = WorkspaceTab::Vault;
            app.selected_note_row = 20;

            app.show_hidden_notes = false;
            terminal.draw(|f| render(f, &app)).unwrap();
            app.show_hidden_notes = true;
            terminal.draw(|f| render(f, &app)).unwrap();
            app.selected_note_row = 0;

            app.tab = WorkspaceTab::Settings;
            terminal.draw(|f| render(f, &app)).unwrap();

            // 4. All popups
            app.tab = WorkspaceTab::Vault;
            let note = app.visible_notes()[0].clone();

            app.popup = Popup::NoteDetail { note_idx: 0 };
            terminal.draw(|f| render(f, &app)).unwrap();

            app.deposit.selected_pool_idx = 0;
            app.deposit.amount_input = "0.5".to_string();
            app.popup = Popup::Deposit;
            terminal.draw(|f| render(f, &app)).unwrap();

            app.popup = Popup::ConfirmDeposit {
                pool_idx: 0,
                gross_amount: U256::from(500_000_000_000_000_000u128),
                net_amount: U256::from(495_000_000_000_000_000u128),
                needs_approval: false,
                usdt_reset: false,
            };
            terminal.draw(|f| render(f, &app)).unwrap();

            app.withdraw.note = Some(note.clone());
            app.withdraw.amount_input = "0.2".to_string();
            app.withdraw.recipient_input = "0x1111111111111111111111111111111111111111".to_string();
            app.popup = Popup::Withdraw;
            terminal.draw(|f| render(f, &app)).unwrap();

            app.popup = Popup::ConfirmWithdraw {
                note: Box::new(note.clone()),
                amount: U256::from(200_000_000_000_000_000u128),
                recipient: Address::repeat_byte(0x11),
                relayer_url: "https://fastrelay.xyz".to_string(),
                extra_gas: false,
                quote: Box::new(crate::relayer::QuoteResponse {
                    base_fee_bps: 100,
                    fee_bps: 120,
                    gas_price: U256::from(10_000_000_000u64),
                    fee_commitment: crate::relayer::FeeCommitment {
                        expiration: 9_999_999_999_999,
                        asset: eth.asset,
                        withdrawal_data: "0x".to_string(),
                        signed_relayer_commitment: "0x".to_string(),
                        extra_gas: false,
                        amount: "200000000000000000".to_string(),
                    },
                    fee_recipient: Address::repeat_byte(0x22),
                    recipient: Address::repeat_byte(0x11),
                    relay_fee_bps: 120,
                    withdrawal_data_bytes: Vec::new(),
                }),
            };
            terminal.draw(|f| render(f, &app)).unwrap();

            app.popup = Popup::ExportKeyPrompt {
                password: "abc".to_string(),
                revealed_hex: None,
                error: None,
            };
            terminal.draw(|f| render(f, &app)).unwrap();

            app.popup = Popup::BusyOverlay {
                title: "CHAIN SCAN".to_string(),
                lines: vec![
                    "Syncing mainnet pools...".to_string(),
                    "ERROR: very long wrapped error line that exceeds normal popup width to exercise visual line scroll calculation cleanly across multiple wrapped lines".to_string(),
                ],
                progress_pct: Some(50),
                done_message: None,
                is_error: false,
                refresh_balances_on_close: false,
            };
            terminal.draw(|f| render(f, &app)).unwrap();

            let _ = std::fs::remove_file(&vault_path);
        }
    }
}
