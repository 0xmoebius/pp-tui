use crate::chain::deposit::EoaPoolBalance;
use crate::config::{DEFAULT_RPC_URL, MAINNET_POOLS};
use crate::db::ChainCacheDb;
use crate::relayer::QuoteResponse;
use crate::vault::{NoteView, UnlockedVault};
use alloy::primitives::{Address, U256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    Unlock,
    Onboarding,
    Workspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceTab {
    Vault,
    Settings,
}

impl WorkspaceTab {
    pub fn next(self) -> Self {
        match self {
            Self::Vault => Self::Settings,
            Self::Settings => Self::Vault,
        }
    }

    pub fn prev(self) -> Self {
        self.next()
    }
}

#[derive(Debug, Clone, Default)]
pub struct UnlockState {
    pub password: String,
    pub error: Option<String>,
    pub unlocking: bool,
}

#[derive(Debug, Clone)]
pub struct OnboardingState {
    pub mnemonic: String,
    pub show_mnemonic: bool,
    pub rpc_url: String,
    pub password: String,
    pub confirm_password: String,
    pub run_initial_scan: bool,
    pub focused_field: usize, // 0=mnemonic, 1=rpc, 2=pass, 3=confirm, 4=scan checkbox
    pub creating: bool,
    pub error: Option<String>,
}

impl Default for OnboardingState {
    fn default() -> Self {
        Self {
            mnemonic: String::new(),
            show_mnemonic: false,
            rpc_url: DEFAULT_RPC_URL.to_string(),
            password: String::new(),
            confirm_password: String::new(),
            run_initial_scan: true,
            focused_field: 0,
            creating: false,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DepositForm {
    pub selected_pool_idx: usize,
    pub amount_input: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct WithdrawForm {
    pub note: Option<NoteView>,
    pub amount_input: String,
    pub recipient_input: String,
    pub relayer_idx: usize,
    pub extra_gas: bool,
    pub focused: usize, // 0=amount, 1=recipient, 2=relayer, 3=extraGas
    pub live_quote: Option<QuoteResponse>,
    pub quote_loading: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SettingsForm {
    pub selected_field: usize, // 0=rpc, 1=withdraw_rpc, 2=active_relayer, 3=add_relayer, 4=ipfs_gw, 5=socks5, 6=chunk_size
    pub editing: bool,
    pub edit_buf: String,
    pub status: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Popup {
    None,
    NoteDetail {
        note_idx: usize,
    },
    Deposit,
    ConfirmDeposit {
        pool_idx: usize,
        gross_amount: U256,
        net_amount: U256,
        needs_approval: bool,
        usdt_reset: bool,
    },
    Withdraw,
    ConfirmWithdraw {
        note: Box<NoteView>,
        amount: U256,
        recipient: Address,
        relayer_url: String,
        extra_gas: bool,
        quote: Box<QuoteResponse>,
    },
    ExportKeyPrompt {
        password: String,
        revealed_hex: Option<String>,
        error: Option<String>,
    },
    BusyOverlay {
        title: String,
        lines: Vec<String>,
        progress_pct: Option<u16>,
        done_message: Option<String>,
        is_error: bool,
        refresh_balances_on_close: bool,
    },
}

pub struct AppState {
    pub vault_path: PathBuf,
    pub db_path: PathBuf,
    pub mode: AppMode,
    pub tab: WorkspaceTab,
    pub popup: Popup,

    pub unlock: UnlockState,
    pub onboarding: OnboardingState,
    pub deposit: DepositForm,
    pub withdraw: WithdrawForm,
    pub settings: SettingsForm,

    pub vault: Option<UnlockedVault>,
    pub db: Option<ChainCacheDb>,

    pub eoa_balances: Vec<EoaPoolBalance>,
    pub balances_loading: bool,
    pub asp_approved_labels: Option<HashSet<U256>>,
    pub asp_set_index: Option<u64>,
    pub asp_loading: bool,
    pub prover_ready: bool,
    pub prover_warming: bool,
    pub recovery_cancel: Option<Arc<AtomicBool>>,

    pub show_spent_notes: bool,
    pub show_hidden_notes: bool,
    pub selected_note_row: usize,
    pub rpc_block_number: Option<u64>,
    pub status_banner: String,
    pub should_quit: bool,
}

impl AppState {
    pub fn new(data_dir: PathBuf, vault_exists_flag: bool) -> Self {
        let vault_path = data_dir.join("vault.enc");
        let db_path = data_dir.join("chain_cache.sqlite");
        let mode = if vault_exists_flag {
            AppMode::Unlock
        } else {
            AppMode::Onboarding
        };

        Self {
            vault_path,
            db_path,
            mode,
            tab: WorkspaceTab::Vault,
            popup: Popup::None,
            unlock: UnlockState::default(),
            onboarding: OnboardingState::default(),
            deposit: DepositForm::default(),
            withdraw: WithdrawForm::default(),
            settings: SettingsForm::default(),
            vault: None,
            db: None,
            eoa_balances: Vec::new(),
            balances_loading: false,
            asp_approved_labels: None,
            asp_set_index: None,
            asp_loading: false,
            prover_ready: false,
            prover_warming: false,
            recovery_cancel: None,
            show_spent_notes: false,
            show_hidden_notes: false,
            selected_note_row: 0,
            rpc_block_number: None,
            status_banner: String::new(),
            should_quit: false,
        }
    }

    pub fn visible_notes(&self) -> Vec<NoteView> {
        let Some(ref v) = self.vault else {
            return Vec::new();
        };
        let mut list = v.data.notes(self.show_spent_notes, self.show_hidden_notes);
        list.sort_by(|a, b| {
            a.is_hidden
                .cmp(&b.is_hidden)
                .then(b.is_spendable.cmp(&a.is_spendable))
                .then(b.block_number.cmp(&a.block_number))
                .then(a.pool_name.cmp(&b.pool_name))
        });
        list
    }

    pub fn is_text_input_focused(&self) -> bool {
        if !matches!(self.popup, Popup::None) {
            return true;
        }
        match self.mode {
            AppMode::Unlock => true,
            AppMode::Onboarding => self.onboarding.focused_field < 4,
            AppMode::Workspace => match self.tab {
                WorkspaceTab::Vault => false,
                WorkspaceTab::Settings => self.settings.editing,
            },
        }
    }

    pub fn balance_for_pool(&self, idx: usize) -> Option<&EoaPoolBalance> {
        let pool = MAINNET_POOLS.get(idx)?;
        self.eoa_balances
            .iter()
            .find(|b| b.pool.address == pool.address)
    }

    pub fn is_label_asp_approved(&self, label: U256) -> Option<bool> {
        self.asp_approved_labels
            .as_ref()
            .map(|set| set.contains(&label))
    }

    pub fn clear_popup_zeroizing(&mut self) {
        if let Popup::ExportKeyPrompt {
            ref mut password,
            ref mut revealed_hex,
            ..
        } = self.popup
        {
            password.zeroize();
            if let Some(ref mut hex_key) = revealed_hex {
                hex_key.zeroize();
            }
        }
        self.popup = Popup::None;
    }

    pub fn lock_vault(&mut self) {
        self.vault = None; // Drops UnlockedVault -> ZeroizeOnDrop wipes enc_key, mnemonic & keys
        self.unlock.password.zeroize();
        self.unlock = UnlockState::default();
        self.onboarding.mnemonic.zeroize();
        self.onboarding.password.zeroize();
        self.onboarding.confirm_password.zeroize();
        self.onboarding.creating = false;
        self.clear_popup_zeroizing();
        self.recovery_cancel = None;
        self.tab = WorkspaceTab::Vault;
        self.show_hidden_notes = false;
        self.show_spent_notes = false;
        self.withdraw.note = None;
        self.withdraw.amount_input.zeroize();
        self.withdraw.recipient_input.zeroize();
        self.withdraw.live_quote = None;
        self.mode = AppMode::Unlock;
        self.status_banner = "Vault locked".to_string();
    }
}
